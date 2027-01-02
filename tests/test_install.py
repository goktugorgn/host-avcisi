"""Run the installer in an isolated home, without touching shell profiles."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import __version__
from tests.environment import child_env


ROOT = Path(__file__).resolve().parents[1]


class InstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "user home"
        self.home.mkdir()
        self.link = self.home / ".local" / "bin" / "hostavcisi"
        self.env = child_env(self.home, PATH=str(self.link.parent) + os.pathsep + os.environ["PATH"])

    def install(self, *args, answer=""):
        return subprocess.run(["/bin/bash", str(ROOT / "install.sh"), *(args or ["--no-deps"])], env=self.env, input=answer,
                              cwd=self.home, text=True, capture_output=True, timeout=20)

    def test_install_twice_and_launch_outside_checkout(self):
        for _ in range(2):
            result = self.install()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(self.link.is_symlink())
            self.assertTrue(self.link.samefile(ROOT / "hostavcisi"))
        version = subprocess.check_output(["hostavcisi", "--version"], cwd=self.home, env=self.env,
                                          text=True, timeout=10)
        self.assertEqual(version.strip(), f"hostavcisi {__version__}")
        self.assertEqual({p.name for p in self.home.iterdir()}, {".local"})

    def test_preserves_existing_command(self):
        self.link.parent.mkdir(parents=True)
        self.link.write_text("existing program")
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(self.link.read_text(), "existing program")

    def test_preserves_broken_link(self):
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to("missing")
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(os.readlink(self.link), "missing")

    def test_missing_python_does_not_create_link(self):
        self.env["PATH"] = str(self.home)
        (self.home / "dirname").symlink_to("/usr/bin/dirname")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Python", result.stderr)
        self.assertFalse(self.link.is_symlink())

    def fixture(self, platform, manager):
        # Only these commands are available, including a mock package manager.
        import shutil
        self.tools = self.home / "tools"
        self.tools.mkdir()
        self.env.update(PATH=str(self.tools), FAKE_TOOLS=str(self.tools))
        for name in ("bash", "python3", "dirname", "mkdir", "ln", "chmod"):
            (self.tools / name).symlink_to(shutil.which(name))
        self.tool("uname", "echo " + platform)
        self.tool("sudo", 'exec "$@"')
        self.tool("git")
        self.tool("curl")
        self.tool("nmap")
        self.tool(manager, """
echo "$*" >> "$HOME/log"
for item in "$@"; do
    case "$item" in
        iproute2|iproute) item=ip ;;
        iputils|iputils-ping) item=ping ;;
        net-tools) item=arp ;;
        naabu|rustscan|httpx|httpx-toolkit) ;;
        *) continue ;;
    esac
    printf '#!/bin/sh\\necho "-tech-detect -status-code"\\n' > "$FAKE_TOOLS/$item"
    chmod +x "$FAKE_TOOLS/$item"
done
""")

    def tool(self, name, body="exit 0"):
        path = self.tools / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    def test_brew_only_installs_missing_and_rechecks(self):
        self.fixture("Darwin", "brew")
        self.tool("httpx", "echo 'Python httpx'")
        result = self.install("install", answer="e\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("doğrulanamadı", result.stdout)
        self.assertIn("Bağımlılıklar hazır", result.stdout)
        self.assertEqual(self.install("--check").returncode, 0)
        self.assertEqual((self.home / "log").read_text(), "install naabu rustscan httpx\n")

    def test_no_confirmation_and_check_never_install_packages(self):
        self.fixture("Darwin", "brew")
        self.assertNotEqual(self.install("--check").returncode, 0)
        self.assertFalse(self.link.is_symlink())
        self.assertEqual(self.install("install", answer="\n").returncode, 0)
        self.assertFalse((self.home / "log").exists())

    def test_linux_native(self):
        self.fixture("Linux", "apt-get")
        result = self.install("install", answer="evet\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Bağımlılıklar hazır", result.stdout)
        packages = (self.home / "log").read_text()
        for name in ["naabu", "rustscan", "httpx-toolkit", "iproute2", "iputils-ping", "net-tools"]:
            self.assertIn("install --no-remove -y " + name, packages)
        self.assertNotIn("nmap", packages)

    def test_unavailable_package_reported(self):
        self.fixture("Linux", "apt-get")
        self.tool("apt-cache", '[ "$2" != "rustscan" ]')
        result = self.install("install", answer="e\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Hâlâ eksik veya uyumsuz · rustscan", result.stderr)
        self.assertNotIn("rustscan", (self.home / "log").read_text())
        self.assertNotEqual(self.install("--check").returncode, 0)
