"""Update the checkout in place without resetting local files or switching branches."""
from dataclasses import dataclass
from http.client import HTTPException
import json
import os
import re
from pathlib import Path
import subprocess
from urllib.request import urlopen

from . import __version__, preferences
from .integration import ROOT

ORIGINS = {
    "https://github.com/goktugorgn/host-avcisi",
    "git@github.com:goktugorgn/host-avcisi",
    "ssh://git@github.com/goktugorgn/host-avcisi",
}


def _git(*args, network=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND="ssh -o BatchMode=yes", LC_ALL="C")
    try:
        p = subprocess.run(["git", *args], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=45 if network else 15)
    except FileNotFoundError:
        raise ValueError("Güncelleme için Git gerekli.") from None
    except subprocess.TimeoutExpired:
        raise ValueError("Git işlemi zaman aşımına uğradı.") from None
    if p.returncode:
        if network:
            raise ValueError("GitHub'a erişilemedi. Bağlantıyı ve Git erişimini kontrol edin.")
        if args[0] == "merge-base":
            raise ValueError("Yerel ve uzak geçmiş farklı. Otomatik güncelleme durdu.")
        if args[0] == "merge":
            raise ValueError("Git güncellemeyi tamamlayamadı. Çalışma dizinini kontrol edin.")
        raise ValueError("Git deposu okunamadı. Proje klasörünü ve izinleri kontrol edin.")
    return p.stdout.rstrip("\n")


def _current():
    if os.geteuid() == 0 and (ROOT.stat().st_uid != 0 or os.environ.get("SUDO_USER")):
        raise ValueError("Güncellemeyi proje sahibi olarak sudo kullanmadan çalıştırın.")
    if Path(_git("rev-parse", "--show-toplevel")).resolve() != ROOT.resolve():
        raise ValueError("Uygulama bağımsız bir Git kopyasında olmalı.")
    if _git("remote", "get-url", "origin").rstrip("/").removesuffix(".git") not in ORIGINS:
        raise ValueError("origin, resmi Host Avcısı GitHub deposu değil.")
    if _git("rev-parse", "--abbrev-ref", "HEAD") != "main":
        raise ValueError("Otomatik güncelleme yalnızca main dalında çalışır.")
    # U updates this tracked database. Git will refuse an overlapping edit.
    status = _git("status", "--porcelain=v1", "-z", "--untracked-files=normal")
    if status not in ("", " M mac-vendor.txt\0"):
        raise ValueError("Yerel değişiklikler var. Güncelleme durdu.")
    return _git("rev-parse", "HEAD")


def _newer_version(target):
    """Read only the version declaration at the checked commit, never execute it."""
    url = f"https://raw.githubusercontent.com/goktugorgn/host-avcisi/{target}/avci/__init__.py"
    try:
        with urlopen(url, timeout=3) as response:
            data = response.read(4097)
    except (OSError, HTTPException, ValueError):
        return ""
    if len(data) > 4096:
        return ""
    match = re.search(rb'''^__version__ = ["']([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})["']\r?$''', data, re.M)
    if not match:
        return ""
    version = match[1].decode("ascii")
    if tuple(map(int, version.split("."))) > tuple(map(int, __version__.split("."))):
        return version
    return ""


@dataclass(frozen=True)
class Update:
    current: str
    target: str
    version: str = ""

    @property
    def summary(self):
        commits = f"{self.current[:8]} → {self.target[:8]}"
        return f"v{self.version} · {commits}" if self.version else commits

    def apply(self):
        if _current() != self.current:
            raise ValueError("Kontrolden sonra çalışma dizini değişti. Tekrar deneyin.")
        _git("fetch", "--no-tags", "--no-recurse-submodules", "origin", "refs/heads/main", network=True)
        if _git("rev-parse", "--verify", "FETCH_HEAD^{commit}") != self.target or _current() != self.current:
            raise ValueError("Kontrolden sonra commit değişti. Tekrar kontrol edin.")
        _git("merge-base", "--is-ancestor", self.current, self.target)
        _git("merge", "--ff-only", "--no-overwrite-ignore", self.target)
        if _git("rev-parse", "HEAD") != self.target:
            raise ValueError("Yeni commit doğrulanamadı.")
        return f"Güncellendi · {self.target[:8]} · Uygulamayı yeniden açın."


def last_check(settings_path):
    """Restore a successful check only for the original or updated checkout."""
    path = settings_path.with_name("update-check.json")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return False, None
        current, target, version = data["current"], data["target"], data["version"]
        if not all(isinstance(sha, str) and re.fullmatch("[0-9a-f]{40}", sha) for sha in (current, target)):
            return False, None
        if not isinstance(version, str) or (version and not re.fullmatch(r"[0-9]{1,4}(\.[0-9]{1,4}){2}", version)):
            return False, None
        head = _git("rev-parse", "HEAD")
    except (OSError, ValueError, KeyError):
        return False, None
    if head == target:
        return True, None
    if head == current:
        return True, Update(current, target, version)
    return False, None


def check(*, settings_path=None):
    current = _current()
    ref = _git("ls-remote", "--exit-code", "origin", "refs/heads/main", network=True)
    match = re.fullmatch(r"([0-9a-f]{40})\trefs/heads/main", ref)
    if not match:
        raise ValueError("GitHub main dalı doğrulanamadı.")
    target = match[1]
    version = _newer_version(target) if current != target else ""
    if settings_path is not None:
        try:
            preferences.save_json(settings_path.with_name("update-check.json"),
                                  {"current": current, "target": target, "version": version})
        except OSError:
            pass  # A read-only settings directory must not block updates.
    return None if current == target else Update(current, target, version)
