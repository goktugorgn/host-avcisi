"""Update the checkout in place without resetting local files or switching branches."""
from dataclasses import dataclass
import os
import re
from pathlib import Path
import subprocess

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


@dataclass(frozen=True)
class Update:
    current: str
    target: str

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


def check():
    current = _current()
    ref = _git("ls-remote", "--exit-code", "origin", "refs/heads/main", network=True)
    match = re.fullmatch(r"([0-9a-f]{40})\trefs/heads/main", ref)
    if not match:
        raise ValueError("GitHub main dalı doğrulanamadı.")
    target = match[1]
    return None if current == target else Update(current, target)
