#!/usr/bin/env bash
# User-local install from a checkout. Compatible with macOS Bash 3.2.
set -euo pipefail

fail() {
  printf 'Kurulum durdu · %s\n' "$1" >&2
  exit 1
}

[[ "${HOME:-}" == /* ]] || fail "Geçerli bir HOME dizini gerekli."
root="$(CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
bin="$HOME/.local/bin"
link="$bin/hostavcisi"
entry="$root/hostavcisi"

mode="${1:-install}"
[[ $# -le 1 ]] || fail "Kullanım · bash install.sh [--check|--no-deps]"
case "$mode" in
  install|--no-deps|--check) ;;
  *) fail "Kullanım · bash install.sh [--check|--no-deps]" ;;
esac
if [[ "$mode" != --check && ( -e "$link" || -L "$link" ) && ! ( -L "$link" && "$link" -ef "$entry" ) ]]; then
  fail "$link başka bir dosya veya bağlantı. Mevcut öğe korundu."
fi
source "$root/tools/dependencies.sh"
if [[ "$mode" == --check ]]; then
  dependencies --check
  exit 0
fi
if [[ "$mode" == install ]] && ! dependencies install; then
  printf 'Bazı bağımlılıklar eksik. Yalnızca kullanılabilir özellikler çalışacak.\n' >&2
fi
command -v python3 >/dev/null || fail "Python 3.9 veya üzeri gerekli."
python3 -I -B -c '
import sys
if sys.version_info < (3, 9):
    sys.exit("Python 3.9 veya üzeri gerekli.")
try:
    import curses
except ImportError:
    sys.exit("Python curses desteği gerekli.")
sys.path.insert(0, sys.argv[1])
from avci import tui
' "$root" || fail "Python ortamını kontrol edip kurulumu yeniden çalıştırın."

[[ -x "$entry" ]] || fail "Başlatıcı eksik veya çalıştırma izni yok."
for file in host_avcisi.sh avci/report.css avci/iana_tcp.json mac-vendor.txt; do
  [[ -r "$root/$file" ]] || fail "$file okunamıyor."
done
bash -n "$root/host_avcisi.sh"
version="$(python3 -I -B "$entry" --version)"

mkdir -p "$bin"
if [[ -L "$link" && "$link" -ef "$entry" ]]; then
  printf 'Başlatıcı zaten bağlı.\n'
elif [[ -e "$link" || -L "$link" ]]; then
  fail "$link başka bir dosya veya bağlantı. Mevcut öğe korundu."
else
  ln -s "$entry" "$link"
fi

printf '%s hazır.\n' "$version"
if [[ "$(command -v hostavcisi || true)" == "$link" ]]; then
  printf 'Başlatmak için hostavcisi yazın.\n'
else
  printf 'Başlatmak için "$HOME/.local/bin/hostavcisi" komutunu kullanın.\n'
  printf 'Kısa komutu etkinleştirmek için export PATH="$HOME/.local/bin:$PATH"\n'
fi
