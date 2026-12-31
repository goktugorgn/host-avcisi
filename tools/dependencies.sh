# Sourced by install.sh. All package names are fixed, never read from user input.
available() { type -P "$1" >/dev/null 2>&1; }

python_ready() {
  available python3 && python3 -I -B -c 'import curses, sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null
}

project_httpx() {
  local help
  available httpx-toolkit && return 0
  available httpx || return 1
  help="$(httpx -h </dev/null 2>&1 || true)"
  [[ "$help" == *"-tech-detect"* && "$help" == *"-status-code"* ]]
}

find_missing() {
  local name
  missing=()
  python_ready || missing+=(python3)
  for name in git curl nmap naabu rustscan; do
    available "$name" || missing+=("$name")
  done
  project_httpx || missing+=(httpx)
  if [[ "$platform" == Linux ]]; then
    for name in ip ping arp; do
      available "$name" || missing+=("$name")
    done
  fi
}

native_install() {
  local -a prefix=()
  if [[ "$EUID" != 0 ]]; then
    available sudo || { printf 'Paket kurulumu için sudo bulunamadı.\n' >&2; return 1; }
    prefix=(sudo)
  fi
  case "$native" in
    apt-get) "${prefix[@]}" apt-get install --no-remove -y "$@" ;;
    dnf) "${prefix[@]}" dnf install -y "$@" ;;
    pacman) "${prefix[@]}" pacman -S --needed --noconfirm "$@" ;;
    *) return 1 ;;
  esac
}

install_packages() {
  local tool package
  local -a formulas=() packages=()
  for tool in "${missing[@]}"; do
    case "$tool" in
      ip|ping|arp) ;;
      *)
        if [[ "$use_brew" == yes ]]; then
          if [[ "$tool" == python3 ]]; then formulas+=(python); else formulas+=("$tool"); fi
          continue
        fi ;;
    esac
    [[ -n "$native" ]] || continue
    package="$tool"
    case "$tool" in
      ip) package=iproute2; if [[ "$native" == dnf ]]; then package=iproute; fi ;;
      ping) package=iputils; if [[ "$native" == apt-get ]]; then package=iputils-ping; fi ;;
      arp) package=net-tools ;;
      python3) if [[ "$native" == pacman ]]; then package=python; fi ;;
      httpx) package=httpx-toolkit ;;
    esac
    packages+=("$package")
  done

  if (( ${#formulas[@]} )); then
    HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_UPGRADE=1 brew install "${formulas[@]}" ||
      printf 'Homebrew bazı paketleri kuramadı.\n' >&2
  fi
  # One unavailable package must not block the others. Use configured repositories only.
  if (( ${#packages[@]} == 0 )); then hash -r; return 0; fi
  for package in "${packages[@]}"; do
    if [[ "$native" == apt-get ]] && available apt-cache && ! apt-cache show "$package" >/dev/null 2>&1; then
      printf 'Depoda bulunamadı · %s\n' "$package" >&2
      continue
    fi
    native_install "$package" || printf 'Kurulamadı · %s\n' "$package" >&2
  done
  hash -r
}

dependencies() {
  local platform native="" use_brew=no manager answer
  local -a missing=()
  platform="$(uname -s)"
  case "$platform" in
    Darwin|Linux) ;;
    *) printf 'Desteklenmeyen platform · %s\n' "$platform" >&2; return 1 ;;
  esac
  find_missing
  if (( ${#missing[@]} == 0 )); then
    printf 'Bağımlılıklar hazır.\n'
    return 0
  fi
  printf 'Eksik veya uyumsuz · %s\n' "${missing[*]}"
  if available httpx && [[ " ${missing[*]} " == *" httpx "* ]]; then
    printf 'Mevcut httpx, ProjectDiscovery sürümü olarak doğrulanamadı.\n'
  fi
  [[ "$1" != --check ]] || return 1
  if available brew; then use_brew=yes; fi
  if [[ "$platform" == Linux ]]; then
    for manager in apt-get dnf pacman; do
      if available "$manager"; then native="$manager"; break; fi
    done
  fi
  if [[ "$use_brew" == no && -z "$native" ]]; then
    printf 'Desteklenen paket yöneticisi yok. Homebrew veya Linux üzerinde APT, DNF, pacman gerekli.\n' >&2
    return 1
  fi
  if [[ "$use_brew" == yes ]]; then printf 'Paket yöneticisi · Homebrew\n'; fi
  if [[ -n "$native" ]]; then printf 'Linux sistem paketleri · %s (sudo gerekebilir)\n' "$native"; fi
  printf 'Eksik paketler kurulsun mu? [e/H] '
  IFS= read -r answer || return 1
  case "$answer" in
    e|E|evet|Evet) install_packages ;;
    *) printf 'Paket kurulumu atlandı.\n'; return 1 ;;
  esac
  find_missing
  if (( ${#missing[@]} )); then
    printf 'Hâlâ eksik veya uyumsuz · %s\n' "${missing[*]}" >&2
    return 1
  fi
  printf 'Bağımlılıklar hazır.\n'
}
