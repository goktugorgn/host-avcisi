#!/usr/bin/env bash
#===HELP_START===
# ==============================================================
#  host-avcisi
#  Multi-Engine Network Discovery & Infrastructure Analysis
#  -github@goktugorgn
#
#  Engines:
#    - naabu   : fastest (SYN scan, highly recommended)
#    - rustscan: extremely fast (port discovery focus)
#    - nmap    : reliable fallback & host discovery
#
#  Ultimate Features:
#    - Pro Dashboard : Visual summary of assets (IoT, Ent, Virt, etc.)
#    - Smart Labels  : 🛠️ iLO, 🍎 Apple, 🏗️ Enterprise, 🗃️ Storage, 📹 CCTV
#    - Intel (httpx) : HTTP titles, technologies, and SSL/TLS CN details
#    - Progress Bar  : Real-time pipeline progress with elapsed time
#    - Notification  : Cross-platform desktop notification on scan completion
#    - Privacy Info  : Automatic Randomized MAC (LAA) detection
#    - Düşük Trafik Modu : ARP-only discovery + low-and-slow SYN/randomized probes
#
#  Usage:
#    sudo ./host_avcisi.sh 192.168.1.0/24 --warm-arp
#    ./host_avcisi.sh --stealth --warm-arp 10.0.0.0/24
#    ./host_avcisi.sh --deep 192.168.1.10 --save
#
#  Report interface:
#    --ui [report.csv|report.json]  Open the terminal report interface
#    --vendor <MAC or OUI>         Look up a local manufacturer record
#    --deep-json                   Internal: emit deep scan as structured JSON
#
#  Options:
#    --engine <type>            auto|naabu|rustscan|nmap
#    --warm-arp                 Wake up ARP cache for better MAC/Vendor intel
#    --stealth                  Düşük Trafik Modu
#    --port-mode <mode>         default|top100|well_known|custom
#    --ports <list>             Custom ports (e.g. 22,80,443 or 8000-8100)
#    --rate <num>               Naabu packet rate (default 3000)
#    --no-intel                 Skip httpx discovery in normal and deep scans
#    --save                     Export Excel-friendly CSV to ~/Documents/host_avcisi
#    --deep <ip|cidr>           Intense nmap version scan + script discovery
#    --update-oui               Update local MAC Vendor OUI database
#
#  Advanced Tuning:
#    --httpx-timeout <sec>      httpx timeout (default 3)
#    --httpx-threads <num>      httpx threads (default 50)
#    --httpx-rate-limit <num>   httpx requests per second (default 150; Düşük Trafik Modu 5)
#    --httpx-follow-redirects   Let httpx follow redirects
#    --naabu-timeout <ms>       naabu probe timeout (default 300)
#    --naabu-retries <num>      naabu retries (default 1)
#    --naabu-hard-timeout <sec> Forced timeout for naabu engine
#    --rustscan-timeout <sec>   Forced timeout for rustscan (default 60)
#    --rustscan-ulimit <num>    rustscan ulimit (default 2000)
#    --rustscan-batch-size <n>  rustscan batch size (default: tool default)
#    --rustscan-scan-order <o>  rustscan order: serial|random (default serial)
#    --nmap-timing <0-5>        Nmap normal-scan timing template (default 4)
#    --nmap-min-rate <num>      Nmap minimum packet rate (default 500)
#    --os-detect                Active OS detection in deep scan (Nmap -O)
#    --nse-profile <profile>    Deep NSE profile: standard|discovery|vuln|auth|full
#    --speed-profile <profile>  Deep Nmap speed: balanced|aggressive|low_trace
#    --timeout-limits           Enable deep Nmap script/host time limits (default off)
#    --no-progress              Disable scan progress bars
#
# ==============================================================
#===HELP_END===

set -eo pipefail
# Keep optional report metadata out of the engine subprocesses.
_report_options="${HOST_AVCISI_REPORT_OPTIONS:-}"
unset HOST_AVCISI_REPORT_OPTIONS HOST_AVCISI_RUN_FILE
_report_health="${HOST_AVCISI_REPORT_HEALTH:-}"
_report_route="${HOST_AVCISI_REPORT_ROUTE:-}"
_history_policy="${HOST_AVCISI_HISTORY_POLICY:-}"
unset HOST_AVCISI_REPORT_HEALTH HOST_AVCISI_REPORT_ROUTE HOST_AVCISI_HISTORY_POLICY
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1:-}" == "--ui" ]]; then
  shift
  exec python3 -I "$SCRIPT_DIR/hostavcisi" "$@"
fi
SC_START=$(date +%s)

# ---------------- Progress Bar (Pure Bash) ----------------
TOTAL_STEPS=6
CURRENT_STEP=0
STEP_LABELS=(
  "Initializing"
  "Host Discovery"
  "ARP Warm-up"
  "Port Scanning"
  "Intel Gathering"
  "Analysis & Reporting"
)

step_progress() {
  # Usage: step_progress [step_number] [optional_detail]
  local step="${1:-$CURRENT_STEP}"
  local detail="${2:-}"
  CURRENT_STEP="$step"
  local label="${STEP_LABELS[$step]:-Bilinmeyen}"
  local pct=$(( (step * 100) / TOTAL_STEPS ))
  if [[ $pct -gt 100 ]]; then pct=100; fi

  # Build the bar (width=30)
  local bar_w=30
  local filled=$(( (pct * bar_w) / 100 ))
  local empty=$(( bar_w - filled ))
  local bar=""
  for (( b=0; b<filled; b++ )); do bar+="█"; done
  for (( b=0; b<empty; b++ )); do bar+="░"; done

  # Elapsed time
  local now; now=$(date +%s)
  local elapsed=$(( now - SC_START ))

  # Detail suffix
  local suffix=""
  if [[ -n "$detail" ]]; then suffix=" ${DIM}($detail)${RST}"; fi

  # Print (overwrite line with \r)
  printf "\r${ORG}[%d/%d]${RST} ${GRN}%s${RST} %3d%% ${DIM}[%ds]${RST}%s  " \
    "$step" "$TOTAL_STEPS" "$bar" "$pct" "$elapsed" "$suffix"

  # If final step, newline
  if [[ "$step" -ge "$TOTAL_STEPS" ]]; then echo; fi
}

# ---------------- Notification (Cross-platform) ----------------
NOTIFY=1

send_notification() {
  if [[ "$NOTIFY" -eq 0 ]]; then return 0; fi
  local title="${1:-host-avcısı}"
  local message="${2:-Scan completed.}"

  # macOS: osascript
  if [[ "$(uname -s)" == "Darwin" ]] && command -v osascript >/dev/null 2>&1; then
    osascript -e "display notification \"$message\" with title \"$title\" sound name \"Glass\"" 2>/dev/null || true
  # Linux: notify-send
  elif command -v notify-send >/dev/null 2>&1; then
    notify-send -u normal "$title" "$message" 2>/dev/null || true
  fi

  # Terminal bell (always, as fallback)
  printf '\a' 2>/dev/null || true
}

# ---------------- Colors ----------------
if [[ -t 1 ]]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YLW=$'\033[33m'; BLU=$'\033[34m'; MAG=$'\033[35m'; CYN=$'\033[36m'; ORG=$'\033[38;5;208m'; DIM=$'\033[2m'; RST=$'\033[0m'
else
  RED=""; GRN=""; YLW=""; BLU=""; MAG=""; CYN=""; ORG=""; DIM=""; RST=""
fi

have(){ command -v "$1" >/dev/null 2>&1; }

print_help(){
  awk '
    /^#===HELP_START===/ {show=1; next}
    /^#===HELP_END===/   {show=0; exit}
    show==1 { sub(/^# ?/, "", $0); print }
  ' "$0"
}

# Local report operations are dispatched before any engine checks.
VENDOR_FILE="$SCRIPT_DIR/mac-vendor.txt"

update_oui_database() {
  python3 -I "$SCRIPT_DIR/avci/bridge.py" update
}

finish_report() {
  python3 -I "$SCRIPT_DIR/avci/bridge.py" finish "$@"
}

normalize_oui() {
  # Clean OUI: converts any MAC to XX:XX:XX format (8 chars)
  # Handles colon (aa:bb:cc), dash (aa-bb-cc), and Cisco dot-notation (aabb.cc11.2233)
  local raw="$1"
  local upper; upper=$(echo "$raw" | tr '[:lower:]' '[:upper:]')
  # Cisco dot-notation: groups of 4 hex digits separated by dots → split to pairs
  if [[ "$upper" =~ ^[0-9A-F]{4}\.[0-9A-F]{4}\.[0-9A-F]{4}$ ]]; then
    local stripped; stripped="${upper//.}"
    printf "%s:%s:%s\n" "${stripped:0:2}" "${stripped:2:2}" "${stripped:4:2}"
    return
  fi
  local clean; clean=$(echo "$upper" | sed 's/[-.]/:/g')
  echo "$clean" | awk -F: '{printf("%02s:%02s:%02s\n", $1, $2, $3)}' | sed 's/ /0/g'
}

vendor_for_mac() {
  local mac="$1"
  [[ -z "$mac" || "$mac" == "-" ]] && { echo "-"; return; }

  local oui; oui="$(normalize_oui "$mac")"
  local src; src="${VENDOR_FILE:-./mac-vendor.txt}"

  [[ ! -f "$src" ]] && { echo "($oui)"; return; }
  [[ -n "${TMP_VENDOR_CACHE:-}" && -f "$TMP_VENDOR_CACHE" ]] && src="$TMP_VENDOR_CACHE"

  # Try matching XX:XX:XX OR XX-XX-XX
  local line; line=""
  line=$(grep -m1 -i "^${oui}" "$src" 2>/dev/null || true)
  if [[ -z "$line" ]]; then
    local oui_dash; oui_dash=${oui//:/-}
    line=$(grep -m1 -i "^${oui_dash}" "$src" 2>/dev/null || true)
  fi

  if [[ -n "$line" ]]; then
    # Strip OUI and show vendor (handles TAB or space delimiters)
    echo "$line" | sed -E 's/^[0-9A-Fa-f:,-]{6,12}[[:space:]]+//'
  else
    # Check for Randomized MAC (Locally Administered)
    # Second hex digit of the first byte must be 2, 6, A, or E
    if [[ "${oui:1:1}" =~ [26AEae] ]]; then
       echo "${YLW}Randomized MAC${RST}"
    else
       echo "($oui)"
    fi
  fi
}

case "${1:-}" in
  --vendor)
    if [[ $# -ne 2 ]] || ! [[ "$2" =~ ^([[:xdigit:]]{1,2}[:-]){2}[[:xdigit:]]{1,2}(([:-][[:xdigit:]]{1,2}){3})?$ || "$2" =~ ^[[:xdigit:]]{4}\.[[:xdigit:]]{4}\.[[:xdigit:]]{4}$ ]]; then
      echo "MAC veya OUI girin. Örnek 28:6F:B9" >&2
      exit 2
    fi
    [[ -f "$VENDOR_FILE" ]] || { echo "Üretici dosyası bulunamadı." >&2; exit 1; }
    vendor_for_mac "$2"
    exit 0 ;;
  --report-notify)
    send_notification "Host Avcısı" "Rapor kaydedildi."
    exit 0 ;;
  --report-output)
    shift
    finish_report 1 "$@"
    exit 0 ;;
esac

# Some distributions reserve "httpx" for the Python library's CLI.
HTTPX_BIN=httpx
if have httpx-toolkit; then HTTPX_BIN=httpx-toolkit; fi

check_deps() {
  local missing=()
  for cmd in nmap naabu rustscan "$HTTPX_BIN"; do
    if ! have "$cmd"; then missing+=("$cmd"); fi
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    # Only show if not updating OUI which is a specialized task
    echo "${YLW}[!] Warning: Missing recommended tools:${RST} ${RED}${missing[*]}${RST}"
    echo "${DIM}  Bağımlılık kontrolü: bash install.sh --check${RST}"
    echo
    if ! have nmap; then
      echo "${RED}❌ Critical: 'nmap' is required as the final fallback engine.${RST}"
      exit 1
    fi
  fi
}

# ---------------- Check Dependencies ----------------
# Only check if not just asking for help or OUI update
if [[ ! " $* " == *" --help "* && ! " $* " == *" -h "* && ! " $* " == *" --update-oui "* ]]; then
  check_deps
  # Vendor file check
  if [[ -z "$VENDOR_FILE" || ! -f "$VENDOR_FILE" ]]; then
    echo "${YLW}[!] Warning: MAC Vendor database (mac-vendor.txt) is missing.${RST}"
    echo "${DIM}    Vendor names will not be shown in the results.${RST}"
    echo -n "${CYN}    Would you like to download it now? (y/n): ${RST}"
    read -r -n 1 opt
    echo
    if [[ "$opt" == "y" || "$opt" == "Y" ]]; then
      update_oui_database
    else
      echo "${DIM}    Skipping... Use --update-oui later to fix this.${RST}"
    fi
    echo
  fi
fi

# ---------------- Defaults ----------------
SUBNET=""
ENGINE="auto"          # auto|naabu|rustscan|nmap
WARM_ARP=0
NO_INTEL=0
STEALTH=0
SAVE_CSV=0
NOTIFY=1

PORTS="22,80,111,139,443,445,623,902,903,1433,1521,2049,2375,2376,3000,3306,3389,5000,5001,5432,5480,5601,5985,5986,6161,6379,8006,8080,8081,8443,9090,9100,9200,9443,10000,11211,17988,17990"
PORTS_DEFAULT="$PORTS"
TOP100_PORTS="21,22,23,25,53,69,80,88,110,111,119,123,135,139,143,161,162,179,389,427,443,445,465,548,554,587,623,631,636,873,902,903,993,995,1080,1194,1433,1521,1723,1883,2049,2181,2375,2376,2379,2380,3000,3128,3260,3306,3389,3478,4369,4443,4505,4506,4789,5000,5001,5060,5061,5222,5353,5432,5480,5601,5672,5683,5900,5985,5986,6161,6379,6443,6881,7547,8000,8006,8080,8081,8088,8123,8443,8888,9000,9090,9092,9100,9200,9300,9418,9443,10000,10250,11211,15672,17988,17990,27017,32400"
WELL_KNOWN_PORTS="1-1023,1080,1194,1433,1521,1723,1883,2049,2181,2375,2376,2379,2380,3000,3128,3260,3306,3389,3478,4369,4443,4505,4506,4789,5000,5001,5060,5061,5222,5353,5432,5480,5601,5672,5683,5900,5985,5986,6161,6379,6443,6881,7547,8000,8006,8080,8081,8088,8123,8443,8888,9000,9090,9092,9100,9200,9300,9418,9443,10000,10250,11211,15672,17988,17990,27017,32400"
PORT_MODE="default"     # default|top100|well_known|custom
PORTS_CUSTOM=""
HTTPX_PORTS="80,443,3000,5000,5001,5480,5986,8006,8080,8081,8443,9443,10000,17988,17990"

RATE="3000"
HTTPX_TIMEOUT="3"
HTTPX_THREADS="50"
HTTPX_RATE_LIMIT=""
HTTPX_FOLLOW_REDIRECTS=0
NAABU_TIMEOUT="300"    # ms (per-probe timeout) - decreased for speed
NAABU_HARD_TIMEOUT=""  # auto-calculated if empty
RUSTSCAN_HARD_TIMEOUT="60" # seconds
RUSTSCAN_ULIMIT="2000" # macOS: 5000 can crash/abort; tune if needed
RUSTSCAN_BATCH_SIZE=""
RUSTSCAN_SCAN_ORDER="serial"
NMAP_TIMING="4"
NMAP_MIN_RATE="500"
NAABU_RETRIES="1"       # keep low to avoid long stalls
SHOW_PROGRESS=1         # show progress statistics (disable with --no-progress)

DEEP_IP=""
DEEP_JSON=0
OS_DETECT=0
NSE_PROFILE="standard"
SPEED_PROFILE="balanced"
TIMEOUT_LIMITS=0

# ---------------- Arg parsing (order-independent) ----------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) print_help; exit 0 ;;
    --engine) ENGINE="${2:-auto}"; shift 2 ;;
    --warm-arp) WARM_ARP=1; shift ;;
    --port-mode) PORT_MODE="${2:-default}"; shift 2 ;;
    --ports) PORTS_CUSTOM="${2:-}"; shift 2 ;;
    --rate) RATE="${2:-3000}"; shift 2 ;;
    --httpx-timeout) HTTPX_TIMEOUT="${2:-3}"; shift 2 ;;
    --httpx-threads) HTTPX_THREADS="${2:-50}"; shift 2 ;;
    --httpx-rate-limit) HTTPX_RATE_LIMIT="${2:-}"; shift 2 ;;
    --httpx-follow-redirects) HTTPX_FOLLOW_REDIRECTS=1; shift ;;
    --naabu-timeout) NAABU_TIMEOUT="${2:-1000}"; shift 2 ;;
    --naabu-hard-timeout) NAABU_HARD_TIMEOUT="${2:-}"; shift 2 ;;
    --naabu-retries) NAABU_RETRIES="${2:-1}"; shift 2 ;;
    --rustscan-timeout) RUSTSCAN_HARD_TIMEOUT="${2:-60}"; shift 2 ;;
    --rustscan-ulimit) RUSTSCAN_ULIMIT="${2:-2000}"; shift 2 ;;
    --rustscan-batch-size) RUSTSCAN_BATCH_SIZE="${2:-}"; shift 2 ;;
    --rustscan-scan-order) RUSTSCAN_SCAN_ORDER="${2:-serial}"; shift 2 ;;
    --nmap-timing) NMAP_TIMING="${2:-4}"; shift 2 ;;
    --nmap-min-rate) NMAP_MIN_RATE="${2:-500}"; shift 2 ;;
    --no-progress) SHOW_PROGRESS=0; shift ;;
    --no-intel) NO_INTEL=1; shift ;;
    --stealth) STEALTH=1; shift ;;
    --save) SAVE_CSV=1; shift ;;
    --deep) DEEP_IP="${2:-}"; shift 2 ;;
    --deep-json) DEEP_JSON=1; shift ;;
    --os-detect) OS_DETECT=1; shift ;;
    --nse-profile) NSE_PROFILE="${2:-standard}"; shift 2 ;;
    --speed-profile) SPEED_PROFILE="${2:-balanced}"; shift 2 ;;
    --timeout-limits) TIMEOUT_LIMITS=1; shift ;;
    --update-oui) update_oui_database; exit 0 ;;
    --) shift; break ;;
    -*) echo "Unknown option: $1"; echo; print_help; exit 1 ;;
    *)
      if [[ -z "$SUBNET" ]]; then SUBNET="$1"; shift
      else echo "Unknown arg: $1"; exit 1
      fi
      ;;
  esac
done

# Resolve the port mode before deep scan or any engine uses $PORTS.
case "$PORT_MODE" in
  default)
    if [[ -n "$PORTS_CUSTOM" ]]; then
      PORTS="$PORTS_CUSTOM"
      PORT_MODE="custom"
    else
      PORTS="$PORTS_DEFAULT"
    fi
    ;;
  custom)
    if [[ -z "$PORTS_CUSTOM" ]]; then
      echo "❌ --port-mode custom requires --ports <list>"; exit 1
    fi
    PORTS="$PORTS_CUSTOM"
    ;;
  top100) PORTS="$TOP100_PORTS" ;;
  well_known) PORTS="$WELL_KNOWN_PORTS" ;;
  *)
    echo "❌ Unknown port mode: $PORT_MODE (use default|top100|well_known|custom)"; exit 1
    ;;
esac

is_ip(){ [[ "${1:-}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

is_deep_target(){
  local target="${1:-}"
  if [[ "$target" == */* ]]; then
    is_ip "${target%/*}" && [[ "${target#*/}" =~ ^([0-9]|[12][0-9]|3[0-2])$ ]]
  else
    is_ip "$target"
  fi
}

if [[ -n "$DEEP_IP" ]]; then
  if ! is_deep_target "$DEEP_IP"; then
    echo "❌ --deep expects an IP or CIDR (e.g. --deep 10.252.10.122 or --deep 192.168.1.0/24)"; exit 1
  fi
fi

if [[ -z "$SUBNET" && -z "$DEEP_IP" ]]; then
  echo "❌ Subnet required. Example: ./host_avcisi.sh 10.252.10.0/24"; exit 1
fi


# A private workspace also covers files created in subshells and pipelines.
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/host-avcisi.XXXXXXXX")"
readonly RUN_DIR
trap 'rm -rf -- "$RUN_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# The report bridge receives only these explicit fields, never argv or credentials.
run_file="$RUN_DIR/scan.info"
note_run() { printf '%s\0' "$@" >> "$run_file"; }
report_start() {
  note_run started "$(date -u +%Y-%m-%dT%H:%M:%SZ)" mode "$1" ui "$_report_options"
}
note_run privilege "$([[ "$EUID" == 0 ]] && echo root || echo user)" \
  progress "$SHOW_PROGRESS" notifications "$NOTIFY" httpx_bin "$HTTPX_BIN" \
  engine "$ENGINE" port_mode "$PORT_MODE" ports "$PORTS_CUSTOM" warm_arp "$WARM_ARP" \
  intel "$((1 - NO_INTEL))" httpx_timeout "$HTTPX_TIMEOUT" httpx_threads "$HTTPX_THREADS" \
  httpx_rate_limit "$HTTPX_RATE_LIMIT" follow_redirects "$HTTPX_FOLLOW_REDIRECTS" \
  rate "$RATE" naabu_timeout "$NAABU_TIMEOUT" naabu_retries "$NAABU_RETRIES" \
  naabu_hard_timeout "$NAABU_HARD_TIMEOUT" rustscan_timeout "$RUSTSCAN_HARD_TIMEOUT" \
  rustscan_ulimit "$RUSTSCAN_ULIMIT" rustscan_batch_size "$RUSTSCAN_BATCH_SIZE" \
  rustscan_scan_order "$RUSTSCAN_SCAN_ORDER" nmap_timing "$NMAP_TIMING" nmap_min_rate "$NMAP_MIN_RATE" \
  os_detect "$OS_DETECT" nse_profile "$NSE_PROFILE" speed_profile "$SPEED_PROFILE" timeout_limits "$TIMEOUT_LIMITS"
note_run effective 1

# ---------------- Timeout helper (pipe-friendly) ----------------
# Streams stdout in real-time so pipe chains work correctly.
# Uses start_new_session=True so the child gets its own process group,
# preventing os.killpg from killing the parent script.
# Usage: run_with_timeout <seconds> <cmd...>
# Exit code 124 = timeout reached.
run_with_timeout() {
  local secs="$1"; shift
  python3 - "$secs" "$@" <<'PY'
import subprocess, sys, signal, os

secs = float(sys.argv[1])
cmd  = sys.argv[2:]

try:
    p = subprocess.Popen(cmd, stdout=sys.stdout, stderr=sys.stderr,
                         start_new_session=True)
except FileNotFoundError:
    sys.stderr.write(f"run_with_timeout: command not found: {cmd[0]}\n")
    raise SystemExit(127)

try:
    rc = p.wait(timeout=secs)
    raise SystemExit(rc)
except subprocess.TimeoutExpired:
    # Child is in its own session/pgid — safe to killpg without hitting parent
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        p.terminate()
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            p.kill()
        p.wait()
    raise SystemExit(124)
PY
}

# Timeout wrapper that captures stdout to a file (for tools whose output we parse).
# Uses start_new_session=True so the child gets its own process group.
# Usage: run_with_timeout_capture <seconds> <outfile> <cmd...>
# Exit code 124 = timeout reached; partial output is still written to outfile.
run_with_timeout_capture() {
  local secs="$1" outfile="$2"; shift 2
  python3 - "$secs" "$outfile" "$@" <<'PY'
import subprocess, sys, signal, os

secs    = float(sys.argv[1])
outfile = sys.argv[2]
cmd     = sys.argv[3:]

try:
    with open(outfile, 'w') as fout:
        p = subprocess.Popen(cmd, stdout=fout, stderr=sys.stderr,
                             start_new_session=True)
        try:
            rc = p.wait(timeout=secs)
            raise SystemExit(rc)
        except subprocess.TimeoutExpired:
            # Child is in its own session — safe to killpg
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    p.kill()
                p.wait()
            raise SystemExit(124)
except FileNotFoundError:
    sys.stderr.write(f"run_with_timeout: command not found: {cmd[0]}\n")
    raise SystemExit(127)
PY
}


# Use the same monotonic clock as the report writer, independent of wall-clock changes.
scan_clock() {
  python3 -I "$SCRIPT_DIR/avci/metrics.py"
}

# Nmap writes its own packet counters to stdout, even with an XML report.
# Keep just the final counter line from successful invocations in this run.
NMAP_STATS="$RUN_DIR/nmap.stats"
measured_nmap() {
  local runner="$1" footer="$RUN_DIR/nmap.footer"
  shift
  : > "$footer"
  "$runner" -v "$@" | LC_ALL=C FOOTER="$footer" MACS="$RUN_DIR/nmap.macs" VERSION="$RUN_DIR/scan.version" awk '
    /^Starting Nmap [0-9]/ { print $3 > ENVIRON["VERSION"] }
    { print }
    /^Nmap scan report for / {
      host = $NF
      gsub(/[()]/, "", host)
      if (host !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) host = ""
    }
    /^MAC Address: / && host {
      print "? (" host ") at " tolower($3) >> ENVIRON["MACS"]
    }
    NF { previous = last; last = $0 }
    END {
      if (previous ~ /^Nmap done: .* scanned in [0-9.]+ seconds$/ &&
          last ~ /^[[:space:]]*Raw packets sent:/ && length(last) < 160)
        print last > ENVIRON["FOOTER"]
    }
  ' || return $?
  if [[ -s "$footer" ]]; then
    cat "$footer" >> "$NMAP_STATS"
  fi
}

# ---------------- Deep confirm ----------------
DEEP_SUDO_PW=""
NSE_BASE_SCRIPTS="http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey"
case "$NSE_PROFILE" in
  standard) DEEP_NMAP_SCRIPTS="$NSE_BASE_SCRIPTS" ;;
  discovery) DEEP_NMAP_SCRIPTS="$NSE_BASE_SCRIPTS,discovery" ;;
  vuln) DEEP_NMAP_SCRIPTS="$NSE_BASE_SCRIPTS,vuln" ;;
  auth) DEEP_NMAP_SCRIPTS="$NSE_BASE_SCRIPTS,auth" ;;
  full) DEEP_NMAP_SCRIPTS="$NSE_BASE_SCRIPTS,discovery,vuln,auth" ;;
  *) echo "❌ Unknown NSE profile: $NSE_PROFILE (use standard|discovery|vuln|auth|full)" >&2; exit 1 ;;
esac
DEEP_BASE_ARGS=(-sS -sV -Pn)
case "$SPEED_PROFILE" in
  balanced)
    DEEP_NMAP_ARGS=("${DEEP_BASE_ARGS[@]}" -T"$NMAP_TIMING" --min-rate "$NMAP_MIN_RATE"
                    --script "$DEEP_NMAP_SCRIPTS")
    if [[ "$TIMEOUT_LIMITS" -eq 1 ]]; then
      DEEP_NMAP_ARGS+=(--script-timeout 60s --host-timeout 300s)
    fi
    ;;
  aggressive)
    DEEP_NMAP_ARGS=("${DEEP_BASE_ARGS[@]}" -T4 --min-rate 3000 --max-retries 1
                    --script "$DEEP_NMAP_SCRIPTS")
    if [[ "$TIMEOUT_LIMITS" -eq 1 ]]; then
      DEEP_NMAP_ARGS+=(--script-timeout 20s --host-timeout 120s)
    fi
    ;;
  low_trace)
    DEEP_NMAP_ARGS=("${DEEP_BASE_ARGS[@]}" -T2 --version-light --max-retries 1
                    --script "$DEEP_NMAP_SCRIPTS")
    if [[ "$TIMEOUT_LIMITS" -eq 1 ]]; then
      DEEP_NMAP_ARGS+=(--script-timeout 60s --host-timeout 300s)
    fi
    ;;
  *) echo "❌ Unknown speed profile: $SPEED_PROFILE (use balanced|aggressive|low_trace)" >&2; exit 1 ;;
esac
if [[ "$OS_DETECT" -eq 1 ]]; then
  DEEP_NMAP_ARGS+=(-O --osscan-guess)
fi

# Shared HTTPX argument builder for the normal and deep intel phases.
HTTPX_ARGS=()
build_httpx_args() {
  HTTPX_ARGS=( -silent -json -title -status-code -tech-detect -tls-grab
               -threads "$HTTPX_THREADS" -timeout "$HTTPX_TIMEOUT" )
  if [[ -n "$HTTPX_RATE_LIMIT" ]]; then
    HTTPX_ARGS+=( -rl "$HTTPX_RATE_LIMIT" )
  fi
  if [[ "$HTTPX_FOLLOW_REDIRECTS" -eq 1 ]]; then
    HTTPX_ARGS+=( -follow-redirects )
  fi
}

# Optional UI events stay in this run's private directory, outside report output.
panel_event() {
  if [[ "${HOST_AVCISI_PANEL:-0}" == 1 ]]; then
    printf '%s\n' "$1" >> "$RUN_DIR/panel.events" || true
  fi
}

# Keep periodic dispatch statistics separate from per-URL JSON results.
run_httpx() {
  note_run stage httpx httpx_threads "$HTTPX_THREADS" httpx_timeout "$HTTPX_TIMEOUT" \
    httpx_rate_limit "$HTTPX_RATE_LIMIT" follow_redirects "$HTTPX_FOLLOW_REDIRECTS"
  local urls="$1" output="$2" stats=/dev/null rc=0
  local -a display=()
  if [[ "${HOST_AVCISI_PANEL:-0}" == 1 && "$SHOW_PROGRESS" == 1 ]]; then
    local help
    help="$("$HTTPX_BIN" -h 2>&1 || true)"
    if [[ "$help" == *" -probe "* ]]; then
      display+=(-probe)
    fi
    if [[ "$help" == *"-stats-interval"* ]]; then
      display+=(-stats -stats-interval 1)
      stats="$RUN_DIR/httpx.stats"
    fi
    panel_event "web ${urls##*/} ${output##*/}"
  fi
  "$HTTPX_BIN" "${HTTPX_ARGS[@]}" "${display[@]}" -l "$urls" > "$output" 2>"$stats" || rc=$?
  panel_event "web_done $rc"
}

# Normalize the current deep scan's HTTPX responses into the same TSV format
# the normal scan consumes. Only ports observed in this run's Nmap XML files
# are sent to HTTPX; older reports are never read.
DEEP_WEB_TSV=""
deep_httpx_run() {
  DEEP_WEB_TSV=""
  if [[ "$NO_INTEL" -eq 1 ]]; then
    return 0
  fi
  if ! have "$HTTPX_BIN"; then
    echo "${YLW}[!] httpx not found; deep scan continues without HTTPX intel.${RST}" >&2
    return 0
  fi
  local urls_file json_file tsv_file
  urls_file="$(mktemp "$RUN_DIR/sh_deep_urls.XXXXXX")"
  json_file="$(mktemp "$RUN_DIR/sh_deep_httpxjson.XXXXXX")"
  tsv_file="$(mktemp "$RUN_DIR/sh_deep_httpx.XXXXXX")"
  : > "$urls_file"
  python3 - "$urls_file" "$@" <<'PY'
import sys
import xml.etree.ElementTree as ET

out_path, paths = sys.argv[1], sys.argv[2:]
# Keep the same scheme choice as the normal scan for its web port set.
known = {80: "http", 443: "https", 3000: "http", 5000: "http", 5001: "https",
         5480: "https", 5986: "http", 8006: "http", 8080: "http", 8081: "http",
         8443: "https", 9443: "https", 10000: "http", 17988: "https", 17990: "https"}
urls = set()
for path in paths:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        continue
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        ip = next((address.get("addr") for address in host.findall("address")
                   if address.get("addrtype") == "ipv4"), None)
        if not ip:
            continue
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            if (port.get("protocol") or "tcp").lower() != "tcp":
                continue
            try:
                number = int(port.get("portid") or 0)
            except ValueError:
                continue
            if not 1 <= number <= 65535:
                continue
            service = port.find("service")
            name = ((service.get("name") if service is not None else "") or "").lower()
            tunnel = ((service.get("tunnel") if service is not None else "") or "").lower()
            if number not in known and "http" not in name and tunnel != "ssl":
                continue
            scheme = known.get(number) or ("https" if tunnel == "ssl" else "http")
            hostport = ip if (scheme == "http" and number == 80) or (scheme == "https" and number == 443) else f"{ip}:{number}"
            urls.add(f"{scheme}://{hostport}")
with open(out_path, "w", encoding="utf-8") as stream:
    for url in sorted(urls):
        stream.write(url + "\n")
PY
  if [[ -s "$urls_file" ]]; then
    echo "${BLU}[*] Intel scan (httpx) on $(wc -l < "$urls_file" | tr -d ' ') url(s)...${RST}" >&2
    build_httpx_args
    run_httpx "$urls_file" "$json_file"
    python3 -I "$SCRIPT_DIR/avci/bridge.py" web < "$json_file" > "$tsv_file"
  fi
  # The panel may still be reading the final records. RUN_DIR is removed on exit.
  if [[ "${HOST_AVCISI_PANEL:-0}" != 1 ]]; then rm -f "$urls_file" "$json_file" || true; fi
  DEEP_WEB_TSV="$tsv_file"
}

deep_run_nmap() {
  # Record the profile actually passed to the analysis stage once per run.
  if [[ ! -f "$RUN_DIR/analysis.started" ]]; then
    : > "$RUN_DIR/analysis.started"
    note_run stage nmap speed_profile "$SPEED_PROFILE" nse_profile "$NSE_PROFILE" os_detect "$OS_DETECT" timeout_limits "$TIMEOUT_LIMITS"
    local arg previous=""
    for arg in "${DEEP_NMAP_ARGS[@]}"; do
      if [[ "$arg" == -T[0-5] ]]; then note_run nmap_timing "${arg#-T}"; fi
      if [[ "$previous" == --min-rate ]]; then note_run nmap_min_rate "$arg"; fi
      previous="$arg"
    done
  fi
  if [[ "$EUID" -ne 0 ]] && have sudo; then
    note_run privilege sudo
    if [[ "${HOST_AVCISI_SUDO_STDIN:-0}" == "1" ]]; then
      printf '%s\n' "${DEEP_SUDO_PW:-}" | sudo -S -p "" nmap "$@"
    else
      sudo nmap "$@"
    fi
  else
    nmap "$@"
  fi
}

DEEP_PANEL_ARGS=()
if [[ "${HOST_AVCISI_PANEL:-0}" == 1 && "$DEEP_JSON" == 1 ]]; then
  DEEP_PANEL_ARGS=(--stats-every 2s)
fi

deep_fingerprint() {
  note_run attempt nmap
  local ip="$1"
  if ! have nmap; then
    echo "❌ nmap not found. Install: brew install nmap"; exit 1
  fi
  # Deep scan covers the same port list as a normal scan and adds service,
  # HTTP-header, TLS-certificate, banner and SSH-hostkey discovery.
  if [[ "$DEEP_JSON" -eq 1 ]]; then
    local xml_file
    xml_file="$(mktemp "$RUN_DIR/sh_deep.XXXXXX")"
    local err_file
    err_file="$(mktemp "$RUN_DIR/sh_deep_err.XXXXXX")"
    panel_event "batch ${xml_file##*/}"
    if ! measured_nmap deep_run_nmap "${DEEP_NMAP_ARGS[@]}" "${DEEP_PANEL_ARGS[@]}" -p "$PORTS" -oX "$xml_file" "$ip" >/dev/null 2>"$err_file"; then
      if [[ -s "$err_file" ]]; then
        grep -v 'NSOCK ERROR' "$err_file" >&2 || true
      fi
      echo "❌ nmap deep scan failed" >&2
      rm -f "$xml_file" "$err_file" || true
      exit 1
    fi
    panel_event analyzed
    deep_httpx_run "$xml_file"
    panel_event report
    HOST_AVCISI_RUN_FILE="$run_file" HOST_AVCISI_DEEP_WEB="$DEEP_WEB_TSV" python3 -I "$SCRIPT_DIR/avci/bridge.py" deep "$xml_file" "$ip" "$PORT_MODE" "$PORTS" "$SCAN_START_NS" "$NMAP_STATS"
    rm -f "$xml_file" "$err_file" || true
    return 0
  fi
  echo "${CYN}▶ deep scan${RST} ${YLW}${ip}${RST}"
  echo "${DIM}  nmap -sV + scripts (http-title, http-headers, ssl-cert, banner, ssh-hostkey)${RST}"
  echo
  measured_nmap deep_run_nmap "${DEEP_NMAP_ARGS[@]}" -p "$PORTS" "$ip"
}

deep_with_engine() {
  local target="$1" engine="$2"
  note_run attempt "$engine"
  if [[ "$engine" == naabu ]]; then
    note_run naabu_hard_timeout "${NAABU_HARD_TIMEOUT:-450}" rate "$RATE" naabu_retries "$NAABU_RETRIES" naabu_timeout "$NAABU_TIMEOUT"
  else
    note_run rustscan_timeout "$RUSTSCAN_HARD_TIMEOUT" rustscan_ulimit "$RUSTSCAN_ULIMIT" \
      rustscan_scan_order "$RUSTSCAN_SCAN_ORDER" rustscan_batch_size "$RUSTSCAN_BATCH_SIZE"
  fi
  if ! have nmap; then
    echo "❌ nmap not found. Install: brew install nmap" >&2
    exit 1
  fi
  local work_dir raw map xml_list host ports xml rc
  work_dir="$(mktemp -d "$RUN_DIR/deep.XXXXXX")"
  raw="$work_dir/ports.txt"
  map="$work_dir/hosts.tsv"
  xml_list="$work_dir/xml.list"
  : > "$raw"
  : > "$map"
  : > "$xml_list"
  if [[ "$engine" == "rustscan" ]]; then
    if ! have rustscan; then
      echo "❌ rustscan not found. Install: brew install rustscan" >&2
      exit 1
    fi
    local -a rs_args=(-a "$target" -p "$PORTS" --ulimit "$RUSTSCAN_ULIMIT"
                      --host-port --no-banner --scan-order "$RUSTSCAN_SCAN_ORDER")
    if [[ -n "$RUSTSCAN_BATCH_SIZE" ]]; then
      rs_args+=(-b "$RUSTSCAN_BATCH_SIZE")
    fi
    if [[ "$(uname -s)" == "Linux" && "$EUID" -eq 0 ]]; then
      rs_args+=(--scan-type syn)
    fi
    panel_event "discovery rustscan ${work_dir##*/}"
    set +e
    run_with_timeout_capture "$RUSTSCAN_HARD_TIMEOUT" "$raw" rustscan "${rs_args[@]}" 2>/dev/null
    rc=$?
    set -e
    if [[ "$rc" -ne 0 && ! -s "$raw" ]]; then
      echo "${YLW}[!] rustscan deep pre-scan failed (rc=$rc); falling back to nmap.${RST}" >&2
      deep_fingerprint "$target"
      return
    fi
  else
    if ! have naabu; then
      echo "❌ naabu not found. Install: brew install naabu" >&2
      exit 1
    fi
    local -a naabu_args=(-host "$target" -p "$PORTS" -rate "$RATE"
                         -timeout "$NAABU_TIMEOUT" -retries "$NAABU_RETRIES" -json)
    local status_log=/dev/null
    if [[ "${HOST_AVCISI_PANEL:-0}" == 1 && "$DEEP_JSON" == 1 && "$SHOW_PROGRESS" == 1 ]] &&
       [[ "$(naabu -h 2>&1)" == *"-metrics-port"* ]]; then
      # Naabu announces the actual loopback port on stderr, including port conflicts.
      naabu_args+=(-metrics-port 63636)
      status_log="$work_dir/naabu.log"
    else
      naabu_args+=(-silent)
    fi
    panel_event "discovery naabu ${work_dir##*/}"
    set +e
    run_with_timeout_capture "${NAABU_HARD_TIMEOUT:-450}" "$raw" naabu "${naabu_args[@]}" 2>"$status_log"
    rc=$?
    set -e
    if [[ "$rc" -ne 0 && ! -s "$raw" ]]; then
      if have rustscan; then
        echo "${YLW}[!] naabu deep pre-scan failed (rc=$rc); falling back to rustscan.${RST}" >&2
        deep_with_engine "$target" "rustscan"
        return
      fi
      echo "${YLW}[!] naabu deep pre-scan failed (rc=$rc); falling back to nmap.${RST}" >&2
      deep_fingerprint "$target"
      return
    fi
  fi
  python3 - "$raw" "$engine" > "$map" <<'PY'
import json, re, sys
from collections import defaultdict
path, engine = sys.argv[1], sys.argv[2]
open_ports = defaultdict(set)
with open(path, encoding='utf-8', errors='ignore') as stream:
    for line in stream:
        line = line.strip()
        if not line:
            continue
        if engine == 'naabu':
            try:
                obj = json.loads(line)
                ip, port = obj.get('ip'), obj.get('port')
                if ip and port:
                    open_ports[ip].add(int(port))
            except Exception:
                pass
        else:
            m = re.search(r'(?:Open\s+)?(\d+\.\d+\.\d+\.\d+):(\d+)', line)
            if m:
                open_ports[m.group(1)].add(int(m.group(2)))
for ip in sorted(open_ports, key=lambda s: tuple(int(x) for x in s.split('.'))):
    ports = ','.join(str(p) for p in sorted(open_ports[ip]))
    print(f"{ip}\t{ports}")
PY
  panel_event "queue ${work_dir##*/}"
  while IFS=$'\t' read -r host ports; do
    [[ -z "$host" || -z "$ports" ]] && continue
    if [[ "$DEEP_JSON" -eq 1 ]]; then
      xml="$work_dir/${host}.xml"
      panel_event "active ${xml##*/}"
      if measured_nmap deep_run_nmap "${DEEP_NMAP_ARGS[@]}" "${DEEP_PANEL_ARGS[@]}" -p "$ports" -oX "$xml" "$host" >/dev/null 2>/dev/null; then
        [[ -s "$xml" ]] && printf '%s\n' "$xml" >> "$xml_list"
        panel_event "result ${xml##*/}"
      else
        panel_event failed
      fi
    else
      echo "${CYN}▶ deep scan${RST} ${YLW}${host}${RST} ${DIM}(${engine} → nmap, port: ${ports})${RST}"
      measured_nmap deep_run_nmap "${DEEP_NMAP_ARGS[@]}" -p "$ports" "$host"
    fi
  done < "$map"
  if [[ "$DEEP_JSON" -eq 1 ]]; then
    panel_event analyzed
    local -a xml_files=()
    if [[ -s "$xml_list" ]]; then
      while IFS= read -r xml; do
        [[ -n "$xml" ]] && xml_files+=("$xml")
      done < "$xml_list"
    fi
    DEEP_WEB_TSV=""
    if [[ ${#xml_files[@]} -gt 0 ]]; then
      deep_httpx_run "${xml_files[@]}"
    fi
    panel_event report
    HOST_AVCISI_RUN_FILE="$run_file" HOST_AVCISI_DEEP_WEB="$DEEP_WEB_TSV" python3 -I "$SCRIPT_DIR/avci/bridge.py" deep-merge "$xml_list" "$target" "$PORT_MODE" "$PORTS" "$SCAN_START_NS" "$NMAP_STATS"
  fi
}

if [[ -n "$DEEP_IP" ]]; then
  if [[ "$EUID" -ne 0 && "${HOST_AVCISI_SUDO_STDIN:-0}" == "1" ]]; then
    IFS= read -r DEEP_SUDO_PW || true
  fi
  if [[ "$ENGINE" == "auto" ]]; then
    if have naabu; then ENGINE="naabu"
    elif have rustscan; then ENGINE="rustscan"
    else ENGINE="nmap"
    fi
  fi
  report_start deep
  SCAN_START_NS="$(scan_clock)"
  case "$ENGINE" in
    nmap) deep_fingerprint "$DEEP_IP" ;;
    rustscan|naabu) deep_with_engine "$DEEP_IP" "$ENGINE" ;;
    *) echo "❌ Unknown engine: $ENGINE (use auto|naabu|rustscan|nmap)" >&2; exit 1 ;;
  esac
  if [[ "$DEEP_JSON" -ne 1 ]]; then
    python3 -I "$SCRIPT_DIR/avci/bridge.py" metrics "$SCAN_START_NS" "$NMAP_STATS"
  fi
  exit 0
fi

# ---------------- Engine selection ----------------
if [[ "$ENGINE" == "auto" ]]; then
  if have naabu; then ENGINE="naabu"
  elif have rustscan; then ENGINE="rustscan"
  else ENGINE="nmap"
  fi
fi

# ---------------- Count hosts in subnet for dynamic timeout ----------------
count_subnet_hosts() {
  local subnet="$1"
  if [[ "$subnet" == *"/"* ]]; then
    local cidr="${subnet##*/}"
    if [[ "$cidr" =~ ^[0-9]+$ ]] && [[ "$cidr" -ge 0 && "$cidr" -le 32 ]]; then
      local hosts=$(( (1 << (32 - cidr)) ))
      # /32 = single host, /31 = point-to-point (2 usable), /30+ subtract net+broadcast
      if [[ "$cidr" -eq 32 ]]; then hosts=1
      elif [[ "$cidr" -eq 31 ]]; then : # 2 usable, no change
      elif [[ "$hosts" -gt 2 ]]; then hosts=$((hosts - 2))
      fi
      echo "$hosts"
      return
    fi
  fi
  # single host or unparseable
  echo "1"
}

# Count concrete ports, including ranges like 1-1023.
count_ports() {
  python3 - "$1" <<'PY'
import sys
total = 0
for part in sys.argv[1].split(","):
    part = part.strip()
    if not part:
        continue
    if "-" in part:
        start, end = part.split("-", 1)
        total += int(end) - int(start) + 1
    else:
        total += 1
print(total)
PY
}

# ---------------- Stealth Adjustments ----------------
# Low-and-slow profile: cap user-supplied aggressive values instead of letting
# them leak into the stealth scan. Applies before timeout calculation.
if [[ "$STEALTH" -eq 1 ]]; then
  if [[ ! "$RATE" =~ ^[0-9]+$ ]] || (( RATE > 150 )); then RATE="150"; fi
  if [[ ! "$HTTPX_THREADS" =~ ^[0-9]+$ ]] || (( HTTPX_THREADS > 2 )); then HTTPX_THREADS="2"; fi
  if [[ ! "$HTTPX_TIMEOUT" =~ ^[0-9]+$ ]] || (( HTTPX_TIMEOUT < 5 )); then HTTPX_TIMEOUT="5"; fi
  if [[ ! "$HTTPX_RATE_LIMIT" =~ ^[0-9]+$ ]] || (( HTTPX_RATE_LIMIT > 5 )); then HTTPX_RATE_LIMIT="5"; fi
  if [[ ! "$NAABU_RETRIES" =~ ^[0-9]+$ ]] || (( NAABU_RETRIES > 1 )); then NAABU_RETRIES="1"; fi
  if [[ ! "$NMAP_TIMING" =~ ^[0-5]$ ]] || (( NMAP_TIMING > 2 )); then NMAP_TIMING="2"; fi
  HTTPX_FOLLOW_REDIRECTS=0
fi

# Auto-calculate naabu hard timeout if not set (after stealth caps RATE)
if [[ -z "$NAABU_HARD_TIMEOUT" ]]; then
  _host_count="$(count_subnet_hosts "$SUBNET")"
  _port_count="$(count_ports "$PORTS")"
  # Formula: (hosts × ports) / rate × 5 safety margin, minimum 90s, max 450s
  _probes=$((_host_count * _port_count))
  _calc_timeout=$(( (_probes / ${RATE:-3000}) * 5 + 60 ))
  [[ "$_calc_timeout" -lt 90 ]] && _calc_timeout=90
  [[ "$_calc_timeout" -gt 450 ]] && _calc_timeout=450
  NAABU_HARD_TIMEOUT="$_calc_timeout"
  unset _host_count _port_count _probes _calc_timeout
fi

# ---------------- Announce ----------------
BANNER_ART=$(cat <<'EOF'
░█░█░█▀█░█▀▀░▀█▀░░░░░█▀█░█░█░█▀▀░▀█▀░█▀▀░▀█▀
░█▀█░█░█░▀▀█░░█░░▄▄▄░█▀█░▀▄▀░█░░░░█░░▀▀█░░█░
░▀░▀░▀▀▀░▀▀▀░░▀░░░░░░▀░▀░░▀░░▀▀▀░▀▀▀░▀▀▀░▀▀▀
EOF
)
echo "${ORG}${BANNER_ART}${RST}"
echo " "
echo "${RED}github@goktugorgn${RST}"
if [[ "$STEALTH" -eq 1 ]]; then
  echo "${ORG}▶ host-avcisi${RST}  subnet=${YLW}${SUBNET}${RST}  ${RED}[Düşük Trafik Modu]${RST}"
else
  echo "${ORG}▶ host-avcisi${RST}  subnet=${YLW}${SUBNET}${RST}"
fi
_port_total="$(count_ports "$PORTS")"
if [[ "$PORT_MODE" == "top100" || "$PORT_MODE" == "well_known" ]]; then
  echo "  ${ORG}engine=${RST}${YLW}${ENGINE}${RST}  ${ORG}port_mode=${RST}${YLW}${PORT_MODE}${RST} (${_port_total} port)"
else
  echo "  ${ORG}engine=${RST}${YLW}${ENGINE}${RST}  ${ORG}port_mode=${RST}${YLW}${PORT_MODE}${RST}  ${ORG}ports=${RST}${YLW}${PORTS}${RST}"
fi

if [[ "$ENGINE" == "naabu" ]]; then
  if [[ "$STEALTH" -eq 1 ]]; then
    echo "  ${ORG}naabu:${RST} rate=${YLW}${RATE}${RST} timeout=${YLW}${NAABU_TIMEOUT}ms${RST} retries=${YLW}${NAABU_RETRIES}${RST} hard_timeout=${YLW}${NAABU_HARD_TIMEOUT}s${RST} scan=${YLW}$([[ "$EUID" -eq 0 ]] && echo SYN || echo CONNECT)${RST} threads=${YLW}1${RST}"
  else
    echo "  ${ORG}naabu:${RST} rate=${YLW}${RATE}${RST} timeout=${YLW}${NAABU_TIMEOUT}ms${RST} retries=${YLW}${NAABU_RETRIES}${RST} hard_timeout=${YLW}${NAABU_HARD_TIMEOUT}s${RST}"
  fi
elif [[ "$ENGINE" == "rustscan" ]]; then
  if [[ "$STEALTH" -eq 1 ]]; then
    echo "  ${ORG}rustscan:${RST} timeout=${YLW}${RUSTSCAN_HARD_TIMEOUT}s${RST} ulimit=${YLW}${RUSTSCAN_ULIMIT}${RST} batch=${YLW}<=256${RST} order=${YLW}random${RST} tries=${YLW}1${RST} scripts=${YLW}none${RST}"
  else
    echo "  ${ORG}rustscan:${RST} timeout=${YLW}${RUSTSCAN_HARD_TIMEOUT}s${RST} ulimit=${YLW}${RUSTSCAN_ULIMIT}${RST} batch=${YLW}${RUSTSCAN_BATCH_SIZE:-auto}${RST} order=${YLW}${RUSTSCAN_SCAN_ORDER}${RST}"
  fi
elif [[ "$ENGINE" == "nmap" ]]; then
  if [[ "$STEALTH" -eq 1 ]]; then
    echo "  ${ORG}nmap:${RST} timing=${YLW}T${NMAP_TIMING}${RST} delay=${YLW}1s${RST} retries=${YLW}1${RST} min_rate=${YLW}off${RST} scan=${YLW}$([[ "$EUID" -eq 0 ]] && echo SYN-frag || echo CONNECT)${RST}"
  else
    echo "  ${ORG}nmap:${RST} timing=${YLW}T${NMAP_TIMING}${RST} min_rate=${YLW}${NMAP_MIN_RATE}/s${RST}"
  fi
fi

if [[ -f "$VENDOR_FILE" ]]; then
  echo "  ${ORG}mac-vendor=${RST}${YLW}${VENDOR_FILE}${RST}"
else
  echo "  ${ORG}mac-vendor=${RST}${DIM}not found (optional)${RST}"
fi

_httpx_rl_display="${HTTPX_RATE_LIMIT:-150}"
if [[ -z "$HTTPX_RATE_LIMIT" && "$STEALTH" -eq 1 ]]; then _httpx_rl_display=5; fi

if [[ "$NO_INTEL" -eq 0 ]]; then
  if have "$HTTPX_BIN"; then
    if [[ "$STEALTH" -eq 1 ]]; then
      echo "  ${ORG}intel=${RST}${YLW}httpx${RST} (timeout=${YLW}${HTTPX_TIMEOUT}s${RST} threads=${YLW}${HTTPX_THREADS}${RST} rate_limit=${YLW}${_httpx_rl_display}${RST} retries=${YLW}0${RST} random_agent=${YLW}on${RST})"
    else
      echo "  ${ORG}intel=${RST}${YLW}httpx${RST} (timeout=${YLW}${HTTPX_TIMEOUT}s${RST} threads=${YLW}${HTTPX_THREADS}${RST} rate_limit=${YLW}${_httpx_rl_display}${RST})"
    fi
  else
    echo "  ${ORG}intel=${RST}${RED}httpx not found → disabled${RST}"
    NO_INTEL=1
  fi
else
  echo "  ${ORG}intel=${RST}${DIM}off${RST}"
fi
echo

# ---------------- Host discovery (fast ping sweep via nmap if available) ----------------
if [[ "$STEALTH" == 1 ]]; then report_start low_traffic; else report_start normal; fi
note_run warm_arp "$WARM_ARP"
SCAN_START_NS="$(scan_clock)"
step_progress 1 "Discovering alive hosts"
echo
arp_snapshot() {
  arp -an 2>/dev/null || true
}
EARLY_ARP="$(arp_snapshot)"
HOSTS=()
if [[ "$STEALTH" -eq 1 ]]; then
  echo "${YLW}[!] Düşük Trafik Modu · ARP önbelleği kullanılıyor...${RST}"
  
  if [[ "$WARM_ARP" -eq 1 ]]; then
    echo "${BLU}[*] Warming ARP cache for entire subnet (Randomized)...${RST}"
    if have nmap; then
      # ARP-only discovery: no ICMP decoys or fragmentation, so it stays local
      # and quiet. Randomize host order to avoid a predictable sweep.
      note_run stage nmap
      measured_nmap nmap -sn -PR -T2 --max-retries 1 --randomize-hosts "$SUBNET" >/dev/null 2>&1
    else
      # Portable randomized ping sweep
      _prefix="${SUBNET%.*}."
      for i in $(seq 1 254 | sort -R); do
        ping -c 1 -W 1 "${_prefix}${i}" >/dev/null 2>&1 &
        [[ $((i % 20)) -eq 0 ]] && sleep 0.2
      done
      wait
    fi
  fi

  # Gather from ARP table (arp -an is faster/no DNS)
  while IFS= read -r line; do
    _ip=$(echo "$line" | grep -oE "\b([0-9]{1,3}\.){3}[0-9]{1,3}\b" | head -1)
    # Check if IP is in our subnet prefix
    if [[ -n "$_ip" && "$_ip" == "${SUBNET%.*}."* ]]; then
      HOSTS+=("$_ip")
    fi
  done < <(arp -an 2>/dev/null || arp -a 2>/dev/null)
  
  # Deduplicate to get final list
  if [[ "${#HOSTS[@]}" -gt 0 ]]; then
    HOSTS=($(printf "%s\n" "${HOSTS[@]}" | sort -u))
  fi
  echo "${GRN}[+] Discovered via ARP:${RST} ${#HOSTS[@]}"

elif have nmap; then
  echo "${BLU}[*] Discovering alive hosts...${RST}"
  # Remove -n to allow hostname resolution
  note_run stage nmap
  DISCOVERY_ARGS=(-sn)
  while IFS= read -r line; do
    # Verbose output also lists unavailable hosts. Keep the original inventory.
    if [[ "$line" == "Nmap scan report for "* && "$line" != *" [host down"* ]]; then
      # Extract Hostname and IP
      name=$(echo "$line" | sed 's/Nmap scan report for //')
      if [[ "$name" == *"("* ]]; then
         ip=$(echo "$name" | awk -F'[()]' '{print $2}')
         hostname=$(echo "$name" | awk '{print $1}')
      else
         ip="$name"
         hostname=""
      fi
      if [[ -n "$ip" ]]; then
        HOSTS+=("$ip")
        if [[ -n "$hostname" && "$hostname" != "$ip" ]]; then
           echo "${ip}|${hostname}" >> "$RUN_DIR/names.tsv"
        fi
      fi
    fi
  done < <(measured_nmap nmap "${DISCOVERY_ARGS[@]}" "$SUBNET" 2>/dev/null)
  echo "${GRN}[+] Alive hosts:${RST} ${#HOSTS[@]}"
else
  echo "${YLW}[!] nmap not found → skipping ping discovery (MAC/Vendor may be limited).${RST}"
fi

if [[ "${#HOSTS[@]}" -gt 0 && "${#HOSTS[@]}" -le 40 ]]; then
  printf '  %s\n' "${HOSTS[@]}"
  echo
fi

# Optional: warm ARP cache
# macOS ping -W is in SECONDS (not ms like Linux), so use -W 1 (1 second)
# Stealth already warmed the ARP cache with an ARP-only probe; do not add
# another parallel ICMP sweep on top of it.
if [[ "$WARM_ARP" -eq 1 && "${#HOSTS[@]}" -gt 0 && "$STEALTH" -ne 1 ]]; then
  step_progress 2 "Warming ARP cache"
  echo
  echo "${BLU}[*] Warming ARP cache (parallel)...${RST}"
  # Ping everyone in the background for high speed
  for ip in "${HOSTS[@]}"; do
    ping -c 1 -W 1 "$ip" >/dev/null 2>&1 &
  done
  wait # wait for background pings to finish
  echo
fi

WARM_ARP_CACHE="$(arp_snapshot)"
# ---------------- Port discovery ----------------
step_progress 3 "Scanning ports ($ENGINE)"
echo
echo "${BLU}[*] Probing ports (open only)...${RST}"

RESULTS=() # "IP|p1,p2,p3"
PORTMAP_JSON="$(mktemp "$RUN_DIR/sh_ports.XXXXXX")"
: > "$PORTMAP_JSON"

# --- Rustscan helper function (used in fallback and direct mode) ---
run_rustscan_scan() {
  local outfile="$1"
  local rs_err
  rs_err="$(mktemp "$RUN_DIR/sh_rustscan.err.XXXXXX")"

  if ! have rustscan; then
    echo "${YLW}[!] rustscan not found.${RST}"
    rm -f "$rs_err" >/dev/null 2>&1 || true
    return 1
  fi

  note_run attempt rustscan rustscan_timeout "$RUSTSCAN_HARD_TIMEOUT" rustscan_ulimit "$RUSTSCAN_ULIMIT"
  : > "$outfile"

  local rs_raw
  rs_raw="$(mktemp "$RUN_DIR/sh_rustscan_raw.XXXXXX")"
  local -a rs_args=(-a "$SUBNET" -p "$PORTS" --ulimit "$RUSTSCAN_ULIMIT")
  if [[ "$STEALTH" -eq 1 ]]; then
    # Quiet RustScan: no Nmap/scripts after discovery, random port order,
    # one try per port and a capped batch size so it is not a burst scanner.
    local _rs_batch="$RUSTSCAN_BATCH_SIZE"
    if [[ ! "$_rs_batch" =~ ^[0-9]+$ ]] || (( _rs_batch > 256 )); then _rs_batch=256; fi
    note_run rustscan_batch_size "$_rs_batch" rustscan_scan_order random
    rs_args+=(--host-port --no-banner --scan-order random --tries 1 -b "$_rs_batch")
    if [[ "$(uname -s)" == "Linux" && "$EUID" -eq 0 ]]; then
      rs_args+=(--scan-type syn)
    fi
  else
    note_run rustscan_scan_order "$RUSTSCAN_SCAN_ORDER" rustscan_batch_size "$RUSTSCAN_BATCH_SIZE"
    rs_args+=(--scan-order "$RUSTSCAN_SCAN_ORDER")
    if [[ -n "$RUSTSCAN_BATCH_SIZE" ]]; then
      rs_args+=(-b "$RUSTSCAN_BATCH_SIZE")
    fi
  fi

  set +e
  run_with_timeout_capture "$RUSTSCAN_HARD_TIMEOUT" "$rs_raw" \
    rustscan "${rs_args[@]}" 2>"$rs_err"
  local rs_rc=$?
  set -e

  if [[ "$rs_rc" -eq 124 ]]; then
    echo "${YLW}[!] rustscan hard-timeout (${RUSTSCAN_HARD_TIMEOUT}s).${RST}"
  fi

  # Parse rustscan output → JSON lines
  if [[ -s "$rs_raw" ]]; then
    python3 - "$rs_raw" > "$outfile" <<'PY'
import json, re, sys
path = sys.argv[1]
with open(path, 'r', encoding='utf-8', errors='ignore') as f:
    for line in f:
        m = re.search(r"Open\s+(\d+\.\d+\.\d+\.\d+):(\d+)", line)
        if not m:
            m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+):(\d+)\s*$", line)
        if m:
            ip, port = m.group(1), int(m.group(2))
            print(json.dumps({"ip": ip, "port": port}))
PY
  fi

  rm -f "$rs_raw" >/dev/null 2>&1 || true

  if [[ "$rs_rc" -ne 0 && ! -s "$outfile" ]]; then
    echo "${YLW}[!] rustscan failed (rc=$rs_rc).${RST}"
    if [[ -s "$rs_err" ]]; then
      echo "${DIM}  rustscan stderr (last 10 lines):${RST}"
      tail -n 10 "$rs_err" 2>/dev/null || true
    fi
    rm -f "$rs_err" >/dev/null 2>&1 || true
    return 1
  fi

  rm -f "$rs_err" >/dev/null 2>&1 || true
  return 0
}

if [[ "$ENGINE" == "naabu" ]]; then
  if ! have naabu; then echo "❌ naabu not found. brew install naabu"; exit 1; fi

  # Naabu Sudo/Root Check for performance
  if [[ "$EUID" -ne 0 ]]; then
    echo "${YLW}[!] Warning: naabu performs better with sudo for SYN scans.${RST}"
  fi

  # Port Shuffling if stealth is active
  _ports_input="$PORTS"
  if [[ "$STEALTH" -eq 1 ]]; then
    _ports_input="$(echo "$PORTS" | tr ',' '\n' | python3 -c "import sys, random; l=sys.stdin.readlines(); random.shuffle(l); sys.stdout.write(','.join(x.strip() for x in l))")"
  fi
  _naabu_extra=()
  if [[ "$STEALTH" -eq 1 ]]; then
    # Half-open SYN when privileged, single worker thread, and no second
    # host-discovery pass when we already have the ARP-derived host list.
    if [[ "$EUID" -eq 0 ]]; then
      _naabu_extra+=(-s s)
    else
      _naabu_extra+=(-s c)
    fi
    _naabu_extra+=(-c 1)
  fi

  # Use discovered hosts list if nmap found any, otherwise fallback to subnet
  _target_input="$SUBNET"
  if [[ "${#HOSTS[@]}" -gt 0 ]]; then
    # Create temp file for naabu -list input
    _tmp_list="$(mktemp "$RUN_DIR/sh_naabu_list.XXXXXX")"
    
    # Stealth: Shuffle the hosts before scanning
    if [[ "$STEALTH" -eq 1 ]]; then
      printf "%s\n" "${HOSTS[@]}" | python3 -c "import sys, random; l=sys.stdin.readlines(); random.shuffle(l); sys.stdout.write(''.join(l))" > "$_tmp_list"
    else
      printf "%s\n" "${HOSTS[@]}" > "$_tmp_list"
    fi
    
    _target_input="$_tmp_list"
    if [[ "$STEALTH" -eq 1 ]]; then
      _naabu_extra+=(-Pn)
    fi
    NAABU_ARGS=( -list "$_target_input" -p "$_ports_input" -rate "$RATE" -timeout "$NAABU_TIMEOUT" -retries "$NAABU_RETRIES" -json -silent "${_naabu_extra[@]}" )
  else
    NAABU_ARGS=( -host "$SUBNET" -p "$_ports_input" -rate "$RATE" -timeout "$NAABU_TIMEOUT" -retries "$NAABU_RETRIES" -json -silent "${_naabu_extra[@]}" )
  fi

  _naabu_err="$(mktemp "$RUN_DIR/sh_naabu.err.XXXXXX")"
  note_run attempt naabu naabu_timeout "$NAABU_TIMEOUT" rate "$RATE" naabu_retries "$NAABU_RETRIES" naabu_hard_timeout "$NAABU_HARD_TIMEOUT"
  NAABU_RC=0
  set +e
  run_with_timeout_capture "$NAABU_HARD_TIMEOUT" "$PORTMAP_JSON" naabu "${NAABU_ARGS[@]}" 2>"$_naabu_err"
  NAABU_RC=$?
  set -e

  [[ -f "${_tmp_list:-}" ]] && rm -f "$_tmp_list"

  if [[ "$NAABU_RC" -eq 124 ]]; then
    echo "${YLW}[!] naabu hard-timeout (${NAABU_HARD_TIMEOUT}s). Falling back...${RST}"
    ENGINE="rustscan"
  elif [[ "$NAABU_RC" -ne 0 ]]; then
    if [[ ! -s "$PORTMAP_JSON" ]]; then
      echo "${YLW}[!] naabu failed (rc=$NAABU_RC). Falling back...${RST}"
      ENGINE="rustscan"
    fi
  fi

  if [[ "$NAABU_RC" -ne 0 ]]; then
    if [[ -s "$_naabu_err" ]]; then
      echo "${DIM}  naabu stderr (last 10 lines):${RST}"
      tail -n 10 "$_naabu_err" 2>/dev/null || true
    fi
  fi

  # Fallback: naabu → rustscan → nmap
  if [[ "$ENGINE" == "rustscan" ]]; then
    # Clean partial naabu output before rustscan writes
    : > "$PORTMAP_JSON"

    if ! run_rustscan_scan "$PORTMAP_JSON"; then
      echo "${YLW}[!] Falling back to nmap...${RST}"
      ENGINE="nmap"
    fi
  fi

elif [[ "$ENGINE" == "rustscan" ]]; then
  if ! run_rustscan_scan "$PORTMAP_JSON"; then
    echo "${YLW}[!] Falling back to nmap...${RST}"
    ENGINE="nmap"
  fi
fi

# nmap fallback (also used if others fail)
if [[ "$ENGINE" == "nmap" ]]; then
  if ! have nmap; then echo "❌ nmap not found. brew install nmap"; exit 1; fi
  HOST_LIST=""
  if [[ "${#HOSTS[@]}" -gt 0 ]]; then
    HOST_LIST="$(printf "%s " "${HOSTS[@]}")"
  else
    HOST_LIST="$SUBNET"
  fi
  _scan_ports="$PORTS"
  if [[ "$STEALTH" -eq 1 ]]; then
    _scan_ports="$(echo "$PORTS" | tr ',' '\n' | python3 -c "import sys, random; l=sys.stdin.readlines(); random.shuffle(l); sys.stdout.write(','.join(x.strip() for x in l))")"
  fi
  _nmap_args=(-n --open -p "$_scan_ports")
  if [[ "$STEALTH" -eq 1 ]]; then
    # Modern low-and-slow Nmap: no ping, randomized hosts/ports, short delay,
    # one retry. As root add SYN, fragmentation, data padding and source port 53.
    _nmap_args+=(-T"$NMAP_TIMING" --scan-delay 1s --max-retries 1 --randomize-hosts -Pn)
    if [[ "$EUID" -eq 0 ]]; then
      _nmap_args+=(-sS -f --data-length 24 --source-port 53)
    else
      _nmap_args+=(-sT)
    fi
  else
    _nmap_args+=(-T"$NMAP_TIMING" --min-rate "$NMAP_MIN_RATE" -sT)
  fi
  note_run attempt nmap nmap_timing "$NMAP_TIMING"
  if [[ "$STEALTH" != 1 ]]; then note_run nmap_min_rate "$NMAP_MIN_RATE"; fi
  RAW="$(measured_nmap nmap "${_nmap_args[@]}" $HOST_LIST 2>/dev/null || true)"
  RAW_FILE="$(mktemp "$RUN_DIR/sh_nmap_raw.XXXXXX")"
  printf "%s\n" "$RAW" > "$RAW_FILE"
  python3 - "$RAW_FILE" <<'PY' > "$PORTMAP_JSON"
import json, re, sys
cur=None
with open(sys.argv[1], 'r', encoding='utf-8', errors='ignore') as stream:
    for line in stream:
        m=re.match(r'^Nmap scan report for (\d+\.\d+\.\d+\.\d+)', line)
        if m:
            cur=m.group(1); continue
        m=re.match(r'^(\d+)/tcp\s+open(?:\s|$)', line)
        if m and cur:
            print(json.dumps({"ip":cur,"port":int(m.group(1))}))
PY
  rm -f "$RAW_FILE" || true
fi
# Group results by IP
python3 - <<'PY' "$PORTMAP_JSON" "${HOSTS[@]}" > "$RUN_DIR/grouped.tsv"
import json, sys
from collections import defaultdict
path=sys.argv[1]
all_hosts=sys.argv[2:]
d=defaultdict(set)
# Initialize all discovered hosts with empty port set
for h in all_hosts: d[h] = set()
# Parse port results
try:
    with open(path,'r',encoding='utf-8',errors='ignore') as f:
        for line in f:
            line=line.strip()
            if not line: continue
            try:
                obj=json.loads(line)
                ip=obj.get("ip"); port=obj.get("port")
                if ip and port: d[ip].add(int(port))
            except Exception: pass
except Exception: pass
# Sort by IP and print
for ip in sorted(d.keys(), key=lambda s: tuple(int(x) for x in s.split('.'))):
    ports=",".join(str(p) for p in sorted(d[ip]))
    print(f"{ip}\t{ports if ports else '-'}")
PY

while IFS=$'\t' read -r ip ports; do
  RESULTS+=("${ip}|${ports}")
done < "$RUN_DIR/grouped.tsv"
rm -f "$RUN_DIR/grouped.tsv" "$PORTMAP_JSON" || true

FINAL_HOSTS=()
for row in "${RESULTS[@]}"; do FINAL_HOSTS+=("${row%%|*}"); done

echo "${GRN}[+] Targets with open ports:${RST} ${#FINAL_HOSTS[@]}"
echo

# ---------------- ARP / Vendor ----------------
# Only enrich existing rows. Never add targets from a cached entry.
PORT_ARP="$(arp_snapshot)"
mac_for_ip() {
  printf '%s\n' "$ARP_CACHE" | awk -v ip="($1)" '
    $2 == ip && $3 == "at" {
      n = split($4, octets, ":")
      if (n != 6) next
      for (i=1; i<=6; i++) if (octets[i] !~ /^[[:xdigit:]][[:xdigit:]]?$/) next
      print $4
      exit
    }'
}

TMP_VENDOR_CACHE=""
build_vendor_cache_for_ouis() {
  [[ -f "$VENDOR_FILE" ]] || return 0
  local tmp ouilist
  tmp="$(mktemp "$RUN_DIR/vendor_cache.XXXXXX")"; TMP_VENDOR_CACHE="$tmp"
  ouilist="$(mktemp "$RUN_DIR/oui_list.XXXXXX")"
  local seen=""
  for ip in "${FINAL_HOSTS[@]}"; do
    local mac oui
    mac="$(mac_for_ip "$ip" || true)"; [[ -z "$mac" ]] && continue
    oui="$(normalize_oui "$mac")"
    [[ ${#oui} -ne 8 ]] && continue
    case " $seen " in *" $oui "*) : ;; *) echo "$oui" >> "$ouilist"; seen+=" $oui" ;; esac
  done
  [[ ! -s "$ouilist" ]] && { rm -f "$ouilist"; return 0; }
  awk 'NR==FNR{want[$1]=1; next} (want[$1]){print $0}' "$ouilist" "$VENDOR_FILE" > "$tmp" || true
  rm -f "$ouilist" || true
}


# ---------------- Labels & Confidence ----------------
label_ports() {
  local p="$1" out=""
  has(){ [[ ",$p," == *",$1,"* ]]; }
  # --- Enterprise & Management ---
  if has "17988" || has "17990"; then out+="🛠️ iLO,"; fi
  if has "623"; then out+="🔧 IPMI,"; fi
  if (has "902" || has "903") && has "443"; then out+="☁️ ESXi,"; fi
  if has "5480" && has "443"; then out+="⚙️ vCenter,"; fi
  if has "8006"; then out+="💎 Proxmox,"; fi
  if has "3389"; then out+="🖥️ RDP,"; fi
  if has "5985" || has "5986"; then out+="📜 WinRM,"; fi
  # --- Infrastructure ---
  if has "22"; then out+="🔐 SSH,"; fi
  if has "23"; then out+="📟 Telnet,"; fi
  if has "161"; then out+="📡 SNMP,"; fi
  # --- Databases ---
  if has "1433" || has "1521" || has "3306" || has "5432" || has "6379" || has "27017"; then out+="🗄️ DB,"; fi
  # --- DevOps & Web ---
  if has "2375" || has "2376"; then out+="🐳 Docker,"; fi
  if has "3000"; then out+="📊 Grafana,"; fi
  if has "9100" || has "9090"; then out+="📈 Prom,"; fi
  if has "80" || has "443" || has "8080" || has "8081" || has "8443"; then out+="🌐 WEB,"; fi
  # --- Storage & Backup ---
  if has "445" || has "139"; then out+="📁 SMB,"; fi
  if has "6161"; then out+="🎒 Veeam,"; fi
  if has "5000" || has "5001"; then out+="📦 NAS,"; fi
  # --- IoT & Misc ---
  if has "8123"; then out+="🏠 HomeAsst,"; fi
  
  out="${out%,}"; [[ -z "$out" ]] && out="-"; echo "$out"
}

label_vendor_context() {
  local v; v="$(echo "${1:-}" | tr '[:upper:]' '[:lower:]')"
  local out=""
  [[ "$v" == *"dell"* || "$v" == *"hewlett"* || "$v" == *"hp "* || "$v" == *"lenovo"* || "$v" == *"supermicro"* ]] && out+="🏗️ Enterprise,"
  [[ "$v" == *"cisco"* || "$v" == *"juniper"* || "$v" == *"mikrotik"* || "$v" == *"aruba"* || "$v" == *"ubiquiti"* ]] && out+="🔌 Network,"
  [[ "$v" == *"vmware"* ]] && out+="🧊 Virt,"
  [[ "$v" == *"synology"* || "$v" == *"qnap"* ]] && out+="🗃️ Storage,"
  [[ "$v" == *"apple"* ]] && out+="🍎 Apple,"
  [[ "$v" == *"espressif"* || "$v" == *"shelly"* || "$v" == *"tasmota"* ]] && out+="🏠 IoT,"
  [[ "$v" == *"hikvision"* || "$v" == *"dahua"* ]] && out+="📹 CCTV,"
  echo "${out%,}"
}

confidence_score() {
  local ports="$1" vendor="$2" title="$3" tls="$4" tech="$5"
  local score=20
  bump(){ score=$((score+$1)); }
  has(){ [[ "$ports" == *"$1"* ]]; }

  if has "17988" || has "17990"; then bump 40; fi
  if has "623"; then bump 20; fi
  if (has "902" || has "903") && has "443"; then bump 30; fi
  if has "5480" && has "443"; then bump 30; fi
  if has "8006"; then bump 20; fi
  if has "445" || has "3389" || has "5985"; then bump 10; fi

  local tlow vlow glow
  tlow="$(echo "${title:-}" | tr '[:upper:]' '[:lower:]')"
  vlow="$(echo "${vendor:-}" | tr '[:upper:]' '[:lower:]')"
  glow="$(echo "${tech:-}" | tr '[:upper:]' '[:lower:]')"

  [[ -n "$tlow" && "$tlow" != "-" ]] && bump 10
  [[ -n "${tls:-}" && "${tls:-}" != "-" ]] && bump 10
  [[ -n "$glow" && "$glow" != "-" ]] && bump 10

  if [[ "$tlow" == *"vmware"* || "$tlow" == *"vcenter"* || "$tlow" == *"ilo"* || "$tlow" == *"idrac"* || "$tlow" == *"cimc"* || "$tlow" == *"xcc"* || "$tlow" == *"supermicro"* || "$tlow" == *"synology"* || "$tlow" == *"proxmox"* || "$tlow" == *"qnap"* ]]; then bump 25; fi
  if [[ "$vlow" == *"cisco"* || "$vlow" == *"juniper"* || "$vlow" == *"aruba"* || "$vlow" == *"h3c"* || "$vlow" == *"hewlett"* || "$vlow" == *"dell"* || "$vlow" == *"vmware"* ]]; then bump 10; fi

  [[ $score -gt 100 ]] && score=100
  echo "$score"
}

# ---------------- Intel via httpx ----------------
step_progress 4 "Gathering intel"
echo
INTEL_TSV=""
if [[ "$NO_INTEL" -eq 0 ]]; then
  INTEL_TSV="$(mktemp "$RUN_DIR/sh_httpx.XXXXXX")"

  URLS_FILE="$(mktemp "$RUN_DIR/sh_urls.XXXXXX")"
  : > "$URLS_FILE"

  port_in_httpx_set() {
    local p=",$HTTPX_PORTS,"
    [[ "$p" == *",$1,"* ]]
  }

  for row in "${RESULTS[@]}"; do
    ip="${row%%|*}"
    ports="${row#*|}"
    IFS=',' read -r -a plist <<< "$ports"
    for prt in "${plist[@]}"; do
      port_in_httpx_set "$prt" || continue
      case "$prt" in
        443|8443|9443|5480|17988|17990|5001) echo "https://${ip}:${prt}" >> "$URLS_FILE" ;;
        *) echo "http://${ip}:${prt}" >> "$URLS_FILE" ;;
      esac
    done
  done

  if [[ -s "$URLS_FILE" ]]; then
    echo "${BLU}[*] Intel scan (httpx) on $(wc -l < "$URLS_FILE" | tr -d ' ') url(s)...${RST}"

    HTTPX_JSON="$(mktemp "$RUN_DIR/sh_httpxjson.XXXXXX")"
    
    # Build httpx arguments
    build_httpx_args
    
    if [[ "$STEALTH" -eq 1 ]]; then
      # Ultimate HTTP stealth mask
      HTTPX_ARGS+=( -random-agent -retries 0 -disable-update-check )
      if [[ -z "$HTTPX_RATE_LIMIT" ]]; then
        HTTPX_ARGS+=( -rl 5 )
      fi
      HTTPX_ARGS+=( -header "Referer: https://www.google.com"
                    -header "Accept: text/html,application/xhtml+xml,xml;q=0.9,image/avif,webp,*/*;q=0.8"
                    -header "Accept-Language: en-US,en;q=0.5"
                    -header "Cache-Control: no-cache"
                    -header "Upgrade-Insecure-Requests: 1"
                    -header "Connection: keep-alive" )
      # Random jitter before starting intel scan
      sleep $((RANDOM % 10 + 2))
    fi

    run_httpx "$URLS_FILE" "$HTTPX_JSON"

    python3 -I "$SCRIPT_DIR/avci/bridge.py" web < "$HTTPX_JSON" > "$INTEL_TSV"
    if [[ "${HOST_AVCISI_PANEL:-0}" != 1 ]]; then rm -f "$HTTPX_JSON" || true; fi
    echo
  fi

  if [[ "${HOST_AVCISI_PANEL:-0}" != 1 ]]; then rm -f "$URLS_FILE" || true; fi
fi

intel_for_ip() {
  local ip="$1" col="$2"
  [[ -z "${INTEL_TSV:-}" || ! -f "$INTEL_TSV" ]] && { echo "-"; return; }
  awk -F'\t' -v ip="$ip" -v c="$col" '$1==ip{print $c; exit}' "$INTEL_TSV"
}
intel_title(){ intel_for_ip "$1" 2; }
intel_tls(){ intel_for_ip "$1" 3; }
intel_tech(){ intel_for_ip "$1" 4; }

label_from_intel() {
  local base="$1" title="$2" tls="$3" tech="$4" vendor="$5" hostname="${6:-}"
  local out="$base"
  add(){
    local tag="$1"
    [[ "$out" == "-" || -z "$out" ]] && { out="$tag"; return; }
    case ",${out}," in *",${tag},"*) : ;; *) out="${out},${tag}" ;; esac
  }
  local t c g v
  t="$(echo "${title:-}" | tr '[:upper:]' '[:lower:]')"
  c="$(echo "${tls:-}" | tr '[:upper:]' '[:lower:]')"
  g="$(echo "${tech:-}" | tr '[:upper:]' '[:lower:]')"
  v="$(echo "${vendor:-}" | tr '[:upper:]' '[:lower:]')"
  local h; h="$(echo "${hostname:-}" | tr '[:upper:]' '[:lower:]')"

  # Primary detections
  [[ "$t" == *"synology"* || "$c" == *"synology"* ]] && add "🗃️ Synology*"
  [[ "$t" == *"qnap"* || "$t" == *"qts"* ]] && add "🗃️ QNAP*"
  [[ "$t" == *"truenas"* ]] && add "🗃️ TrueNAS*"
  [[ "$t" == *"pi-hole"* || "$t" == *"pihole"* ]] && add "🕳️ Pi-hole*"
  [[ "$t" == *"keenetic"* ]] && add "🔌 Keenetic*"
  [[ "$t" == *"pfsense"* ]] && add "🔌 pfSense*"
  [[ "$t" == *"fortigate"* || "$t" == *"fortinet"* ]] && add "🔌 FortiGate*"
  [[ "$t" == *"sophos"* ]] && add "🔌 Sophos*"
  [[ "$t" == *"mikrotik"* || "$t" == *"routeros"* ]] && add "🔌 MikroTik*"
  [[ "$t" == *"ubiquiti"* || "$t" == *"unifi"* ]] && add "🔌 UniFi*"
  [[ "$t" == *"asuswrt"* || "$t" == *"asus router"* ]] && add "🔌 ASUS-Router*"
  [[ "$t" == *"tp-link"* || "$t" == *"tplink"* ]] && add "🔌 TP-Link*"
  
  [[ "$t" == *"airplay"* || "$t" == *"airtunes"* || "$v" == *"apple"* ]] && add "🍎 Apple/AirPlay*"
  [[ "$t" == *"vmware esxi"* || "$g" == *"vmware"* ]] && add "🧊 ESXi*"
  [[ "$t" == *"vcenter"* || "$t" == *"vami"* ]] && add "⚙️ vCenter*"
  [[ "$t" == *"integrated lights-out"* || "$t" == *"hpe ilo"* ]] && add "🛠️ iLO*"
  [[ "$t" == *"idrac"* ]] && add "🛠️ iDRAC*"
  [[ "$t" == *"proxmox"* ]] && add "💎 Proxmox*"
  
  # DevOps / Apps
  [[ "$t" == *"jenkins"* || "$g" == *"jenkins"* ]] && add "🧰 Jenkins*"
  [[ "$t" == *"portainer"* ]] && add "🐳 Portainer*"
  [[ "$t" == *"kubernetes"* || "$t" == *"k8s"* ]] && add "☸️ K8s*"
  [[ "$t" == *"grafana"* ]] && add "📊 Grafana*"
  [[ "$t" == *"prometheus"* ]] && add "📈 Prometheus*"
  [[ "$t" == *"wordpress"* ]] && add "🌐 WordPress*"
  [[ "$t" == *"apache"* || "$g" == *"apache"* ]] && add "🌐 Apache*"
  [[ "$t" == *"nginx"* || "$g" == *"nginx"* ]] && add "🌐 Nginx*"
  
  # IoT / Home
  [[ "$t" == *"shelly"* ]] && add "🏠 Shelly*"
  [[ "$t" == *"tasmota"* ]] && add "🏠 Tasmota*"
  [[ "$t" == *"home assistant"* || "$t" == *"homeassistant"* ]] && add "🏠 HomeAssistant*"

  # Hostname context (PTR / mDNS names collected during discovery)
  if [[ -n "$h" ]]; then
    if [[ "$h" == *nas* || "$h" == *storage* || "$h" == *synology* || "$h" == *qnap* || "$h" == *truenas* ]]; then add "🗃️ Storage"; fi
    if [[ "$h" == *print* || "$h" == *epson* || "$h" == *canon* || "$h" == *brother* ]]; then add "🖨️ Printer"; fi
    if [[ "$h" == *cam* || "$h" == *kamera* || "$h" == *nvr* || "$h" == *dvr* ]]; then add "📹 CCTV"; fi
    if [[ "$h" == *router* || "$h" == *gateway* || "$h" == *firewall* || "$h" == *switch* || "$h" == *wifi* || "$h" == *unifi* ]]; then add "🔌 Network"; fi
    if [[ "$h" == *ilo* || "$h" == *idrac* || "$h" == *ipmi* || "$h" == *bmc* || "$h" == *cimc* ]]; then add "🛠️ Management"; fi
    if [[ "$h" == *esxi* || "$h" == *vcenter* || "$h" == *proxmox* || "$h" == *hyperv* || "$h" == *pve* ]]; then add "🧊 Virt"; fi
    if [[ "$h" == *apple* || "$h" == *iphone* || "$h" == *ipad* || "$h" == *macbook* || "$h" == *airplay* ]]; then add "🍎 Apple"; fi
    if [[ "$h" == *mail* || "$h" == *smtp* || "$h" == *imap* || "$h" == *exchange* ]]; then add "📧 Mail"; fi
    if [[ "$h" == *dns* || "$h" == *pihole* || "$h" == *pi-hole* ]]; then add "🕳️ DNS"; fi
    if [[ "$h" == *homeassistant* || "$h" == *hass* ]]; then add "🏠 HomeAssistant"; fi
    if [[ "$h" == www* || "$h" == web* || "$h" == *nginx* || "$h" == *apache* ]]; then add "🌐 WEB"; fi
    if [[ "$h" == *mysql* || "$h" == *postgres* || "$h" == *mssql* || "$h" == *redis* || "$h" == *mongo* || "$h" == db-* || "$h" == db.* ]]; then add "🗄️ DB"; fi
  fi
  
  # Vendor contextual addition
  v_ctx="$(label_vendor_context "$vendor")"
  if [[ -n "$v_ctx" ]]; then
    IFS=',' read -r -a v_tags <<< "$v_ctx"
    for tag in "${v_tags[@]}"; do add "$tag"; done
  fi

  [[ -z "$out" ]] && echo "-" || echo "$out"
}

# ---------------- Table width & printing (no overflow) ----------------
TERM_COLS="$(tput cols 2>/dev/null || echo 150)"
if ! [[ "$TERM_COLS" =~ ^[0-9]+$ ]]; then TERM_COLS=150; fi
[[ "$TERM_COLS" -lt 100 ]] && TERM_COLS=100

# trunc() helper removed in favor of dynamic fitting

W_IP=15; W_MAC=17; W_VENDOR=25; W_PORTS=20; W_CF=4; W_TITLE=30; W_TLS=30; W_LABELS=30
HAS_INTEL=0
if [[ "$NO_INTEL" -eq 0 && -n "${INTEL_TSV:-}" && -f "$INTEL_TSV" ]]; then HAS_INTEL=1; fi

# calc_widths() removed in favor of content-aware auto-fit

# ---------------- Dynamic Table (Auto-fit to content) ----------------
step_progress 5 "Analysis & Labeling"
echo
# We collect all row data first to calculate maximum required widths
declare -a TABLE_DATA
# Prefer per-host Nmap evidence, then the most recent resolved entry.
ARP_CACHE="$(
  if [[ -s "$RUN_DIR/nmap.macs" ]]; then cat "$RUN_DIR/nmap.macs"; fi
  arp_snapshot
  printf '%s\n' "$PORT_ARP" "$WARM_ARP_CACHE" "$EARLY_ARP"
)"
build_vendor_cache_for_ouis
REPORT_FIELDS=()
# Add header to calculations
TABLE_DATA+=("IP|MAC|VENDOR|OPEN_PORTS|CF|TITLE|SSL/TLS|LABELS")

for row in "${RESULTS[@]}"; do
  ip="${row%%|*}"
  ports="${row#*|}"
  mac="$(mac_for_ip "$ip" || true)"
  if [[ -n "$mac" ]]; then
    # Normalize for display (add missing leading zeros)
    _m_parts=()
    IFS=':.- ' read -r -a _m_parts <<< "$mac"
    _m_norm=""
    for _p in "${_m_parts[@]}"; do
      [[ ${#_p} -eq 1 ]] && _m_norm+="0${_p}:" || _m_norm+="${_p}:"
    done
    mac="${_m_norm%:}"
  else
    mac="-"
  fi
  
  # Try to find hostname from our temporary file
  hname=""
  if [[ -f "$RUN_DIR/names.tsv" ]]; then
    hname=$(awk -F'|' -v ip="$ip" '$1 == ip {print $2; exit}' "$RUN_DIR/names.tsv")
  fi
  if [[ -n "$hname" ]]; then
    _ip_disp="${ip} (${hname})"
  else
    _ip_disp="$ip"
  fi

  ven="$(vendor_for_mac "$mac")"
  lbl="$(label_ports "$ports")"

  # Drop noise rows that only exist because ARP had no MAC and no port/name was found.
  if [[ "$mac" == "-" && "$ven" == "-" && ( "$ports" == "-" || -z "$ports" ) && -z "$hname" ]]; then
    continue
  fi

  if [[ "$ports" == 53 && "$mac" == "-" && -z "$hname" ]]; then
    lbl="Doğrulanamadı (yalnızca 53/TCP)"
  fi
  if [[ "$HAS_INTEL" -eq 1 ]]; then
    title="$(intel_title "$ip")"; title="${title:-"-"}"
    tls="$(intel_tls "$ip")"; tls="${tls:-"-"}"
    tech="$(intel_tech "$ip")"
    lbl="$(label_from_intel "$lbl" "$title" "$tls" "$tech" "$ven" "$hname")"
    cf="$(confidence_score "$ports" "$ven" "$title" "$tls" "$tech")"
    REPORT_FIELDS+=("$_ip_disp" "$mac" "$ven" "$ports" "$cf" "$title" "$tls" "$lbl" "$tech")
    TABLE_DATA+=("$_ip_disp|$mac|$ven|$ports|$cf|${title//|/¦}|${tls//|/¦}|$lbl")
  else
    lbl="$(label_from_intel "$lbl" "" "" "" "$ven" "$hname")"
    REPORT_FIELDS+=("$_ip_disp" "$mac" "$ven" "$ports" "" "" "" "$lbl" "")
    TABLE_DATA+=("$_ip_disp|$mac|$ven|$ports| | | |${lbl:-"-"}")
  fi
done

# Strip ANSI colors before calculating length
len_no_color() {
  local clean
  clean=$(echo "$1" | sed 's/\x1B\[[0-9;]*[mK]//g')
  echo "${#clean}"
}

# Calculate max width for each column
W_IP=2; W_MAC=3; W_VENDOR=6; W_PORTS=10; W_CF=2; W_TITLE=5; W_TLS=7; W_LABELS=6

for row in "${TABLE_DATA[@]}"; do
  IFS='|' read -r c1 c2 c3 c4 c5 c6 c7 c8 <<< "$row"
  l1=$(len_no_color "$c1"); [[ $l1 -gt $W_IP ]] && W_IP=$l1
  l2=$(len_no_color "$c2"); [[ $l2 -gt $W_MAC ]] && W_MAC=$l2
  l3=$(len_no_color "$c3"); [[ $l3 -gt $W_VENDOR ]] && W_VENDOR=$l3
  l4=$(len_no_color "$c4"); [[ $l4 -gt $W_PORTS ]] && W_PORTS=$l4
  l5=$(len_no_color "$c5"); [[ $l5 -gt $W_CF ]] && W_CF=$l5
  l6=$(len_no_color "$c6"); [[ $l6 -gt $W_TITLE ]] && W_TITLE=$l6
  l7=$(len_no_color "$c7"); [[ $l7 -gt $W_TLS ]] && W_TLS=$l7
  l8=$(len_no_color "$c8"); [[ $l8 -gt $W_LABELS ]] && W_LABELS=$l8
done

line_gen() { printf "%.0s-" $(seq 1 "$1"); }

step_progress 6 "Generating report"
echo
echo "${GRN}[+] Findings${RST}"
# Print Header
if [[ "$HAS_INTEL" -eq 1 ]]; then
  printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_CF}s  %-${W_TITLE}s  %-${W_TLS}s  %-${W_LABELS}s\n" \
    "IP" "MAC" "VENDOR" "OPEN_PORTS" "CF" "TITLE" "SSL/TLS" "LABELS"
  printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_CF}s  %-${W_TITLE}s  %-${W_TLS}s  %-${W_LABELS}s\n" \
    "$(line_gen $W_IP)" "$(line_gen $W_MAC)" "$(line_gen $W_VENDOR)" "$(line_gen $W_PORTS)" "$(line_gen $W_CF)" "$(line_gen $W_TITLE)" "$(line_gen $W_TLS)" "$(line_gen $W_LABELS)"
else
  printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_LABELS}s\n" \
    "IP" "MAC" "VENDOR" "OPEN_PORTS" "LABELS"
  printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_LABELS}s\n" \
    "$(line_gen $W_IP)" "$(line_gen $W_MAC)" "$(line_gen $W_VENDOR)" "$(line_gen $W_PORTS)" "$(line_gen $W_LABELS)"
fi

# Print Rows (skipping the header we added to the array)
for (( i=1; i<${#TABLE_DATA[@]}; i++ )); do
  IFS='|' read -r c1 c2 c3 c4 c5 c6 c7 c8 <<< "${TABLE_DATA[$i]}"
  if [[ "$HAS_INTEL" -eq 1 ]]; then
    printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_CF}s  %-${W_TITLE}s  %-${W_TLS}s  %-${W_LABELS}s\n" \
      "$c1" "$c2" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8"
  else
    printf "%-${W_IP}s  %-${W_MAC}s  %-${W_VENDOR}s  %-${W_PORTS}s  %-${W_LABELS}s\n" \
      "$c1" "$c2" "$c3" "$c4" "$c8"
  fi
done

# --- Final Infrastructure Summary (Clean Alignment) ---
# Transfer completed fields without interpreting pipes or exposing them in argv.
report_output="$(
  if (( ${#REPORT_FIELDS[@]} )); then printf '%s\0' "${REPORT_FIELDS[@]}"; fi |
    HOST_AVCISI_RUN_FILE="$run_file" HOST_AVCISI_HISTORY_POLICY="$_history_policy" HOST_AVCISI_REPORT_LOW="$STEALTH" HOST_AVCISI_REPORT_TARGET="$SUBNET" HOST_AVCISI_REPORT_HEALTH="$_report_health" HOST_AVCISI_REPORT_ROUTE="$_report_route" finish_report "$SAVE_CSV" "$PORT_MODE" "$PORTS" "$SCAN_START_NS" "$NMAP_STATS" "$INTEL_TSV"
)"
read -r H_COUNT P_COUNT ENT_COUNT IOT_COUNT VIRT_COUNT STOR_COUNT NET_COUNT APPLE_COUNT <<< "$report_output"

echo
echo "${MAG}============================================================${RST}"
echo "${GRN}         Ultimate Infrastructure Discovery Report${RST}"
echo "${MAG}============================================================${RST}"
printf "  %-20s: %s\n" "Target Subnet" "$SUBNET"
report_details="${report_output#*$'\n'}"
printf '  %s\n' "${report_details%%$'\n'*}"
printf "  %-20s: %-10s | %-15s: %-10s\n" "Total Alive" "$H_COUNT" "Live Services" "$P_COUNT"
echo "${MAG}------------------------------------------------------------${RST}"
printf "  %-20s: %-10s | %-15s: %-10s\n" "Enterprise Assets" "$ENT_COUNT" "Virtualization" "$VIRT_COUNT"
printf "  %-20s: %-10s | %-15s: %-10s\n" "Network Gear" "$NET_COUNT" "Storage/NAS" "$STOR_COUNT"
printf "  %-20s: %-10s | %-15s: %-10s\n" "IoT/Smart Home" "$IOT_COUNT" "Apple/AirPlay" "$APPLE_COUNT"
echo "${MAG}============================================================${RST}"

# Cleanup
[[ -n "${TMP_VENDOR_CACHE:-}" && -f "$TMP_VENDOR_CACHE" ]] && rm -f "$TMP_VENDOR_CACHE" || true
[[ -n "${INTEL_TSV:-}" && -f "$INTEL_TSV" ]] && rm -f "$INTEL_TSV" || true
[[ -f "$RUN_DIR/names.tsv" ]] && rm -f "$RUN_DIR/names.tsv" || true

echo
echo "${ORG}Quick Tips & Tricks${RST}"
echo "  ${ORG}• Management:${RST} iLO / iDRAC / CIMC / XCC / IPMI: ${YLW}443/22/623${RST} | ESXi: ${YLW}443+902${RST} | vCenter: ${YLW}5480${RST}"
echo "  ${ORG}• Storage   :${RST} Synology (${YLW}5000${RST}) | QNAP (${YLW}8080${RST}) | TrueNAS | Veeam (${YLW}6161${RST}) | MSSQL (${YLW}1433${RST})"
echo "  ${ORG}• Networking:${RST} Cisco / Juniper / H3C / Aruba / Keenetic: genelde ${YLW}22/443${RST} (SNMP ${YLW}161${RST} is key)"
echo "  ${ORG}• DevOps    :${RST} Docker (${YLW}2375${RST}) | Prometheus (${YLW}9100${RST}) | Grafana (${YLW}3000${RST}) | Proxmox (${YLW}8006${RST})"
echo "  ${ORG}• Discovery :${RST} Apple Port 5000 is AirPlay. No Vendor? Use ${YLW}--warm-arp${RST} | Düşük Trafik Modu ${YLW}--stealth${RST}"
echo "  ${ORG}• Excel Fix :${RST} If CSV looks messy, ensure delimiter is ${YLW}semicolon (;)${RST} and quotes are handled."
echo "  ${ORG}• Deep Scan :${RST} Confirm with ${YLW}./host_avcisi.sh $SUBNET --deep <ip>${RST}"

# ---------------- CSV Output ----------------
if [[ "$SAVE_CSV" -eq 1 ]]; then
  CSV_PATH="${report_details#*$'\n'}"
  echo
  echo "${GRN}[+] CSV saved (Excel-ready):${RST} ${YLW}${CSV_PATH}${RST}"
fi

# ---------------- Notification ----------------
if [[ "$NOTIFY" -eq 1 ]]; then
  _notify_elapsed=$(($(date +%s) - SC_START))
  _notify_msg="${H_COUNT:-0} hosts, ${P_COUNT:-0} services found (${_notify_elapsed}s)"
  send_notification "🔍 host-avcısı" "$_notify_msg"
fi
