#!/usr/bin/env bash
# =============================================================
#  host-avcisi — Test Suite
#  Run: bash tests/test_host_avcisi.sh
# =============================================================
set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$SCRIPT_DIR/host_avcisi.sh"

PASS=0; FAIL=0; SKIP=0

ok()   { echo "  [PASS] $1"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $1"; FAIL=$((FAIL + 1)); }
skip() { echo "  [SKIP] $1"; SKIP=$((SKIP + 1)); }

# Load named functions without running the script's top-level commands.
# Multi-line definitions end with a closing brace in column one.
_source_fn() {
  local fn="$1" body
  body=$(awk -v name="$fn" '
    index($0, name "()") == 1 { found = 1; single = /}[[:space:]]*$/ }
    found { print }
    found && (single || /^}[[:space:]]*$/) { done = 1; exit }
    END { if (!done) exit 1 }
  ' "$SCRIPT") || { echo "Cannot load $fn from $SCRIPT" >&2; exit 1; }
  eval "$body"
  declare -F "$fn" >/dev/null
}

# Stub colors so output is clean
RED=""; GRN=""; YLW=""; BLU=""; MAG=""; CYN=""; ORG=""; DIM=""; RST=""

echo
echo "=================================================="
echo " host-avcisi Test Suite"
echo "=================================================="

# ----------------------------------------------------------
echo
echo "--- 1. Syntax Check ---"
# ----------------------------------------------------------
if bash -n "$SCRIPT" 2>/dev/null; then
  ok "bash -n syntax check passes"
else
  fail "bash -n syntax check FAILED"
fi

# ----------------------------------------------------------
echo
echo "--- 2. Help / No-arg exits cleanly ---"
# ----------------------------------------------------------
if bash "$SCRIPT" --help 2>/dev/null | grep -q "Usage"; then
  ok "--help prints usage"
else
  fail "--help did not print usage"
fi

rc=0
{ bash "$SCRIPT" 2>/dev/null; rc=$?; } || rc=$?
if [[ "$rc" -ne 0 ]]; then
  ok "exits non-zero when no subnet given"
else
  fail "should exit non-zero with no args"
fi

# ----------------------------------------------------------
echo
echo "--- 3. normalize_oui ---"
# ----------------------------------------------------------
_source_fn normalize_oui

_check_oui() {
  local input="$1" expected="$2"
  local got; got="$(normalize_oui "$input")"
  if [[ "$got" == "$expected" ]]; then
    ok "normalize_oui '$input' → '$got'"
  else
    fail "normalize_oui '$input': expected '$expected', got '$got'"
  fi
}

_check_oui "AA:BB:CC:dd:ee:ff" "AA:BB:CC"
_check_oui "aa-bb-cc"          "AA:BB:CC"
_check_oui "aabb.cc11.2233"    "AA:BB:CC"
_check_oui "0:1:2"             "00:01:02"

# ----------------------------------------------------------
echo
echo "--- 4. is_ip ---"
# ----------------------------------------------------------
_source_fn is_ip

_check_ip() {
  local val="$1" expect="$2"
  if is_ip "$val"; then result="yes"; else result="no"; fi
  if [[ "$result" == "$expect" ]]; then
    ok "is_ip '$val' → $result"
  else
    fail "is_ip '$val': expected $expect, got $result"
  fi
}

_check_ip "192.168.1.1"    "yes"
_check_ip "10.0.0.255"     "yes"
_check_ip "192.168.1.0/24" "no"
_check_ip "not-an-ip"      "no"
_check_ip ""               "no"

# ----------------------------------------------------------
echo
echo "--- 5. count_subnet_hosts ---"
# ----------------------------------------------------------
_source_fn count_subnet_hosts

_check_hosts() {
  local subnet="$1" expected="$2"
  local got; got="$(count_subnet_hosts "$subnet")"
  if [[ "$got" == "$expected" ]]; then
    ok "count_subnet_hosts '$subnet' → $got"
  else
    fail "count_subnet_hosts '$subnet': expected $expected, got $got"
  fi
}

_check_hosts "192.168.1.0/24" "254"
_check_hosts "10.0.0.0/16"    "65534"
_check_hosts "10.0.0.0/30"    "2"
_check_hosts "10.0.0.1"       "1"
_check_hosts "10.0.0.0/32"    "1"   # /32 = single host address → 1 usable

# ----------------------------------------------------------
echo
echo "--- 6. label_ports ---"
# ----------------------------------------------------------
_source_fn label_ports

_check_label() {
  local ports="$1" expected_substr="$2"
  local got; got="$(label_ports "$ports")"
  if [[ "$got" == *"$expected_substr"* ]]; then
    ok "label_ports '$ports' contains '$expected_substr'"
  else
    fail "label_ports '$ports': expected to contain '$expected_substr', got '$got'"
  fi
}

_check_label "22,80,443"         "SSH"
_check_label "22,80,443"         "WEB"
_check_label "23"                "Telnet"
_check_label "3306"              "DB"
_check_label "902,903,443"       "ESXi"
_check_label "17988"             "iLO"
_check_label "8006"              "Proxmox"
_check_label "2375"              "Docker"
_check_label "5480,443"          "vCenter"
_check_label "12345"             "-"

# ----------------------------------------------------------
echo
echo "--- 7. label_vendor_context ---"
# ----------------------------------------------------------
_source_fn label_vendor_context

_check_vendor() {
  local input="$1" expected_substr="$2"
  local got; got="$(label_vendor_context "$input")"
  if [[ "$got" == *"$expected_substr"* && ( -n "$expected_substr" || -z "$got" ) ]]; then
    ok "label_vendor_context '$input' contains '$expected_substr'"
  else
    fail "label_vendor_context '$input': expected '$expected_substr', got '$got'"
  fi
}

_check_vendor "Dell Inc."          "Enterprise"
_check_vendor "Hewlett Packard"    "Enterprise"
_check_vendor "Cisco Systems"      "Network"
_check_vendor "Ubiquiti Networks"  "Network"
_check_vendor "VMware, Inc."       "Virt"
_check_vendor "Synology Inc."      "Storage"
_check_vendor "Apple, Inc."        "Apple"
_check_vendor "Hikvision"          "CCTV"
_check_vendor "Unknown Vendor"     ""

# ----------------------------------------------------------
echo
echo "--- 8. confidence_score ---"
# ----------------------------------------------------------
_source_fn confidence_score

_check_score_gte() {
  local got; got="$(confidence_score "$1" "$2" "$3" "$4" "$5")"
  if [[ "$got" -ge "$6" ]]; then
    ok "confidence_score ($1/$2/$3) = $got >= $6"
  else
    fail "confidence_score ($1/$2/$3) = $got < $6 (expected >= $6)"
  fi
}

_check_score_gte "17988,443"  ""         ""          ""  ""  60
_check_score_gte "443,902,903" "VMware"  "VMware ESXi" "esxi.local" "vmware" 80
_check_score_gte "22,80"       ""        ""          ""  ""  20
_check_score_gte "22,80"       ""        "iLO Login" ""  ""  55
# Capped at 100
got="$(confidence_score "17988,17990,623,902,903,443,5480" "Dell" "iLO Login" "ilo.corp" "vmware")"
if [[ "$got" -le 100 ]]; then
  ok "confidence_score capped at 100 (got $got)"
else
  fail "confidence_score exceeds 100 (got $got)"
fi

# ----------------------------------------------------------
echo
echo "--- 9. Report category counts ---"
# ----------------------------------------------------------
_source_fn finish_report
_summary=$(printf '%s\0' '192.0.2.1' '' 'Apple' '80' '' '' '' '🍎 Apple' '' | finish_report 0)
read -r hosts ports enterprise iot virt storage network apple <<< "$_summary"
if [[ "$enterprise" == "0" ]]; then
  ok "summary gives zero for missing category"
else
  fail "expected zero Enterprise devices, got '$_summary'"
fi
if [[ "$apple" == "1" ]]; then
  ok "summary counts Apple label"
else
  fail "expected one Apple device, got '$_summary'"
fi

# ----------------------------------------------------------
echo
echo "--- 10. len_no_color (ANSI stripping) ---"
# ----------------------------------------------------------
_source_fn len_no_color

_check_len() {
  local input="$1" expected="$2"
  local got; got="$(len_no_color "$input")"
  if [[ "$got" == "$expected" ]]; then
    ok "len_no_color: length $got (no ANSI) = $expected"
  else
    fail "len_no_color: expected $expected got $got for input '$input'"
  fi
}

_check_len $'\033[32mhello\033[0m' "5"
_check_len "plain"                  "5"
_check_len $'\033[38;5;208mABC\033[0m' "3"
_check_len ""                       "0"

# ----------------------------------------------------------
echo
echo "--- 11. CSV round trip ---"
# ----------------------------------------------------------
_csv_out=$(python3 -I - "$SCRIPT_DIR" <<'PY'
from ipaddress import IPv4Address
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, sys.argv[1])
from avci import integration, reports
from avci.model import Device

cases = [
    ("\033[32mhello\033[0m", "hello"),
    ("🔐 SSH,🌐 WEB", "🔐 SSH,🌐 WEB"),
    ("plain text", "plain text"),
    ("line\nnewline", "line newline"),
]
rows = [Device(IPv4Address(f"192.0.2.{i}"), labels=text)
        for i, (text, _) in enumerate(cases, 1)]
with tempfile.TemporaryDirectory() as folder:
    loaded = reports.load(integration.export_csv(Path(folder), rows))
if len(loaded) != len(cases):
    sys.exit("CSV row count mismatch")
for (text, expected), row in zip(cases, loaded):
    if row.labels != expected:
        sys.exit(f"CSV: expected {expected!r}, got {row.labels!r}")
    print(f"  [PASS] CSV {text!r}")
PY
)
echo "$_csv_out"
PASS=$((PASS + $(echo "$_csv_out" | grep -c 'PASS')))

# ----------------------------------------------------------
echo
echo "--- 12. run_with_timeout exit code ---"
# ----------------------------------------------------------
_source_fn run_with_timeout

set +e
run_with_timeout 0.5 sleep 10
_rc=$?
set -e
if [[ "$_rc" -eq 124 ]]; then
  ok "run_with_timeout returns exit code 124 on timeout"
else
  fail "run_with_timeout timeout: expected 124, got $_rc"
fi

set +e
run_with_timeout 5 true
_rc=$?
set -e
if [[ "$_rc" -eq 0 ]]; then
  ok "run_with_timeout returns 0 on successful command"
else
  fail "run_with_timeout success: expected 0, got $_rc"
fi

set +e
run_with_timeout 5 /no/such/command 2>/dev/null
_rc=$?
set -e
if [[ "$_rc" -eq 127 ]]; then
  ok "run_with_timeout returns 127 on command not found"
else
  fail "run_with_timeout not-found: expected 127, got $_rc"
fi

# ----------------------------------------------------------
echo
echo "--- 13. mac_for_ip incomplete ARP filtering ---"
# ----------------------------------------------------------
_source_fn mac_for_ip
ARP_CACHE='? (192.168.2.10) at 11:22:33:44:55:66
? (192.168.2.1) at (incomplete)
? (192.168.2.1) at a:b:c:d:e:f'
if [[ "$(mac_for_ip 192.168.2.1)" == a:b:c:d:e:f ]]; then
  ok "ARP exact IP and resolved fallback"
else
  fail "ARP exact IP and resolved fallback"
fi

ARP_CACHE='? (192.168.2.6) at (incomplete) on en0 ifscope [ethernet]'
_got="$(mac_for_ip 192.168.2.6)"
if [[ -z "$_got" ]]; then
  ok "mac_for_ip hides macOS (incomplete)"
else
  fail "mac_for_ip macOS incomplete: expected empty, got '$_got'"
fi

ARP_CACHE='? (192.168.2.7) at <incomplete> on eth0 [ethernet]'
_got="$(mac_for_ip 192.168.2.7)"
if [[ -z "$_got" ]]; then
  ok "mac_for_ip hides Linux <incomplete>"
else
  fail "mac_for_ip Linux incomplete: expected empty, got '$_got'"
fi

ARP_CACHE='? (192.168.2.1) at 50:ff:20:ee:25:17 on en0 ifscope [ethernet]'
_got="$(mac_for_ip 192.168.2.1)"
if [[ "$_got" == "50:ff:20:ee:25:17" ]]; then
  ok "mac_for_ip keeps a resolved MAC"
else
  fail "mac_for_ip resolved MAC: expected 50:ff:20:ee:25:17, got '$_got'"
fi

# ----------------------------------------------------------
echo
echo "--- 14. count_ports range-aware counting ---"
# ----------------------------------------------------------
_source_fn count_ports

_got="$(count_ports "22,80,443")"
if [[ "$_got" == "3" ]]; then
  ok "count_ports counts single ports"
else
  fail "count_ports singles: expected 3, got '$_got'"
fi

_got="$(count_ports "1-1023,1080,8080")"
if [[ "$_got" == "1025" ]]; then
  ok "count_ports expands ranges"
else
  fail "count_ports range: expected 1025, got '$_got'"
fi

# ----------------------------------------------------------
echo
echo "--- 15. hostname-aware labeling ---"
# ----------------------------------------------------------
_source_fn label_from_intel

_got="$(label_from_intel "-" "" "" "" "Dell Inc." "nas-01")"
if [[ "$_got" == *"Storage"* && "$_got" == *"Enterprise"* ]]; then
  ok "label_from_intel uses hostname and vendor context"
else
  fail "label_from_intel hostname: expected Storage + Enterprise, got '$_got'"
fi

_got="$(label_from_intel "-" "" "" "" "-" "kamera-giris")"
if [[ "$_got" == *"CCTV"* ]]; then
  ok "label_from_intel detects CCTV from hostname"
else
  fail "label_from_intel CCTV: expected CCTV, got '$_got'"
fi

echo
echo "--- 16. Run-local packet counters ---"
_source_fn measured_nmap
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/avci-counters.XXXXXXXX")"
trap 'rm -f -- "$RUN_DIR/nmap.footer" "$RUN_DIR/nmap.stats"; rmdir "$RUN_DIR"' EXIT
NMAP_STATS="$RUN_DIR/nmap.stats"
counter_fixture() {
  echo "Nmap done: 1 IP address (1 host up) scanned in 0.11 seconds"
  echo "           Raw packets sent: 1 (40B) | Rcvd: 0 (0B)"
  case "$2" in
    failed) return 17 ;;
    embedded) echo "Other output" ;;
  esac
}
rc=0
measured_nmap counter_fixture failed >/dev/null || rc=$?
if [[ "$rc" -eq 17 && ! -s "$NMAP_STATS" ]]; then
  ok "failed command preserves its status and contributes no counters"
else
  fail "counter collection masked a failure"
fi
measured_nmap counter_fixture embedded >/dev/null
if [[ ! -s "$NMAP_STATS" ]]; then
  ok "counter-like text in content is ignored"
else
  fail "non-final packet counters accepted"
fi
measured_nmap counter_fixture success >/dev/null
measured_nmap counter_fixture success >/dev/null
if [[ "$(wc -l < "$NMAP_STATS")" -eq 2 ]]; then
  ok "two successful invocations contribute two summaries"
else
  fail "counter summaries were lost or duplicated"
fi

# ----------------------------------------------------------
echo
echo "=================================================="
echo " Results: ${PASS} passed  ${FAIL} failed  ${SKIP} skipped"
echo "=================================================="
echo

[[ "$FAIL" -eq 0 ]] && exit 0 || exit 1
