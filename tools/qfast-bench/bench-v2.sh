#!/usr/bin/env bash
# Parameter-isolated Linux kernel (ip netns + tc netem) benchmark suite for QFAST V2 (qfastv2).
# Runs strictly inside ephemeral network namespaces; never modifies host interfaces,
# bridges, sysctls, or running services. Requires root (or CAP_NET_ADMIN) + ip/tc/python3.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XRAY_BIN="${XRAY_BIN:-}"
PUMP_BIN="${PUMP_BIN:-$SCRIPT_DIR/pump}"
SUITES_RAW=""
MODES="zero-retx bandwidth"
CIPHER="aegis-128l"
CIPHERS_LIST=""
CSV_FILE=""
DRY_RUN=0
DO_LIST=0

# Optional global baseline overrides (empty = suite default).
OVR_RATE=""
OVR_UL_RATE=""
OVR_RTT=""
OVR_LOSS=""
OVR_BUF_MS=""
OVR_DUR=""
OVR_STREAMS=""
OVR_TAIL="2"

# Optional per-suite variable sweep list overrides (space-separated).
LIST_RTTS="10 20 40 60 80 100 120 140 160 180 200 220 240 250"
LIST_RATES="2 5 10 20 50 100 200 500 1000 2000"
LIST_UL_RATES="5 15 50 100 300 500 1000"
LIST_LOSSES="0 0.3 0.5 1 2 3 5 8 10 15 20"
LIST_BURSTS="1 2 3 4 6"
LIST_JITTERS="0 5 10 20 35 50"
LIST_BUFFERS="0 10 20 35 60 120 250"
LIST_STEPS="50:200 100:500 100:800 300:80 800:150"
LIST_ASYMS="5 10 15 30 100"
LIST_DUPLEXES="200:50 500:100 500:500"
LIST_COMPETES="1 2 4"
LIST_MTUS="0 1200 1360 1452"

usage() {
  cat <<'EOF'
Usage: bench-v2.sh --bin <xray> --suite <name[,name...]> [options]

Selection:
  -b, --bin PATH        Path to xray-qfast binary (or env XRAY_BIN)
      --pump PATH       Path to compiled pump binary (auto-built from pump.go if missing)
  -s, --suite NAMES     Comma-separated suites (repeatable). Use --list to inspect all.
  -m, --modes LIST      Space-separated modes (default: "zero-retx bandwidth")
                        Supported: zero-retx | bandwidth | reno | fec-off
      --cipher NAME     AEAD cipher (default: aegis-128l)
      --ciphers LIST    Cipher sweep for --suite max (default: current --cipher)
      --csv PATH        Append machine-readable results to CSV file
      --list            List all available single-variable suites and defaults
      --dry-run         Print planned test cases without running anything
  -h, --help            Show this help

Fixed-baseline overrides (combine freely with any suite for 2D slices):
      --rate MBPS       Override fixed downlink rate (Mbps)
      --ul-rate MBPS    Override fixed uplink rate (Mbps)
      --rtt MS          Override fixed RTT (ms)
      --loss PCT        Override fixed random loss (%)
      --buf-ms MS       Override fixed queue buffer depth (ms)
      --dur SEC         Override per-case duration (sec)
      --streams N       Override parallel TCP stream count
      --tail SEC        Steady-state tail measurement window (default: 2)

Sweep-axis overrides (space-separated values):
      --rtts LIST       For suite rtt     (default: "10 20 40 60 80 100 120 140 160 180 200 220 240 250")
      --rates LIST      For suite bw      (default: "2 5 10 20 50 100 200 500 1000 2000")
      --ul-rates LIST   For suite bw-ul   (default: "5 15 50 100 300 500 1000")
      --losses LIST     For suite loss    (default: "0 0.3 0.5 1 2 3 5 8 10 15 20")
      --bursts LIST     For suite burst   (default: "1 2 3 4 6", mean GE consecutive drop length)
      --jitters LIST    For suite jitter  (default: "0 5 10 20 35 50", one-way +/- ms)
      --buffers LIST    For suite buffer  (default: "0 10 20 35 60 120 250", 0 = hard ISP policer)
      --steps LIST      For suite step    (default: "50:200 100:500 100:800 300:80 800:150")
      --asyms LIST      For suite asym    (default: "5 10 15 30 100", UL Mbps under 1G DL)
      --duplexes LIST   For suite duplex  (default: "200:50 500:100 500:500", DL:UL Mbps)
      --competes LIST   For suite compete (default: "1 2 4", competing TCP CUBIC streams)
      --mtus LIST       For suite mtu     (default: "0 1200 1360 1452", 0 = default DPLPMTUD 1452)

Examples:
  # Only sweep RTT (10..250ms, 20ms step) at fixed 500M clean:
  sudo ./bench-v2.sh -b ./xray-qfast -s rtt

  # Sweep RTT under fixed 300M + 3% random loss:
  sudo ./bench-v2.sh -b ./xray-qfast -s rtt --rate 300 --loss 3

  # Only sweep downlink bandwidth (2M..2G) at fixed 120ms RTT:
  sudo ./bench-v2.sh -b ./xray-qfast -s bw --rtt 120

  # Run burst loss + DPLPMTUD maxMTU sweep and export CSV:
  sudo ./bench-v2.sh -b ./xray-qfast -s burst,mtu --csv results.csv

  # Compare cipher CPU ceilings on bare metal:
  sudo ./bench-v2.sh -b ./xray-qfast -s max --ciphers "aegis-128l aes-128-gcm chacha20-poly1305"
EOF
}

print_suites() {
  cat <<'EOF'
Available parameter-isolated QFAST V2 benchmark suites:

  Suite     Variable Swept                 Default Fixed Baseline         Default Sweep Values
  -------   ----------------------------   ----------------------------   -----------------------------------------------
  smoke     Quick sanity check (4 cases)   mixed representative           5M/100ms/2%, 200M/120ms/5%, 1G/20ms/35ms, 500M GE
  rtt       RTT (ms, 20ms steps <=250ms)   rate=500M  loss=0%  buf=150ms  10 20 40 60 80 100 120 140 160 180 200 220 240 250
  bw        Downlink bandwidth (Mbps)      rtt=80ms   loss=0%  buf=180ms  2 5 10 20 50 100 200 500 1000 2000
  bw-ul     Uplink bandwidth (Mbps)        rtt=40ms   loss=0%  buf=180ms  5 15 50 100 300 500 1000
  loss      Random i.i.d. loss (%)         rate=200M  rtt=120ms buf=180ms 0 0.3 0.5 1 2 3 5 8 10 15 20
  burst     GE mean burst length (pkts)    rate=500M  rtt=120ms loss=5%   1 2 3 4 6
  jitter    One-way jitter / reorder (ms)  rate=200M  rtt=120ms loss=0%   0 5 10 20 35 50
  buffer    Router queue depth (ms)        rate=1000M rtt=20ms  loss=0%   0(policer) 10 20 35 60 120 250
  step      Mid-flight rate jump (t=3s)    rtt=80ms   loss=0%  buf=180ms  50:200 100:500 100:800 300:80 800:150
  asym      Narrow UL ACK channel (Mbps)   dl=1000M   rtt=40ms  loss=0%   5 10 15 30 100
  duplex    Full-duplex DL:UL (Mbps)       rtt=60ms   loss=0%  buf=180ms  200:50 500:100 500:500
  compete   TCP CUBIC competing streams    rate=300M  rtt=100ms buf=200ms 1 2 4
  mtu       DPLPMTUD maxMTU cap            rate=300M  rtt=40ms  loss=0%   0(1452) 1200 1360 1452
  max       Unthrottled CPU/AEAD ceiling   rtt=2ms    loss=0%  streams=6  --ciphers (default: aegis-128l)
  all       Run all 13 core suites above   (long; prefer picking suites)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -b|--bin) XRAY_BIN="$2"; shift 2 ;;
    --pump) PUMP_BIN="$2"; shift 2 ;;
    -s|--suite) SUITES_RAW="${SUITES_RAW:+$SUITES_RAW,}$2"; shift 2 ;;
    -m|--modes) MODES="$2"; shift 2 ;;
    --cipher) CIPHER="$2"; shift 2 ;;
    --ciphers) CIPHERS_LIST="$2"; shift 2 ;;
    --csv) CSV_FILE="$2"; shift 2 ;;
    --rate) OVR_RATE="$2"; shift 2 ;;
    --ul-rate) OVR_UL_RATE="$2"; shift 2 ;;
    --rtt) OVR_RTT="$2"; shift 2 ;;
    --loss) OVR_LOSS="$2"; shift 2 ;;
    --buf-ms) OVR_BUF_MS="$2"; shift 2 ;;
    --dur) OVR_DUR="$2"; shift 2 ;;
    --streams) OVR_STREAMS="$2"; shift 2 ;;
    --tail) OVR_TAIL="$2"; shift 2 ;;
    --rtts) LIST_RTTS="$2"; shift 2 ;;
    --rates) LIST_RATES="$2"; shift 2 ;;
    --ul-rates) LIST_UL_RATES="$2"; shift 2 ;;
    --losses) LIST_LOSSES="$2"; shift 2 ;;
    --bursts) LIST_BURSTS="$2"; shift 2 ;;
    --jitters) LIST_JITTERS="$2"; shift 2 ;;
    --buffers) LIST_BUFFERS="$2"; shift 2 ;;
    --steps) LIST_STEPS="$2"; shift 2 ;;
    --asyms) LIST_ASYMS="$2"; shift 2 ;;
    --duplexes) LIST_DUPLEXES="$2"; shift 2 ;;
    --competes) LIST_COMPETES="$2"; shift 2 ;;
    --mtus) LIST_MTUS="$2"; shift 2 ;;
    --list) DO_LIST=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$DO_LIST" -eq 1 ]]; then
  print_suites
  exit 0
fi

if [[ -z "$SUITES_RAW" ]]; then
  echo "Error: --suite is required (run with --list to see available suites)." >&2
  exit 2
fi

# Expand suite list
IFS=',' read -r -a RAW_ARR <<< "$SUITES_RAW"
SUITES=()
for s in "${RAW_ARR[@]}"; do
  s="${s// /}"
  [[ -z "$s" ]] && continue
  if [[ "$s" == "all" ]]; then
    SUITES+=(rtt bw bw-ul loss burst jitter buffer step asym duplex compete mtu max)
  else
    SUITES+=("$s")
  fi
done

if [[ "$DRY_RUN" -eq 0 ]]; then
  if [[ -z "$XRAY_BIN" || ! -x "$XRAY_BIN" ]]; then
    echo "Error: executable --bin <xray-qfast> is required (got: '${XRAY_BIN}')." >&2
    exit 2
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Error: root privileges required for ephemeral ip netns / tc netem." >&2
    exit 2
  fi
  for cmd in ip tc python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "Error: missing required tool '$cmd'." >&2; exit 2; }
  done
  if [[ ! -x "$PUMP_BIN" ]]; then
    if command -v go >/dev/null 2>&1 && [[ -f "$SCRIPT_DIR/pump.go" ]]; then
      echo "[bench] building $PUMP_BIN from pump.go ..."
      CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$PUMP_BIN" "$SCRIPT_DIR/pump.go"
    else
      echo "Error: pump binary not found at '$PUMP_BIN' and cannot auto-build." >&2
      exit 2
    fi
  fi
fi

# Helpers for picking override vs suite default
pick() { local ovr="$1" def="$2"; [[ -n "$ovr" ]] && echo "$ovr" || echo "$def"; }

calc_limit_pkts() {
  # Total packets in netem = in-flight propagation pipe + target queue buffer (1260B default IPv4 outer pkt).
  python3 - "$1" "$2" "$3" <<'PY'
import math, sys
rate_mbps = float(sys.argv[1])
owd_ms = float(sys.argv[2])
buf_ms = float(sys.argv[3])
pps = rate_mbps * 1e6 / (8.0 * 1260.0)
lim = int(math.ceil(pps * (owd_ms + buf_ms) / 1000.0))
print(max(lim, 64))
PY
}

calc_gemodel() {
  # Convert stationary loss (%) and mean consecutive bad-state burst length B (>=1)
  # into Linux netem `loss gemodel p% r%` (p = P(G->B), r = P(B->G) = 1/B).
  python3 - "$1" "$2" <<'PY'
import sys
loss_pct = float(sys.argv[1])
burst = max(1.0, float(sys.argv[2]))
l = loss_pct / 100.0
if l <= 0:
    print("")
elif burst <= 1.0 / max(1e-6, 1.0 - l) + 1e-6:
    print(f"loss {loss_pct:.3f}%")
else:
    r = max(0.05, min(1.0 - l, 1.0 / burst))
    p = max(0.0, min(0.95, r * l / (1.0 - l)))
    print(f"loss gemodel {p*100:.4f}% {r*100:.4f}%")
PY
}

qfast_settings_json() {
  local mode="$1" cipher="$2" mtu="${3:-}"
  local extra=""
  if [[ -n "$mtu" && "$mtu" != "0" ]]; then
    local qmtu=$(( mtu > 1452 ? 1452 : (mtu < 1200 ? 1200 : mtu) ))
    extra=",\"maxMTU\":$qmtu"
  fi
  case "$mode" in
    zero-retx) echo "{\"cipher\":\"$cipher\",\"priority\":\"zero-retx\"$extra}" ;;
    bandwidth) echo "{\"cipher\":\"$cipher\",\"priority\":\"bandwidth\"$extra}" ;;
    reno)      echo "{\"cipher\":\"$cipher\",\"congestion\":\"reno\"$extra}" ;;
    fec-off)   echo "{\"cipher\":\"$cipher\",\"priority\":\"bandwidth\",\"fec\":{\"mode\":\"off\"}$extra}" ;;
    *)         echo "Error: unsupported mode '$mode'" >&2; exit 2 ;;
  esac
}

WORK=""
NS_SRV="qf_bsrv_$$"
NS_CLI="qf_bcli_$$"
NS_RTR="qf_brtr_$$"
RTR_READY=0

cleanup() {
  for ns in "$NS_SRV" "$NS_CLI" "$NS_RTR"; do
    for p in $(ip netns pids "$ns" 2>/dev/null || true); do
      kill "$p" 2>/dev/null || true
    done
    ip netns del "$ns" 2>/dev/null || true
  done
  [[ -n "$WORK" ]] && rm -rf "$WORK"
}

setup_netns() {
  WORK=$(mktemp -d /tmp/qfbench.XXXXXX)
  trap cleanup EXIT
  ip netns add "$NS_SRV"
  ip netns add "$NS_CLI"
  ip link add "qfbs_$$" type veth peer name "qfbc_$$"
  ip link set "qfbs_$$" netns "$NS_SRV" name eth0
  ip link set "qfbc_$$" netns "$NS_CLI" name eth0
  ip -n "$NS_SRV" link set lo up
  ip -n "$NS_CLI" link set lo up
  ip -n "$NS_SRV" addr add 10.91.0.2/24 dev eth0
  ip -n "$NS_CLI" addr add 10.91.0.1/24 dev eth0
  ip -n "$NS_SRV" addr add fd91::2/64 dev eth0 nodad
  ip -n "$NS_CLI" addr add fd91::1/64 dev eth0 nodad
  ip -n "$NS_SRV" link set eth0 up
  ip -n "$NS_CLI" link set eth0 up
  ip netns exec "$NS_SRV" "$PUMP_BIN" -mode server -addr 10.91.0.2:19000 </dev/null >/dev/null 2>&1 &
}

setup_router_netns() {
  [[ "$RTR_READY" -eq 1 ]] && return
  ip netns add "$NS_RTR"
  ip link add "qfbrc_$$" type veth peer name "qfbc1_$$"
  ip link add "qfbrs_$$" type veth peer name "qfbs1_$$"
  ip link set "qfbrc_$$" netns "$NS_RTR" name ethc
  ip link set "qfbc1_$$" netns "$NS_CLI" name eth1
  ip link set "qfbrs_$$" netns "$NS_RTR" name eths
  ip link set "qfbs1_$$" netns "$NS_SRV" name eth1
  ip -n "$NS_RTR" link set lo up
  ip -n "$NS_RTR" link set ethc mtu 1500 up
  ip -n "$NS_RTR" link set eths mtu 1500 up
  ip -n "$NS_CLI" link set eth1 mtu 1500 up
  ip -n "$NS_SRV" link set eth1 mtu 1500 up
  ip -n "$NS_CLI" addr add 10.90.1.2/24 dev eth1
  ip -n "$NS_RTR" addr add 10.90.1.1/24 dev ethc
  ip -n "$NS_RTR" addr add 10.90.2.1/24 dev eths
  ip -n "$NS_SRV" addr add 10.90.2.2/24 dev eth1
  ip -n "$NS_CLI" route add 10.90.2.0/24 via 10.90.1.1
  ip -n "$NS_SRV" route add 10.90.1.0/24 via 10.90.2.1
  ip netns exec "$NS_RTR" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_SRV" "$PUMP_BIN" -mode server -addr 10.90.2.2:19001 </dev/null >/dev/null 2>&1 &
  RTR_READY=1
}

reset_direct_tc() {
  # Always del + add so kernel netem drop counters reset strictly to 0 per test case.
  ip netns exec "$NS_SRV" tc qdisc del dev eth0 root 2>/dev/null || true
  ip netns exec "$NS_SRV" tc qdisc del dev eth0 ingress 2>/dev/null || true
  ip netns exec "$NS_CLI" tc qdisc del dev eth0 root 2>/dev/null || true
  ip netns exec "$NS_CLI" tc qdisc del dev eth0 ingress 2>/dev/null || true
}

init_csv() {
  [[ -z "$CSV_FILE" || "$DRY_RUN" -eq 1 ]] && return
  if [[ ! -f "$CSV_FILE" ]]; then
    echo "suite,label,mode,cipher,avg_mbps,steady_mbps,ping_p50_ms,retx_pct,fec_pct,stream_red_pct,dgram_red_pct,path_mtu,cc_state,cc_bw_mbps,drops,note" > "$CSV_FILE"
  fi
}

record_and_print() {
  local suite="$1" label="$2" mode="$3" cipher="$4" avg="$5" steady="$6" p50="$7" stats_file="$8" drops="$9" note="${10:-}"
  local fields
  fields=$(python3 - "$stats_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    d = {}
if isinstance(d, dict) and d.get("instances"):
    inst = d["instances"]
    d = inst[0] if isinstance(inst, list) else next(iter(inst.values()))
retx = float(d.get("quic_stream_retx_pct", 0.0))
ts = int(d.get("fec_tx_sources", 0))
tr = int(d.get("fec_tx_repairs", 0))
par = (tr * 100.0 / ts) if ts > 0 else 0.0
sred = float(d.get("fec_stream_red_bps", 0)) / 100.0
dred = float(d.get("fec_dgram_red_bps", 0)) / 100.0
mtu = int(d.get("path_mtu", 0))
st = str(d.get("cc_state", "")) or "-"
bw = float(d.get("cc_max_bw_mbps", 0.0)) or float(d.get("cc_pacing_mbps", 0.0))
print(f"{retx:.2f} {par:.1f} {sred:.1f} {dred:.1f} {mtu} {st} {bw:.0f}")
PY
)
  local retx par sred dred mtu st bw
  read -r retx par sred dred mtu st bw <<< "$fields"
  local note_sfx=""
  [[ -n "$note" ]] && note_sfx=" | $note"
  printf "  %-18s | %-9s | avg=%7.1fM | steady=%7.1fM | p50=%4.0fms | retx=%5s%% | fec=%4s%% (s=%4s%% d=%4s%%) | mtu=%4d | cc=%s@%sM | drop=%s%s\n" \
    "$label" "$mode" "$avg" "$steady" "$p50" "$retx" "$par" "$sred" "$dred" "$mtu" "$st" "$bw" "$drops" "$note_sfx"
  if [[ -n "$CSV_FILE" ]]; then
    echo "$suite,$label,$mode,$cipher,$avg,$steady,$p50,$retx,$par,$sred,$dred,$mtu,$st,$bw,$drops,$note" >> "$CSV_FILE"
  fi
}

tc_drop_count() {
  local ns="$1" dev="$2"
  ip netns exec "$ns" tc -s qdisc show dev "$dev" | python3 -c "import re,sys; print(sum(int(x) for x in re.findall(r'dropped\s+(\d+)', sys.stdin.read())))"
}

run_direct_case() {
  local suite="$1" label="$2" dir="$3" streams="$4" dur="$5" cipher="$6"
  local srv_tc="$7" cli_tc="$8" policer_mbps="${9:-}" step_at="${10:-}" step_tc="${11:-}"

  for mode in $MODES; do
    if [[ "$DRY_RUN" -eq 1 ]]; then
      printf "  [dry-run] %-8s | %-18s | %-9s | cipher=%s dir=%s streams=%s dur=%ss | srv='%s' cli='%s'%s%s\n" \
        "$suite" "$label" "$mode" "$cipher" "$dir" "$streams" "$dur" "$srv_tc" "$cli_tc" \
        "${policer_mbps:+ policer=${policer_mbps}M}" "${step_at:+ step@${step_at}s='${step_tc}'}"
      continue
    fi
    reset_direct_tc
    [[ -n "$srv_tc" ]] && ip netns exec "$NS_SRV" tc qdisc add dev eth0 root handle 1: $srv_tc
    [[ -n "$cli_tc" ]] && ip netns exec "$NS_CLI" tc qdisc add dev eth0 root handle 1: $cli_tc
    if [[ -n "$policer_mbps" ]]; then
      local burst_k=$(( policer_mbps >= 500 ? 64 : 32 ))
      ip netns exec "$NS_CLI" tc qdisc add dev eth0 handle ffff: ingress
      ip netns exec "$NS_CLI" tc filter add dev eth0 parent ffff: protocol ip u32 match u32 0 0 police rate "${policer_mbps}mbit" burst "${burst_k}k" drop flowid :1
    fi

    local sf="$WORK/s.json" cf="$WORK/c.json"
    rm -f "$sf" "$cf"
    cat > "$WORK/srv.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"10.91.0.2","port":4443,"protocol":"qfastv2","settings":{"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"$cipher"}}}],"outbounds":[{"protocol":"freedom"}]}
EOF
    local qf_json
    qf_json=$(qfast_settings_json "$mode" "$cipher")
    cat > "$WORK/cli.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":10910,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"qfastv2","settings":{"address":"10.91.0.2","port":4443,"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":$qf_json}}]}
EOF
    ip netns exec "$NS_SRV" env QFASTV2_STATS_FILE="$sf" "$XRAY_BIN" run -c "$WORK/srv.json" </dev/null >/dev/null 2>&1 &
    local sp=$!
    ip netns exec "$NS_CLI" env QFASTV2_STATS_FILE="$cf" "$XRAY_BIN" run -c "$WORK/cli.json" </dev/null >/dev/null 2>&1 &
    local cp=$!
    sleep 0.22

    local upflag="" tx_stats="$sf" drop_ns="$NS_SRV"
    if [[ "$dir" == "up" ]]; then
      upflag="-upload"; tx_stats="$cf"; drop_ns="$NS_CLI"
    fi
    local stp=""
    if [[ -n "$step_at" && -n "$step_tc" ]]; then
      ( sleep "$step_at"; ip netns exec "$drop_ns" tc qdisc change dev eth0 root handle 1: $step_tc 2>/dev/null || true ) &
      stp=$!
    fi

    local res
    res=$(ip netns exec "$NS_CLI" "$PUMP_BIN" -mode client -addr 127.0.0.1:10910 -target 10.91.0.2 -port 19000 $upflag -streams "$streams" -dur "${dur}s" -tail "${OVR_TAIL}s")
    sleep 0.18
    [[ -n "$stp" ]] && wait "$stp" 2>/dev/null || true

    local drops
    if [[ -n "$policer_mbps" ]]; then
      drops=$(ip netns exec "$NS_CLI" tc -s filter show dev eth0 parent ffff: | python3 -c "import re,sys; m=re.findall(r'overlimits\s+(\d+)', sys.stdin.read()); print(m[0] if m else 0)")
    else
      drops=$(tc_drop_count "$drop_ns" eth0)
    fi
    kill "$cp" "$sp" 2>/dev/null || true
    wait "$cp" "$sp" 2>/dev/null || true

    local avg steady p50
    read -r avg steady p50 <<< "$res"
    record_and_print "$suite" "$label" "$mode" "$cipher" "$avg" "$steady" "$p50" "$tx_stats" "$drops"
  done
}

suite_smoke() {
  echo; echo "=== SUITE: smoke (4 representative sanity checks) ==="
  local lim1 lim2 lim3 lim4 ge
  lim1=$(calc_limit_pkts 5 50 200)
  run_direct_case smoke "5M/100ms/2%" down 2 6 "$CIPHER" "netem delay 50ms rate 5mbit limit $lim1 loss 2%" "netem delay 50ms rate 5mbit limit $lim1"
  lim2=$(calc_limit_pkts 200 60 180)
  run_direct_case smoke "200M/120ms/5%" down 4 6 "$CIPHER" "netem delay 60ms rate 200mbit limit $lim2 loss 5%" "netem delay 60ms rate 100mbit limit $lim2"
  lim3=$(calc_limit_pkts 1000 10 35)
  run_direct_case smoke "1G/20ms/buf35ms" down 4 6 "$CIPHER" "netem delay 10ms rate 1000mbit limit $lim3" "netem delay 10ms rate 1000mbit limit $lim3"
  lim4=$(calc_limit_pkts 500 60 180)
  ge=$(calc_gemodel 5 3)
  run_direct_case smoke "500M/120ms/GE3" down 4 7 "$CIPHER" "netem delay 60ms rate 500mbit limit $lim4 $ge" "netem delay 60ms rate 200mbit limit $lim4"
}

suite_rtt() {
  local rate loss buf dur streams loss_arg=""
  rate=$(pick "$OVR_RATE" 500); loss=$(pick "$OVR_LOSS" 0); buf=$(pick "$OVR_BUF_MS" 150)
  dur=$(pick "$OVR_DUR" 5); streams=$(pick "$OVR_STREAMS" 4)
  [[ "$loss" != "0" ]] && loss_arg="loss ${loss}%"
  echo; echo "=== SUITE: rtt (fixed rate=${rate}M, loss=${loss}%, buf=${buf}ms | sweep RTT ms) ==="
  for rtt in $LIST_RTTS; do
    local owd lim
    owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
    lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
    run_direct_case rtt "rtt=${rtt}ms" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim $loss_arg" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim"
  done
}

suite_bw() {
  local rtt loss buf dur streams owd loss_arg=""
  rtt=$(pick "$OVR_RTT" 80); loss=$(pick "$OVR_LOSS" 0); buf=$(pick "$OVR_BUF_MS" 180)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  [[ "$loss" != "0" ]] && loss_arg="loss ${loss}%"
  echo; echo "=== SUITE: bw (fixed rtt=${rtt}ms, loss=${loss}%, buf=${buf}ms | sweep DL Mbps) ==="
  for rate in $LIST_RATES; do
    local st="$streams" ul="$rate" lim ulim
    if python3 -c "exit(0 if float($rate) <= 10 else 1)"; then st=2; fi
    if python3 -c "exit(0 if float($rate) >= 1000 else 1)"; then st=$(pick "$OVR_STREAMS" 6); fi
    lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
    ulim=$(calc_limit_pkts "$ul" "$owd" "$buf")
    run_direct_case bw "dl=${rate}M" down "$st" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim $loss_arg" \
      "netem delay ${owd}ms rate ${ul}mbit limit $ulim"
  done
}

suite_bw_ul() {
  local rtt loss buf dur streams owd loss_arg=""
  rtt=$(pick "$OVR_RTT" 40); loss=$(pick "$OVR_LOSS" 0); buf=$(pick "$OVR_BUF_MS" 180)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  [[ "$loss" != "0" ]] && loss_arg="loss ${loss}%"
  echo; echo "=== SUITE: bw-ul (fixed rtt=${rtt}ms, loss=${loss}%, buf=${buf}ms | sweep UL Mbps) ==="
  for rate in $LIST_UL_RATES; do
    local st="$streams" lim
    if python3 -c "exit(0 if float($rate) <= 10 else 1)"; then st=2; fi
    lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
    run_direct_case bw-ul "ul=${rate}M" up "$st" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim $loss_arg"
  done
}

suite_loss() {
  local rate rtt buf dur streams owd lim
  rate=$(pick "$OVR_RATE" 200); rtt=$(pick "$OVR_RTT" 120); buf=$(pick "$OVR_BUF_MS" 180)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
  echo; echo "=== SUITE: loss (fixed rate=${rate}M, rtt=${rtt}ms, buf=${buf}ms | sweep random loss %) ==="
  for l in $LIST_LOSSES; do
    local larg=""
    if python3 -c "exit(0 if float($l) > 0 else 1)"; then larg="loss ${l}%"; fi
    run_direct_case loss "loss=${l}%" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim $larg" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim"
  done
}

suite_burst() {
  local rate rtt loss buf dur streams owd lim
  rate=$(pick "$OVR_RATE" 500); rtt=$(pick "$OVR_RTT" 120); loss=$(pick "$OVR_LOSS" 5)
  buf=$(pick "$OVR_BUF_MS" 180); dur=$(pick "$OVR_DUR" 7); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
  echo; echo "=== SUITE: burst (fixed rate=${rate}M, rtt=${rtt}ms, steady loss=${loss}% | sweep GE mean burst) ==="
  for b in $LIST_BURSTS; do
    local ge
    ge=$(calc_gemodel "$loss" "$b")
    run_direct_case burst "burst=${b} (${loss}%)" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim $ge" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim"
  done
}

suite_jitter() {
  local rate rtt loss buf dur streams owd lim larg=""
  rate=$(pick "$OVR_RATE" 200); rtt=$(pick "$OVR_RTT" 120); loss=$(pick "$OVR_LOSS" 0)
  buf=$(pick "$OVR_BUF_MS" 180); dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
  [[ "$loss" != "0" ]] && larg="loss ${loss}%"
  echo; echo "=== SUITE: jitter (fixed rate=${rate}M, rtt=${rtt}ms, loss=${loss}% | sweep +/- OWD jitter ms) ==="
  for j in $LIST_JITTERS; do
    local jarg=""
    [[ "$j" != "0" ]] && jarg="${j}ms"
    run_direct_case jitter "jitter=±${j}ms" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms $jarg rate ${rate}mbit limit $lim $larg" \
      "netem delay ${owd}ms rate ${rate}mbit limit $lim"
  done
}

suite_buffer() {
  local rate rtt loss dur streams owd larg=""
  rate=$(pick "$OVR_RATE" 1000); rtt=$(pick "$OVR_RTT" 20); loss=$(pick "$OVR_LOSS" 0)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  [[ "$loss" != "0" ]] && larg="loss ${loss}%"
  echo; echo "=== SUITE: buffer (fixed rate=${rate}M, rtt=${rtt}ms, loss=${loss}% | sweep queue depth ms, 0=policer) ==="
  for bms in $LIST_BUFFERS; do
    if [[ "$bms" == "0" ]]; then
      run_direct_case buffer "policer(0ms)" down "$streams" "$dur" "$CIPHER" \
        "netem delay ${owd}ms limit 30000 $larg" \
        "netem delay ${owd}ms limit 30000" \
        "$rate"
    else
      local lim
      lim=$(calc_limit_pkts "$rate" "$owd" "$bms")
      run_direct_case buffer "buf=${bms}ms" down "$streams" "$dur" "$CIPHER" \
        "netem delay ${owd}ms rate ${rate}mbit limit $lim $larg" \
        "netem delay ${owd}ms rate ${rate}mbit limit $lim"
    fi
  done
}

suite_step() {
  local rtt buf streams owd
  rtt=$(pick "$OVR_RTT" 80); buf=$(pick "$OVR_BUF_MS" 180); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  echo; echo "=== SUITE: step (fixed rtt=${rtt}ms, buf=${buf}ms | mid-flight jump at t=3s) ==="
  for pair in $LIST_STEPS; do
    local r1="${pair%%:*}" r2="${pair##*:}" dur lim1 lim2 ulim
    if python3 -c "exit(0 if float($r2) < float($r1) else 1)"; then
      dur=$(pick "$OVR_DUR" 14) # drop scenarios need enough tail to drain retransmissions
    else
      dur=$(pick "$OVR_DUR" 9)
    fi
    lim1=$(calc_limit_pkts "$r1" "$owd" "$buf")
    lim2=$(calc_limit_pkts "$r2" "$owd" "$buf")
    ulim=$(( lim1 > lim2 ? lim1 : lim2 ))
    run_direct_case step "${r1}M->${r2}M" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${r1}mbit limit $lim1" \
      "netem delay ${owd}ms rate 1000mbit limit $ulim" \
      "" "3" "netem delay ${owd}ms rate ${r2}mbit limit $lim2"
  done
}

suite_asym() {
  local dl rtt buf dur streams owd dlim
  dl=$(pick "$OVR_RATE" 1000); rtt=$(pick "$OVR_RTT" 40); buf=$(pick "$OVR_BUF_MS" 150)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 6)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  dlim=$(calc_limit_pkts "$dl" "$owd" "$buf")
  echo; echo "=== SUITE: asym (fixed DL=${dl}M, rtt=${rtt}ms | sweep UL ACK Mbps) ==="
  for ul in $LIST_ASYMS; do
    local ulim
    ulim=$(calc_limit_pkts "$ul" "$owd" "$buf")
    run_direct_case asym "${dl}M/${ul}M" down "$streams" "$dur" "$CIPHER" \
      "netem delay ${owd}ms rate ${dl}mbit limit $dlim" \
      "netem delay ${owd}ms rate ${ul}mbit limit $ulim"
  done
}

suite_duplex() {
  local rtt buf dur owd
  rtt=$(pick "$OVR_RTT" 60); buf=$(pick "$OVR_BUF_MS" 180); dur=$(pick "$OVR_DUR" 6)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  echo; echo "=== SUITE: duplex (fixed rtt=${rtt}ms, buf=${buf}ms | simultaneous DL:UL Mbps) ==="
  for pair in $LIST_DUPLEXES; do
    local dl="${pair%%:*}" ul="${pair##*:}" dlim ulim
    dlim=$(calc_limit_pkts "$dl" "$owd" "$buf")
    ulim=$(calc_limit_pkts "$ul" "$owd" "$buf")
    for mode in $MODES; do
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf "  [dry-run] duplex   | %-18s | %-9s | rtt=%sms dur=%ss\n" "${dl}+${ul}M" "$mode" "$rtt" "$dur"
        continue
      fi
      reset_direct_tc
      ip netns exec "$NS_SRV" tc qdisc add dev eth0 root netem delay "${owd}ms" rate "${dl}mbit" limit "$dlim"
      ip netns exec "$NS_CLI" tc qdisc add dev eth0 root netem delay "${owd}ms" rate "${ul}mbit" limit "$ulim"
      local sf="$WORK/s.json" cf="$WORK/c.json"
      rm -f "$sf" "$cf"
      cat > "$WORK/srv.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"10.91.0.2","port":4443,"protocol":"qfastv2","settings":{"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"$CIPHER"}}}],"outbounds":[{"protocol":"freedom"}]}
EOF
      cat > "$WORK/cli.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":10910,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"qfastv2","settings":{"address":"10.91.0.2","port":4443,"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":$(qfast_settings_json "$mode" "$CIPHER")}}]}
EOF
      ip netns exec "$NS_SRV" env QFASTV2_STATS_FILE="$sf" "$XRAY_BIN" run -c "$WORK/srv.json" </dev/null >/dev/null 2>&1 & local sp=$!
      ip netns exec "$NS_CLI" env QFASTV2_STATS_FILE="$cf" "$XRAY_BIN" run -c "$WORK/cli.json" </dev/null >/dev/null 2>&1 & local cp=$!
      sleep 0.22
      ip netns exec "$NS_CLI" "$PUMP_BIN" -mode client -addr 127.0.0.1:10910 -target 10.91.0.2 -port 19000 -streams 4 -dur "${dur}s" -tail "${OVR_TAIL}s" > "$WORK/dl.txt" & local dp=$!
      ip netns exec "$NS_CLI" "$PUMP_BIN" -mode client -addr 127.0.0.1:10910 -target 10.91.0.2 -port 19000 -upload -no-ping -streams 2 -dur "${dur}s" -tail "${OVR_TAIL}s" > "$WORK/ul.txt" & local up=$!
      wait "$dp" "$up"
      sleep 0.18
      local ddrop udrop
      ddrop=$(tc_drop_count "$NS_SRV" eth0); udrop=$(tc_drop_count "$NS_CLI" eth0)
      kill "$cp" "$sp" 2>/dev/null || true; wait "$cp" "$sp" 2>/dev/null || true
      read -r davg dstd dp50 < "$WORK/dl.txt"
      read -r uavg ustd up50 < "$WORK/ul.txt"
      record_and_print duplex "${dl}+${ul}M:DL" "$mode" "$CIPHER" "$davg" "$dstd" "$dp50" "$sf" "$ddrop"
      record_and_print duplex "${dl}+${ul}M:UL" "$mode" "$CIPHER" "$uavg" "$ustd" "$dp50" "$cf" "$udrop"
    done
  done
}

suite_compete() {
  local rate rtt buf dur streams owd lim
  rate=$(pick "$OVR_RATE" 300); rtt=$(pick "$OVR_RTT" 100); buf=$(pick "$OVR_BUF_MS" 200)
  dur=$(pick "$OVR_DUR" 8); streams=$(pick "$OVR_STREAMS" 2)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
  echo; echo "=== SUITE: compete (fixed rate=${rate}M, rtt=${rtt}ms, buf=${buf}ms | sweep TCP CUBIC flows) ==="
  for nflow in $LIST_COMPETES; do
    for mode in $MODES; do
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf "  [dry-run] compete  | %-18s | %-9s | qfast_streams=%s dur=%ss\n" "cubic=${nflow}" "$mode" "$streams" "$dur"
        continue
      fi
      reset_direct_tc
      ip netns exec "$NS_SRV" tc qdisc add dev eth0 root netem delay "${owd}ms" rate "${rate}mbit" limit "$lim"
      ip netns exec "$NS_CLI" tc qdisc add dev eth0 root netem delay "${owd}ms" rate "${rate}mbit" limit "$lim"
      local sf="$WORK/s.json"; rm -f "$sf"
      cat > "$WORK/srv.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"10.91.0.2","port":4443,"protocol":"qfastv2","settings":{"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"$CIPHER"}}}],"outbounds":[{"protocol":"freedom"}]}
EOF
      cat > "$WORK/cli.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":10910,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"qfastv2","settings":{"address":"10.91.0.2","port":4443,"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":$(qfast_settings_json "$mode" "$CIPHER")}}]}
EOF
      ip netns exec "$NS_SRV" env QFASTV2_STATS_FILE="$sf" "$XRAY_BIN" run -c "$WORK/srv.json" </dev/null >/dev/null 2>&1 & local sp=$!
      ip netns exec "$NS_CLI" "$XRAY_BIN" run -c "$WORK/cli.json" </dev/null >/dev/null 2>&1 & local cp=$!
      sleep 0.22
      local xdur=$(( dur + 2 ))
      ip netns exec "$NS_CLI" "$PUMP_BIN" -mode raw -target 10.91.0.2 -port 19000 -streams "$nflow" -dur "${xdur}s" > "$WORK/cub.txt" & local xp=$!
      sleep 1.0 # let TCP CUBIC pre-fill queue
      local res
      res=$(ip netns exec "$NS_CLI" "$PUMP_BIN" -mode client -addr 127.0.0.1:10910 -target 10.91.0.2 -port 19000 -streams "$streams" -dur "${dur}s" -tail "${OVR_TAIL}s")
      wait "$xp" 2>/dev/null || true
      local drops cubic_m
      drops=$(tc_drop_count "$NS_SRV" eth0)
      cubic_m=$(cat "$WORK/cub.txt" 2>/dev/null || echo 0)
      kill "$cp" "$sp" 2>/dev/null || true; wait "$cp" "$sp" 2>/dev/null || true
      read -r avg std p50 <<< "$res"
      record_and_print compete "cubic=${nflow}" "$mode" "$CIPHER" "$avg" "$std" "$p50" "$sf" "$drops" "cubic=${cubic_m}M"
    done
  done
}

suite_mtu() {
  local rate rtt buf dur streams owd lim
  rate=$(pick "$OVR_RATE" 300); rtt=$(pick "$OVR_RTT" 40); buf=$(pick "$OVR_BUF_MS" 180)
  dur=$(pick "$OVR_DUR" 6); streams=$(pick "$OVR_STREAMS" 4)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  lim=$(calc_limit_pkts "$rate" "$owd" "$buf")
  echo; echo "=== SUITE: mtu (fixed rate=${rate}M, rtt=${rtt}ms | sweep DPLPMTUD maxMTU cap) ==="
  [[ "$DRY_RUN" -eq 0 ]] && setup_router_netns
  for item in $LIST_MTUS; do
    local link_mtu cfg_mtu="$item" label="maxMTU=${item}"
    if [[ "$item" == "0" ]]; then
      link_mtu=1280
      label="default(1280)"
    else
      # Outer IPv4 (20B) + UDP (8B) = 28B; keep link MTU >= 1280 so RFC 9000 1200B QUIC packets traverse cleanly.
      link_mtu=$(( item + 28 ))
      (( link_mtu < 1280 )) && link_mtu=1280
      (( link_mtu > 1500 )) && link_mtu=1500
    fi
    for mode in $MODES; do
      if [[ "$DRY_RUN" -eq 1 ]]; then
        printf "  [dry-run] mtu      | %-18s | %-9s | link_mtu=%s cfg_mtu=%s dur=%ss\n" "$label" "$mode" "$link_mtu" "$cfg_mtu" "$dur"
        continue
      fi
      ip netns exec "$NS_RTR" tc qdisc del dev ethc root 2>/dev/null || true
      ip netns exec "$NS_RTR" tc qdisc del dev eths root 2>/dev/null || true
      ip -n "$NS_RTR" link set ethc mtu "$link_mtu"
      ip -n "$NS_RTR" link set eths mtu "$link_mtu"
      ip netns exec "$NS_RTR" tc qdisc add dev ethc root netem delay "${owd}ms" rate "${rate}mbit" limit "$lim"
      ip netns exec "$NS_RTR" tc qdisc add dev eths root netem delay "${owd}ms" rate "${rate}mbit" limit "$lim"

      local sf="$WORK/sm.json" srv_mtu_frag=""
      rm -f "$sf"
      if [[ "$cfg_mtu" != "0" ]]; then
        local qmtu=$(( cfg_mtu > 1452 ? 1452 : (cfg_mtu < 1200 ? 1200 : cfg_mtu) ))
        srv_mtu_frag=",\"maxMTU\":$qmtu"
      fi
      cat > "$WORK/srvm.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"10.90.2.2","port":4444,"protocol":"qfastv2","settings":{"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":{"cipher":"$CIPHER"$srv_mtu_frag}}}],"outbounds":[{"protocol":"freedom"}]}
EOF
      cat > "$WORK/clim.json" <<EOF
{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":10911,"protocol":"socks","settings":{"udp":true}}],"outbounds":[{"protocol":"qfastv2","settings":{"address":"10.90.2.2","port":4444,"psk":"bench-psk"},"streamSettings":{"network":"qfastv2","security":"none","qfastv2Settings":$(qfast_settings_json "$mode" "$CIPHER" "$cfg_mtu")}}]}
EOF
      ip netns exec "$NS_SRV" env QFASTV2_STATS_FILE="$sf" "$XRAY_BIN" run -c "$WORK/srvm.json" </dev/null >/dev/null 2>&1 & local sp=$!
      ip netns exec "$NS_CLI" "$XRAY_BIN" run -c "$WORK/clim.json" </dev/null >/dev/null 2>&1 & local cp=$!
      sleep 0.22

      local res
      res=$(ip netns exec "$NS_CLI" "$PUMP_BIN" -mode client -addr 127.0.0.1:10911 -target 10.90.2.2 -port 19001 -streams "$streams" -dur "${dur}s" -tail "${OVR_TAIL}s")
      sleep 0.18
      local drops
      drops=$(tc_drop_count "$NS_RTR" ethc)
      kill "$cp" "$sp" 2>/dev/null || true; wait "$cp" "$sp" 2>/dev/null || true
      read -r avg std p50 <<< "$res"
      record_and_print mtu "$label" "$mode" "$CIPHER" "$avg" "$std" "$p50" "$sf" "$drops"
    done
  done
}

suite_max() {
  local dur streams rtt owd clist
  dur=$(pick "$OVR_DUR" 5); streams=$(pick "$OVR_STREAMS" 6); rtt=$(pick "$OVR_RTT" 2)
  owd=$(python3 -c "print(f'{float($rtt)/2:.1f}')")
  clist="${CIPHERS_LIST:-$CIPHER}"
  echo; echo "=== SUITE: max (unthrottled veth, rtt=${rtt}ms, streams=${streams} | CPU/AEAD/GSO ceiling) ==="
  for c in $clist; do
    run_direct_case max "cipher=${c}" down "$streams" "$dur" "$c" \
      "netem delay ${owd}ms limit 50000" \
      "netem delay ${owd}ms limit 50000"
  done
}

if [[ "$DRY_RUN" -eq 0 ]]; then
  echo "=== HOST ==="
  uname -sr
  lscpu | grep -E "Model name|CPU\(s\):" | head -n 2
  sysctl net.core.rmem_max net.core.wmem_max 2>/dev/null || true
  setup_netns
  init_csv
fi

for s in "${SUITES[@]}"; do
  case "$s" in
    smoke)   suite_smoke ;;
    rtt)     suite_rtt ;;
    bw)      suite_bw ;;
    bw-ul)   suite_bw_ul ;;
    loss)    suite_loss ;;
    burst)   suite_burst ;;
    jitter)  suite_jitter ;;
    buffer)  suite_buffer ;;
    step)    suite_step ;;
    asym)    suite_asym ;;
    duplex)  suite_duplex ;;
    compete) suite_compete ;;
    mtu)     suite_mtu ;;
    max)     suite_max ;;
    *) echo "Error: unknown suite '$s' (use --list)." >&2; exit 2 ;;
  esac
done
