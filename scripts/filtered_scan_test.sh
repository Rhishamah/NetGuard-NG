#!/usr/bin/env bash
# filtered_scan_test.sh - scan ports that silently drop packets, then compare
# the Random Forest with the port-count detector on the capture.
#
# Closed ports answer a SYN with a reset, so ordinary lab scans always get
# replies. This script adds a DROP rule inside the target container's network
# namespace so that ports 100-600 never answer (nmap reports them "filtered"),
# captures one scan, removes the rule, and scores the capture both ways.
#
# The rule exists only inside the lab container and is removed when the script
# ends, including on Ctrl+C or errors. Run it as your normal user (it asks for
# sudo itself):
#
#   scripts/filtered_scan_test.sh [output.csv]
#
# Settings (environment variables): CONTAINER=dvwa IFACE=docker0
#   ATTACKER=172.17.0.1 DROP_RANGE=100:600 PY=.venv/bin/python
set -euo pipefail

CONTAINER=${CONTAINER:-dvwa}
IFACE=${IFACE:-docker0}
ATTACKER=${ATTACKER:-172.17.0.1}
DROP_RANGE=${DROP_RANGE:-100:600}
PY=${PY:-.venv/bin/python}
STOP_TIMEOUT=${STOP_TIMEOUT:-10}
OUT=${1:-data/filtered_scan_01.csv}

cd "$(dirname "$0")/.."

for cmd in docker nsenter nmap iptables; do
  command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }
done
[ -x "$PY" ] || { echo "interpreter not found: $PY (run from the project, after uv sync)" >&2; exit 1; }

# Read the IP from the default bridge network entry. The old top-level
# .NetworkSettings.IPAddress field is deprecated and removed in newer Docker.
TARGET=$(docker inspect -f '{{with index .NetworkSettings.Networks "bridge"}}{{.IPAddress}}{{end}}' "$CONTAINER" 2>/dev/null || true)
PID=$(docker inspect -f '{{.State.Pid}}' "$CONTAINER" 2>/dev/null || true)
if [ -z "$PID" ] || [ "$PID" = "0" ]; then
  echo "container '$CONTAINER' is not running (start it with: docker start $CONTAINER)" >&2
  exit 1
fi
if [ -z "$TARGET" ]; then
  echo "container '$CONTAINER' is running but has no IP on the default bridge network (docker0)." >&2
  echo "Its networks: $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' "$CONTAINER" 2>/dev/null)" >&2
  exit 1
fi

RULE=(-p tcp --dport "$DROP_RANGE" -j DROP)
sudo -v

if sudo nsenter -t "$PID" -n iptables -C INPUT "${RULE[@]}" 2>/dev/null; then
  echo "A matching DROP rule already exists in '$CONTAINER'. Remove it first:" >&2
  echo "  sudo nsenter -t $PID -n iptables -D INPUT ${RULE[*]}" >&2
  exit 1
fi

RULE_ADDED=0
CAP_PID=""

stop_capture() {
  [ -n "$CAP_PID" ] || return 0
  if kill -0 "$CAP_PID" 2>/dev/null; then
    kill -INT "$CAP_PID" 2>/dev/null || true          # lets the capture flush its CSV
    for _ in $(seq 1 $((STOP_TIMEOUT * 5))); do
      kill -0 "$CAP_PID" 2>/dev/null || break
      sleep 0.2
    done
    if kill -0 "$CAP_PID" 2>/dev/null; then
      kill -TERM "$CAP_PID" 2>/dev/null || true
      sleep 1
    fi
    kill -0 "$CAP_PID" 2>/dev/null && kill -KILL "$CAP_PID" 2>/dev/null || true
  fi
  wait "$CAP_PID" 2>/dev/null || true
  CAP_PID=""
}

remove_rule() {
  if [ "$RULE_ADDED" = 1 ]; then
    if sudo nsenter -t "$PID" -n iptables -D INPUT "${RULE[@]}"; then
      echo "[cleanup] DROP rule removed from '$CONTAINER'"
    else
      echo "[cleanup] FAILED to remove the rule; run: sudo nsenter -t $PID -n iptables -D INPUT ${RULE[*]}" >&2
    fi
    RULE_ADDED=0
  fi
}

cleanup() {
  set +e
  stop_capture
  remove_rule
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP    # Ctrl+C or kill still runs the cleanup above

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"

echo "[1/5] Starting capture on $IFACE -> $OUT"
"$PY" scripts/flowmeter_capture.py -i "$IFACE" -c "$OUT" &
CAP_PID=$!
sleep 5
kill -0 "$CAP_PID" 2>/dev/null || { echo "capture exited early (is rmem_max set? is setcap applied?)" >&2; exit 1; }

echo "[2/5] Adding DROP rule for tcp ports $DROP_RANGE inside '$CONTAINER'"
sudo nsenter -t "$PID" -n iptables -I INPUT "${RULE[@]}"
RULE_ADDED=1

echo "[3/5] Scanning $TARGET ports 1-1000 (filtered ports are retried, this can take a minute or two)"
NMAP_OUT=$(mktemp)
sudo nmap -sS -p 1-1000 "$TARGET" > "$NMAP_OUT"   # a failure here aborts; the trap still cleans up
grep -E "^Not shown|^[0-9]+/tcp|scanned in" "$NMAP_OUT" || true
sleep 3

echo "[4/5] Removing the rule and stopping the capture"
remove_rule
stop_capture
rm -f "$NMAP_OUT"

[ -s "$OUT" ] || { echo "capture file is empty: $OUT" >&2; exit 1; }

echo
echo "[5/5] Scoring $OUT"
echo
echo "=== Random Forest (per flow) ==="
uv run python scripts/score_capture.py "$OUT" --mode scan --attacker "$ATTACKER" --target "$TARGET"
echo
echo "=== Port-count detector (per source) ==="
uv run python -m model.scan_detector "$OUT" --attacker "$ATTACKER" --target "$TARGET"
