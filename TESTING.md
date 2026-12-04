# NetGuard-NG: Testing Runbook

How to set up the lab, capture traffic, run attack simulations, and test the
API. All commands assume you are in the **project root** (`NetGuard-NG/`).
Paths are relative, so running from anywhere else will break them.

**Only scan systems you own.** The lab target is a local DVWA Docker container.

---

## 1. Environment check

```bash
cd ~/Documents/NetGuard-NG
source .venv/bin/activate
uv sync
```

Confirm the venv uses uv's own Python, not Anaconda:

```bash
readlink -f .venv/bin/python
# expected: /home/<user>/.local/share/uv/python/cpython-3.13.13-.../bin/python3.13
```

Confirm packet-capture capability is set on that interpreter:

```bash
getcap $(readlink -f .venv/bin/python)
# expected: ... cap_net_admin,cap_net_raw=eip
```

If `getcap` prints nothing, re-apply it (this can be lost if the venv's Python
is rebuilt):

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)
```

Why `setcap` instead of `sudo`: it grants only raw-socket capture rights to this
project's interpreter, rather than running the whole app as root.

Raise the kernel's cap on capture-socket buffers (a port scan is a burst of
about 2,000 packets in 0.2 s, and a small buffer drops most of it; see section 5):

```bash
sudo sysctl -w net.core.rmem_max=33554432
# to keep it across reboots:
echo "net.core.rmem_max=33554432" | sudo tee /etc/sysctl.d/99-netguard.conf
```

---

## 2. Start the target lab

```bash
docker start dvwa
docker inspect dvwa | grep IPAddress    # expected: 172.17.0.2
```

- DVWA web UI: `http://localhost:8080`
- Container traffic flows over the **`docker0`** bridge, not `wlp2s0` (WiFi).
  Capturing on `wlp2s0` will never see it.

---

## 3. Standalone capture test (no API)

Use this to confirm capture works before debugging the API.

**Terminal 1** (no sudo):

```bash
uv run python scripts/flowmeter_capture.py -i docker0 -c data/manual_test.csv
```

**Terminal 2**, while Terminal 1 is running:

```bash
# Attack traffic: SYN port scan (finishes in ~0.2s, so run it several times)
for i in 1 2 3 4; do sudo nmap -sS -p 1-1000 172.17.0.2 > /dev/null; sleep 3; done

# Normal traffic baseline (alternative)
curl http://172.17.0.2/
```

Stop Terminal 1 with `Ctrl+C`, then check:

```bash
wc -l data/manual_test.csv     # expect 100+ lines after scans
```

### Score the capture with the model

```bash
uv run python -c "
import joblib, pandas as pd
from model.live_bridge import prepare_live_flows
rf = joblib.load('model/trained/random_forest.pkl')
X = prepare_live_flows('data/manual_test.csv', list(rf.feature_names_in_))
print(pd.Series(rf.predict(X)).value_counts())
"
```

Reference result: see `EVALUATION.md`. A complete capture of one scan flagged
1000 of 1000 scan-direction flows (median attack probability about 0.82). The
lower figures recorded earlier (69 of 87, or 72 to 77%) came from a lossy live
capture, and the flows that appeared to have no reply were mostly dropped
packets; see the capture-loss section of `EVALUATION.md`. For a per-direction
breakdown of a capture, use:

```bash
uv run python scripts/score_capture.py data/manual_test.csv --mode scan
uv run python -m model.scan_detector data/manual_test.csv --attacker 172.17.0.1 --target 172.17.0.2
```

### Scans of ports that drop packets

`scripts/filtered_scan_test.sh` tests the case where the target never replies.
It adds an iptables DROP rule for a TCP port range inside the target container's
network namespace, captures one scan on `docker0`, removes the rule, and scores
the capture with the Random Forest and the port-count detector. Run it as your
normal user; it asks for sudo itself (`nsenter` and `iptables` change the
container's rules).

```bash
scripts/filtered_scan_test.sh data/filtered_scan_01.csv                    # ports 100-600 drop packets
DROP_RANGE=1:1000 scripts/filtered_scan_test.sh data/filtered_scan_04.csv  # every probed port drops packets
```

- Use a new output name each run: the script deletes the file it is about to
  write.
- Raise `net.core.rmem_max` first (section 1). A lossy capture would look like
  unanswered probes and invalidate the result.
- The rule is removed on exit, including on Ctrl+C and errors. To confirm, run
  `sudo nsenter -t "$(docker inspect -f '{{.State.Pid}}' dvwa)" -n iptables -S INPUT`;
  it should list no DROP rule for the tested range. If one is left behind,
  delete it with the command the script prints, or restart the container (the
  rule lives in its network namespace).
- Expected nmap summary for ports 100-600: 501 filtered, 498 closed, 1 open
  (port 80). For `DROP_RANGE=1:1000`: 1000 filtered and no open ports, and the
  scan takes about 20 seconds.
- `total_ports` in the detector output should be 1000; a lower value means the
  capture lost packets.
- Results are in `EVALUATION.md`.

---

## 4. API test

```bash
uv run uvicorn api.main:app
```

Interactive docs: `http://127.0.0.1:8000/docs`

1. `GET /status` should return `healthy` with the database `connected`.
2. `POST /token` with the admin username and password. The username comes from
   `ADMIN_USERNAME` in `.env`; the password is whatever was hashed into
   `ADMIN_PASSWORD_HASH`.
3. Click **Authorize** and paste the access token.
4. `GET /alerts/` should return `[]` on a fresh database.

### `/analyze` end to end

`/analyze` blocks for 60 seconds while capturing, so the scan must land inside
that window. Script both together:

```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:8000/token \
  -d "username=YOUR_USER&password=YOUR_PASS" \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

curl -s -X POST http://127.0.0.1:8000/analyze/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"interface":"docker0"}' &

sleep 5
for i in 1 2 3 4 5; do sudo nmap -sS -p 1-1000 172.17.0.2 > /dev/null; sleep 2; done
wait
```

### Shorter capture test via `/capture/start`

```bash
curl -X POST http://127.0.0.1:8000/capture/start \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"interface":"docker0","duration_seconds":20}'
```

The response includes an `output` path under `data/captures/` (the server picks
the file; clients can no longer choose a path). Run scans during the 20
seconds, then `wc -l` that file. `/analyze` always writes
`data/captures/analyze_latest.csv`, which you can re-score with the snippet in
section 3.

---

## 5. Gotchas

| Symptom | Cause / fix |
|---|---|
| `FileNotFoundError: 'data/...csv'` | Not in the project root. `cd` to it first. |
| `PermissionError` on a CSV in `data/` | Files were created by a root process. `sudo chown -R $USER:$USER data/` |
| Capture file is empty (0 bytes) | Process was killed with SIGTERM before flushing. `capture_service.py` should send SIGINT first, then wait, then terminate. |
| No scan flows in capture | Scanned too early or only once. nmap finishes in ~0.2s; start the capture first, wait ~5s, scan repeatedly. |
| Capture sees only `239.255.255.250` | That is SSDP broadcast noise. Scan traffic wasn't captured. |
| `getcap` prints nothing | Capability not set, or the venv interpreter changed. Re-run `setcap`. |
| Venv resolves to `anaconda3` | Rebuild with an explicit version: `uv venv --python 3.13.13` |
| `passlib` / `bcrypt` error on hashing | Pin `bcrypt<4.0` (`uv add "bcrypt<4.0"`) |
| `cicflowmeter` crashes with `'bool' object has no attribute 'split'` | Library bug in the packaged CLI (positional arguments). `scripts/flowmeter_capture.py` avoids it, so use that instead of the `cicflowmeter` command. See `notes.md`. |
| A scan shows only a fraction of its ports in the capture (for example ~80 of 1,000) | The capture socket's buffer overflowed during the burst. Scapy sets it to `conf.bufsize` (64 KiB), ignoring `rmem_default`. Capture with `scripts/flowmeter_capture.py` (16 MiB) and make sure `net.core.rmem_max` is at least that (section 1). |
| Port 8000 already in use | `pkill -f uvicorn`, then restart |
| `model/trained/` is empty | Models are gitignored. Download `friday.csv` to `data/cicids2017/` and run `uv run python -m model.detector` |
| API restarts mid-capture | Run uvicorn without `--reload` while testing capture endpoints |
| Old behaviour after editing code (e.g. `KeyError: 'source_ip'`) | A stale uvicorn is still serving the old code. `sudo ss -ltnp 'sport = :8000'`, check the PID's start time with `ps -o pid,user,lstart,cmd -p PID`, stop it, restart without sudo. |
| `/token` returns 429 | Login is limited to 5 attempts per minute per address. Wait a minute. |
| 422 on `/capture/start` or `/analyze` | `interface` must be a real interface name (`ip -br link`). |
| `filtered_scan_test.sh` says the container has no IP on the default bridge network | The container is on another Docker network. The lab assumes the default bridge (`docker0`, `172.17.0.x`); the script prints the container's networks. |
| `filtered_scan_test.sh` stops because a matching DROP rule already exists | A previous run was killed before cleanup. Run the removal command it prints, or restart the container. |

Never run `sudo cicflowmeter` or any `sudo` command that writes into `data/`:
it creates root-owned files that the API process then cannot overwrite.

---

## 6. Known open issues

- Resolved: the `KeyError: 'source_ip'` came from a stale uvicorn process.
  After a restart, `/analyze` on an nmap SYN scan of DVWA returned ATTACK
  (confidence 0.83, 495 flows analyzed).
- Only SYN scans have been validated end to end. TCP-connect, UDP and flood
  traffic are untested, and `/analyze` has not yet been run on benign traffic
  after the `Flow Bytes/s` fix (re-run the baseline).
- Scans of ports that drop packets have been tested with two drop patterns (see
  `EVALUATION.md`). The Random Forest alone misses scans where nothing answers;
  the port-count detector catches them. The all-dropped result is a single run.
- CORS middleware is needed before the Stage 5 dashboard can call the API.
