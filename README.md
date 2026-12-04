# NetGuard-NG

Network anomaly detection for a lab network. It captures traffic, turns it into
flow features, and scores each flow with a Random Forest trained on the CICIDS
2017 dataset. Results are served by an authenticated FastAPI backend and stored
as alerts.

> **Status:** backend complete and tested against nmap SYN scans in a Docker
> lab. A React dashboard is planned. Read [Limitations](#limitations) before
> relying on the numbers.
>
> **Authorized use only.** Capture traffic on, and scan, only networks and
> systems you own or have explicit permission to test.

## How it works

```mermaid
flowchart LR
    A[Network interface<br/>e.g. docker0] --> B[flowmeter_capture.py<br/>cicflowmeter, 16 MiB buffer<br/>flow CSV]
    B --> C[live_bridge.py<br/>column mapping, unit and<br/>packet-length corrections]
    C --> D[Random Forest<br/>trained on CICIDS 2017]
    B --> S[scan_detector.py<br/>distinct ports per source]
    D --> E[analyzer.py<br/>combine detectors + metadata]
    S --> E
    E --> F[FastAPI<br/>JWT auth, rate limits]
    F --> G[(SQLite alerts)]
    F -. planned .-> H[React dashboard]
```

1. **Capture:** the API runs `scripts/flowmeter_capture.py` (a wrapper around
   `cicflowmeter` with a 16 MiB socket buffer, so bursts such as port scans are
   not dropped) on a chosen interface for a fixed window (default 60 s) and
   stops it cleanly so the CSV is flushed.
2. **Bridge:** live flows differ numerically from the Java CICFlowMeter that
   built CICIDS 2017. `live_bridge.py` maps column names and corrects two
   confirmed differences (timing units and packet-length convention).
3. **Score:** the Random Forest labels each flow benign or attack and gives an
   attack probability.
4. **Detect scans:** a rule-based detector counts the distinct destination
   ports each source touches on each target within a 10-second window (20 or
   more is flagged). It works whether or not the target replies, which covers
   the Random Forest's blind spot.
5. **Report:** the capture is `ATTACK` if either detector fires. The API
   returns the top result with its metadata and stores one alert per scanning
   pair, plus one for a Random Forest detection on a different pair.

## Results (summary)

Tested against nmap SYN scans (`-sS -p 1-1000`) of a local DVWA Docker
container. Method, caveats and the history of corrected numbers:
[EVALUATION.md](EVALUATION.md).

| Test | Result |
|---|---|
| One scan, captured live (all 1,000 probes recorded) | 1000 of 1000 flows flagged by the Random Forest (median attack probability 0.82); the port-count detector reported 1,000 distinct ports from the scanning source |
| The same scan, replayed offline from a pcap | 1000 of 1000 flows flagged (median 0.80) |
| Benign baseline (167 flows: HTTP, login, ping) | 0 false positives from either detector |

The complete-capture result comes from a single scan, and only SYN scans
against one lab target have been validated. Results from earlier captures that
dropped most of the scan were corrected; see
[EVALUATION.md](EVALUATION.md#capture-loss-how-earlier-results-were-revised).

## Tech stack

Python 3.13, FastAPI, SQLAlchemy (SQLite by default), scikit-learn, pandas,
Scapy and `cicflowmeter` for capture, JWT (python-jose) and bcrypt (passlib),
slowapi for rate limiting, pytest, and [uv](https://docs.astral.sh/uv/) for
dependency management.

## Getting started

Requires Linux (raw-socket capture), Python 3.13, `uv`, and Docker for the lab
target.

```bash
git clone https://github.com/Rhishamah/NetGuard-NG.git
cd NetGuard-NG
uv sync
```

**1. Configure.** Create a `.env` file in the project root (it is gitignored):

```bash
# generate a secret key
uv run python -c "import secrets; print(secrets.token_urlsafe(32))"
# generate a bcrypt hash for the admin password
uv run python -c "import getpass; from passlib.context import CryptContext; print(CryptContext(schemes=['bcrypt']).hash(getpass.getpass('Password: ')))"
```

```
SECRET_KEY=<generated key>
ADMIN_USERNAME=admin
ADMIN_PASSWORD_HASH='<bcrypt hash>'
```

**2. Get the data and train.** Download the CICIDS 2017 Friday file as
`data/cicids2017/friday.csv` (not included in the repo), then:

```bash
uv run python -m model.detector      # writes model/trained/*.pkl
```

**3. Allow capture without running as root.** This grants raw-socket rights to
the project's Python interpreter only:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f .venv/bin/python)
```

**4. Allow a large capture buffer.** A port scan is a burst of about 2,000
packets in 0.2 s, which the default socket buffer cannot hold; the capture
wrapper asks for 16 MiB and the kernel caps that at `net.core.rmem_max`:

```bash
sudo sysctl -w net.core.rmem_max=33554432
# to keep it across reboots:
echo "net.core.rmem_max=33554432" | sudo tee /etc/sysctl.d/99-netguard.conf
```

**5. Run the API** (as your normal user, not with `sudo`):

```bash
uv run uvicorn api.main:app
```

Interactive docs: `http://127.0.0.1:8000/docs`. The lab setup, attack
simulations and troubleshooting are in [TESTING.md](TESTING.md), and
`scripts/scan_test.py` automates capture, traffic generation and scoring.

## API

All routes except `/`, `/status` and `/token` need a bearer token.

| Method and path | Purpose |
|---|---|
| `POST /token` | Log in as the admin and get a JWT (5 attempts/min) |
| `GET /status` | Health: database connection and whether the model is loaded |
| `POST /analyze/` | Capture for 60 s on `interface`, score it, return the result (5/min) |
| `POST /capture/start`, `POST /capture/stop`, `GET /capture/status` | Start, stop and inspect a background capture |
| `GET /alerts/`, `GET /alerts/{id}`, `DELETE /alerts/{id}` | List, read and delete stored alerts |

Example `/analyze/` response shape (values are illustrative):

```json
{
  "prediction": "ATTACK",
  "confidence": 0.83,
  "severity": "anomaly",
  "source_ip": "172.17.0.1",
  "destination_ip": "172.17.0.2",
  "protocol": "6",
  "flows_analyzed": 512,
  "detectors": ["random_forest", "port_scan"],
  "scans": [
    {
      "source_ip": "172.17.0.1",
      "destination_ip": "172.17.0.2",
      "protocol": "6",
      "distinct_ports": 331,
      "flows": 463,
      "no_reply_flows": 113,
      "severity": "anomaly",
      "score": 1.0
    }
  ]
}
```

For Random Forest results, severity is `normal` (< 0.3), `suspicious` (< 0.7) or
`anomaly` (>= 0.7). For port-scan detections, severity is `suspicious` from 20
distinct ports and `anomaly` from 100, and `score` / the stored alert's
`confidence` is a rule score (distinct ports / 100, capped at 1), not a
probability.

## Security design

- Single admin account: bcrypt-hashed password and HS256 JWTs with an expiry,
  all secrets read from the environment.
- Rate limits on `/token`, `/analyze` and `/capture/start`.
- Capture runs through `setcap` on one interpreter instead of `sudo`, so the
  API never runs as root and never creates root-owned files.
- `interface` is checked against the host's real interfaces before it reaches a
  subprocess, and the subprocess is started without a shell.
- Capture file paths are chosen by the server and confined to
  `data/captures/`; clients cannot supply a path.
- Alerts are stored only for attack results.

Not yet done: CORS configuration (needed for the dashboard), multiple users or
roles, and HTTPS (run behind a TLS-terminating proxy for anything beyond a lab).

## Testing

```bash
uv run pytest -q
```

Unit and API tests cover the bridge's unit conversion, path and interface
validation, alert storage rules and the login rate limit.

## Limitations

- **Validated narrowly.** One complete live scan (plus an offline replay of it)
  and a 167-flow benign baseline. TCP-connect, UDP, flood and slow scans, and
  higher-volume benign traffic, are untested.
- **The Random Forest misses scans where nothing answers.** Only 2 of 159,066
  Portscan flows in the training file lack a reply. With an iptables DROP rule
  making probed ports silent, the Random Forest flagged the flows that got a
  reply but none of the flows that did not, and none at all when every port was
  silent (single run). The port-count detector flagged the scan in every case,
  and the API's combined verdict returned ATTACK on the all-silent capture
  through the detector alone. Tested with one scan type against one lab target.
- **The port-count detector is a simple threshold rule.** A scan slower than
  about 20 ports per 10 seconds, or spread across many source addresses, stays
  under it, and its thresholds come from one narrow benign baseline.
- **Live capture needs a large socket buffer.** Capturing through Scapy's
  default buffer lost about 90% of a port scan. The capture wrapper raises the
  buffer to 16 MiB, which needs `net.core.rmem_max` set accordingly (see
  Getting started). Behaviour under sustained high packet rates has not been
  measured.
- **Calibrated, not derived.** The packet-length correction constant was tuned
  empirically on one early capture.
- **Windowed, not streaming.** Detection runs on fixed capture windows, not
  continuously.
- **Single training day.** The model was trained on the Friday CICIDS 2017 file
  only.

## Roadmap

- [ ] React dashboard (login, run analysis, alert table, charts)
- [ ] CORS limited to the dashboard origin
- [x] Per-source aggregate detection (`model/scan_detector.py`)
- [ ] Continuous monitoring with rolling windows and live alerts
- [ ] Repeat the complete-capture evaluation (3+ runs) and re-run `/analyze` end to end
- [x] Test scans of ports that silently drop packets (`scripts/filtered_scan_test.sh`; see `EVALUATION.md`)
- [ ] Evaluate slow, TCP-connect, UDP and flood traffic and larger benign captures
- [ ] Evaluate on other CICIDS 2017 days
- [ ] CI (tests on every push) and a container image

## Project layout

```
api/          FastAPI app: routers, services (capture, analyzer, model registry), models, schemas
model/        training (detector.py), inference (predict.py), live-capture bridge (live_bridge.py), scan detector (scan_detector.py)
scripts/      flowmeter_capture.py (live capture), scan_test.py (automated test run), filtered_scan_test.sh (scans of ports that drop packets), score_capture.py (score a capture CSV)
capture/      early Scapy prototype of packet capture and 10-second window features
notebooks/    feature exploration, model training, live integration experiments
tests/        pytest suite
```

## Documentation

- [EVALUATION.md](EVALUATION.md): test method, results and caveats
- [MODEL_DOCUMENTATION.md](MODEL_DOCUMENTATION.md): dataset, features, models
- [TESTING.md](TESTING.md): lab setup and runbook
- [notes.md](notes.md): debugging notes and decisions
