# NetGuard-NG: Evaluation

How the detectors were tested, what the numbers are, and what they do and do not
show. Run in November 2026 on a single laptop. **Read
[Capture loss](#capture-loss-how-earlier-results-were-revised) first: it
explains why earlier results from this project were revised.**

## Setup

| Item | Value |
|---|---|
| Target | Local DVWA Docker container (`172.17.0.2`) |
| Attacker | The host itself (`172.17.0.1`), `nmap -sS -p 1-1000` |
| Capture | `scripts/flowmeter_capture.py` on `docker0` (`cicflowmeter` with a 16 MiB socket buffer); `tcpdump` for reference pcaps |
| Random Forest | 100 trees, trained on the CICIDS 2017 Friday file, binary label |
| Bridge | `model/live_bridge.py`: column mapping, duration units (s to us), packet-length header correction (40 bytes/packet) |
| Port-count detector | `model/scan_detector.py`: flags a source/target pair at 20 or more distinct destination ports within 10 s (severity `anomaly` from 100) |
| Scoring | `scripts/score_capture.py`, `python -m model.scan_detector`, `POST /analyze` |

Only scan-direction flows (attacker to target) are counted as scan traffic.
Reverse-direction replies and multicast chatter (for example SSDP to
`239.255.255.250`) are reported separately.

## Capture loss: how earlier results were revised

**Symptom.** Scans probing ports 1-1000 produced captures containing only about
80 to 340 distinct destination ports, depending on the run.

**Diagnosis.**

| Observation (one scan, same machine) | Result |
|---|---|
| `tcpdump` on `docker0` | 1000 SYN packets, 0 dropped by the kernel |
| Offline replay of that pcap through `cicflowmeter` | 1000 flows |
| Live `cicflowmeter` capture | 80 flows |
| Live capture after raising `net.core.rmem_default` | 80 flows (no change) |
| Live capture with `scripts/flowmeter_capture.py` (16 MiB buffer) | **1000 flows** |

The packets reached the machine and the flow builder handles them correctly, so
the loss happened in the live capture socket. Reading the Scapy source shows why
the `rmem_default` change had no effect: Scapy sets the capture socket's receive
buffer explicitly to `conf.bufsize` (64 KiB by default), which overrides the
sysctl default. A 64 KiB buffer holds only about 160 small packets, so most of a
burst of roughly 2,000 packets in 0.2 s is discarded by the kernel before Python
can read it. The wrapper raises `conf.bufsize` to 16 MiB before sniffing; the
kernel caps the buffer at `net.core.rmem_max`, so that sysctl must be raised too.

**What this changed.**

- The three scan captures recorded earlier (`scan_01` to `scan_03`) contained
  only 330 to 344 of the 1,000 probed ports. Their flow-level figures (72 to 77%
  flagged) described the lossy capture, not the model.
- Those captures also showed 103 to 135 "no reply" flows each (0 of 351 flagged).
  In the complete capture none of the 1,000 probes lacks a reply, so those flows
  were mostly SYN packets whose reset replies the sniffer had dropped. They do
  not show how the model treats scans of ports that genuinely drop packets.
- The packet-length constant (40 bytes) was tuned on an early capture of the same
  lossy kind (69 of 87 flows flagged). The complete captures below score far
  higher, so the calibration holds up for SYN scans, but it was still tuned on
  this lab's traffic.

## Results on complete captures

| Capture | How recorded | Scan-direction flows | Random Forest flagged | Median attack prob. | Port-count detector |
|---|---|---|---|---|---|
| `live_fixed.csv` | live, `flowmeter_capture.py` | 1000 | 1000 (100%) | 0.82 | 1000 distinct ports, `anomaly` |
| `replay_one_scan.csv` | offline replay of the `tcpdump` pcap | 1000 | 1000 (100%) | 0.80 | 1000 distinct ports, `anomaly` |

Both rows are the same scan, so this is one scan, not two independent runs.
Every flow had a reply, and there were no reverse-direction flows.

### Benign baseline

167 flows of HTTP requests, DVWA login requests, ping and browser use against
the same container: **0 false positives** from the Random Forest (median attack
probability 0.11), and the busiest source/target pair touched 1 port, so the
port-count detector flagged nothing. Three multicast/broadcast flows were
excluded. `POST /analyze` with no scan running returned `BENIGN`.

This baseline was recorded with the default capture buffer. Low-rate traffic
like this is unlikely to overflow it, but it has not been re-recorded with the
wrapper.

### Effect of the Flow Bytes/s unit fix

An earlier version of the bridge computed `Flow Bytes/s` with a factor-of-1,000,000
unit error (fixed and unit-tested). On the lossy scan capture
`manual_test.csv` (345 of 451 scan-direction flows flagged) and on the benign
baseline (0 of 167), results were identical with and without the fix, because
those flows carry almost no payload. No capture with real payload has exercised
the fix yet.

## What is not yet shown

- **Scans where the target never replies.** Only 2 of 159,066 Portscan flows in
  the training file (0.0013%) have zero backward packets, so the Random Forest
  would be expected to miss a scan of ports that silently drop packets. The
  port-count detector does not depend on replies and is designed for this case.
  Neither has been tested against genuinely dropping ports.
- **The API path after the capture fix.** `POST /analyze` returned `ATTACK` on
  the earlier lossy captures; it has not been re-run since the API switched to
  the wrapper.
- **Repeatability.** The complete-capture scan result comes from a single run.

## Threats to validity

- One target, one scan type (SYN), one network, one machine, one complete scan.
- The overhead constant was tuned on an earlier capture of the same kind of
  traffic.
- The benign baseline is narrow (HTTP/ICMP to one container) and low-volume; it
  does not test downloads, streaming, DNS-heavy or encrypted traffic, and does
  not exercise the Flow Bytes/s fix. With 0 false positives in 167 flows, the
  false-positive rate for this kind of traffic is plausibly below about 2% (rule
  of three); nothing is shown for other traffic.
- The port-count detector is a threshold rule. A scan slower than about 20 ports
  per 10 seconds, or spread across many source addresses, stays under it, and its
  thresholds come from one narrow baseline. Its false-positive behaviour on
  port-hopping software (peer-to-peer, monitoring tools) is unknown.
- The model was trained on one day of CICIDS 2017 and is evaluated on live data
  produced by a different tool (Python `cicflowmeter`), bridged by calibrated
  corrections rather than an exact derivation.
- Behaviour of the live capture under sustained high packet rates has not been
  measured; the fix was verified on a 1,000-probe burst.

## Reproducing

```bash
sudo sysctl -w net.core.rmem_max=33554432      # allow a large capture buffer

# Terminal 1 (no sudo)
uv run python scripts/flowmeter_capture.py -i docker0 -c data/scan_01.csv
# Terminal 2, after ~5 seconds
sudo nmap -sS -p 1-1000 172.17.0.2 > /dev/null
# Ctrl+C in Terminal 1, then:

uv run python scripts/score_capture.py data/scan_01.csv --mode scan
uv run python -m model.scan_detector data/scan_01.csv --attacker 172.17.0.1 --target 172.17.0.2
uv run python scripts/score_capture.py data/baseline_01.csv --mode benign
```

To check a capture for loss, record the same scan with
`sudo tcpdump -i docker0 -nn -w /tmp/scan.pcap 'host 172.17.0.2'` and compare its
SYN count with the number of distinct ports in the CSV; replaying the pcap with
`cicflowmeter -f /tmp/scan.pcap -c out.csv` gives the loss-free reference.

`scripts/scan_test.py` automates capture, traffic generation and scoring,
including TCP-connect scans (`--scan-type connect`).

## Next evaluation steps

1. Repeat the complete-capture scan at least three times and report the range.
2. Re-run `POST /analyze` end to end with the wrapper-based capture.
3. Scan ports that silently drop packets (for example with a DROP rule added in
   the target container's network namespace) and compare the Random Forest with
   the port-count detector.
4. Slow scans (`nmap -T2`, `-T1`) to find where the port-count detector stops
   seeing them, and TCP-connect and UDP scans. TCP-connect scans use a new
   source port per connection, so reverse-direction pairs may need the
   detector's `ignore_reply_like` option; this is untested.
5. A larger benign capture with real payload (downloads, streaming), recorded
   with the wrapper, to exercise the Flow Bytes/s fix and measure false
   positives on other traffic.
6. Evaluate on other CICIDS 2017 days to measure generalization beyond Friday.
