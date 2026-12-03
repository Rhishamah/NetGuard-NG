"""Per-source port-count scan detector.

The Random Forest scores each flow on its own, and it has almost never seen a
port-scan flow without a reply (2 of 159,066 in the training file), so it
misses scans against ports that silently drop packets. This detector looks at
behaviour instead of flow shape: how many *distinct destination ports* one
source touches on one target within a short window. A scan is the same few
packets repeated across many ports, whether or not the target answers.

It works on the raw cicflowmeter CSV (src_ip, dst_ip, dst_port, protocol,
timestamp, tot_bwd_pkts), before any model feature mapping.

Run it on a capture:

    uv run python -m model.scan_detector data/scan_01.csv \\
        --attacker 172.17.0.1 --target 172.17.0.2
"""
import argparse
import ipaddress
from collections import defaultdict

import pandas as pd

SCAN_PROTOCOLS = (6, 17)  # TCP and UDP carry ports; ICMP does not

DEFAULT_MIN_PORTS = 20
DEFAULT_WINDOW_SECONDS = 10.0
DEFAULT_ANOMALY_PORTS = 100

PEAK_COLUMNS = [
    "src_ip", "dst_ip", "protocol", "peak_ports", "window_start", "window_end",
    "flows", "no_reply_flows", "total_ports", "flagged", "severity",
]


def _is_noise(ip: str) -> bool:
    """Multicast or limited-broadcast destinations (e.g. SSDP) are not targets."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_multicast or ip == "255.255.255.255"


def _peak_distinct(times, ports, window_seconds):
    """Largest number of distinct ports seen inside any window of this length.

    `times` is sorted ascending (seconds). Returns (peak, window_start_time,
    window_end_time) for the first window that reaches the peak.
    """
    counts = defaultdict(int)
    left = 0
    best = (0, times[0], times[0])
    for right in range(len(times)):
        counts[ports[right]] += 1
        while times[right] - times[left] > window_seconds:
            counts[ports[left]] -= 1
            if counts[ports[left]] == 0:
                del counts[ports[left]]
            left += 1
        if len(counts) > best[0]:
            best = (len(counts), times[left], times[right])
    return best


def detect_port_scans(
    flows: pd.DataFrame,
    min_ports: int = DEFAULT_MIN_PORTS,
    window_seconds: float = DEFAULT_WINDOW_SECONDS,
    anomaly_ports: int = DEFAULT_ANOMALY_PORTS,
    ignore_reply_like: bool = False,
) -> pd.DataFrame:
    """Return one row per (src_ip, dst_ip) pair, strongest first.

    `peak_ports` is the most distinct destination ports that source touched on
    that target inside any `window_seconds` window. A pair is `flagged` when the
    peak reaches `min_ports`; severity is `anomaly` from `anomaly_ports`,
    `suspicious` from `min_ports`, otherwise `normal`.

    `ignore_reply_like` drops flows that look like a server answering a client
    (source port below 1024, destination port 1024 or above). Leave it off
    unless server replies produce false detections in your captures.

    If the capture has no usable `timestamp`, the whole capture is treated as
    one window and `result.attrs["windowed"]` is False.
    """
    df = flows.copy()
    df["src_ip"] = df["src_ip"].astype(str)
    df["dst_ip"] = df["dst_ip"].astype(str)

    proto = pd.to_numeric(df["protocol"], errors="coerce")
    dport = pd.to_numeric(df["dst_port"], errors="coerce")
    keep = proto.isin(SCAN_PROTOCOLS) & dport.notna()
    keep &= ~df["dst_ip"].map(_is_noise)

    if ignore_reply_like and "src_port" in df.columns:
        sport = pd.to_numeric(df["src_port"], errors="coerce")
        keep &= ~((sport < 1024) & (dport >= 1024))

    df = df[keep].copy()
    df["_port"] = dport[keep].astype(int)
    df["_proto"] = proto[keep].astype(int)

    windowed = "timestamp" in df.columns
    if windowed:
        ts = pd.to_datetime(df["timestamp"], errors="coerce")
        windowed = bool(ts.notna().all()) and len(df) > 0
    if windowed:
        # total_seconds() is independent of the datetime resolution pandas picked
        # (ns vs us), unlike a raw int64 view, which silently changes scale.
        df["_t"] = (ts - pd.Timestamp("1970-01-01")).dt.total_seconds()
    else:
        df["_t"] = 0.0

    no_reply = (
        pd.to_numeric(df["tot_bwd_pkts"], errors="coerce").fillna(0) == 0
        if "tot_bwd_pkts" in df.columns
        else pd.Series(False, index=df.index)
    )
    df["_no_reply"] = no_reply

    rows = []
    for (src, dst), g in df.groupby(["src_ip", "dst_ip"], sort=False):
        g = g.sort_values("_t")
        times = g["_t"].tolist()
        ports = g["_port"].tolist()
        if windowed:
            peak, t0, t1 = _peak_distinct(times, ports, window_seconds)
            start = pd.to_datetime(t0, unit="s")
            end = pd.to_datetime(t1, unit="s")
        else:
            peak, start, end = len(set(ports)), pd.NaT, pd.NaT
        flagged = peak >= min_ports
        severity = "anomaly" if peak >= anomaly_ports else ("suspicious" if flagged else "normal")
        rows.append({
            "src_ip": src, "dst_ip": dst,
            "protocol": str(int(g["_proto"].mode().iloc[0])),
            "peak_ports": peak,
            "window_start": start, "window_end": end,
            "flows": len(g), "no_reply_flows": int(g["_no_reply"].sum()),
            "total_ports": len(set(ports)),
            "flagged": flagged, "severity": severity,
        })

    result = pd.DataFrame(rows, columns=PEAK_COLUMNS)
    if not result.empty:
        result = result.sort_values("peak_ports", ascending=False).reset_index(drop=True)
    result.attrs["windowed"] = windowed
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("csv")
    ap.add_argument("--min-ports", type=int, default=DEFAULT_MIN_PORTS)
    ap.add_argument("--window", type=float, default=DEFAULT_WINDOW_SECONDS)
    ap.add_argument("--anomaly-ports", type=int, default=DEFAULT_ANOMALY_PORTS)
    ap.add_argument("--ignore-reply-like", action="store_true")
    ap.add_argument("--attacker", help="known scanner IP, to measure coverage")
    ap.add_argument("--target", help="known target IP, to measure coverage")
    args = ap.parse_args()

    flows = pd.read_csv(args.csv)
    peaks = detect_port_scans(
        flows, args.min_ports, args.window, args.anomaly_ports, args.ignore_reply_like
    )

    print(f"\n{args.csv}: {len(flows)} flows, thresholds: >= {args.min_ports} distinct "
          f"ports within {args.window:g}s")
    if not peaks.attrs["windowed"]:
        print("WARNING: no usable timestamp column; whole capture treated as one window")
    if peaks.empty:
        print("No TCP/UDP flows to evaluate.")
        return

    show = peaks.head(10).copy()
    show["window_start"] = show["window_start"].dt.strftime("%H:%M:%S")
    show["window_end"] = show["window_end"].dt.strftime("%H:%M:%S")
    print("\nTop (source, target) pairs by distinct ports in one window:\n")
    print(show.to_string(index=False))
    print(f"\nFlagged pairs: {int(peaks['flagged'].sum())} of {len(peaks)}")

    if args.attacker and args.target:
        mask = (flows["src_ip"].astype(str) == args.attacker) & (
            flows["dst_ip"].astype(str) == args.target
        )
        scan = flows[mask]
        pair = peaks[(peaks["src_ip"] == args.attacker) & (peaks["dst_ip"] == args.target)]
        flagged = bool(len(pair) and pair["flagged"].iloc[0])
        no_reply = scan[pd.to_numeric(scan["tot_bwd_pkts"], errors="coerce").fillna(0) == 0]
        print(f"\nCoverage for {args.attacker} -> {args.target} "
              f"(flows of a flagged pair count as covered):")
        print(f"  pair flagged:            {'yes' if flagged else 'NO'}")
        print(f"  scan-direction flows:    {len(scan) if flagged else 0} / {len(scan)} covered")
        print(f"  of which no-reply flows: {len(no_reply) if flagged else 0} / {len(no_reply)} covered")


if __name__ == "__main__":
    main()
