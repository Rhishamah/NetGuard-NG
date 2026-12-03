#!/usr/bin/env python3
"""Live flow capture with a large receive buffer.

Why this exists: the `cicflowmeter` CLI sniffs through Scapy, and Scapy sets the
capture socket's receive buffer to `conf.bufsize` (64 KiB by default), which
overrides the `net.core.rmem_default` sysctl. During a burst such as a port scan
(about 2,000 packets in 0.2 s) that buffer holds only ~160 packets, so the
kernel drops the rest before Python can read them. This wrapper raises
`conf.bufsize` first. It also calls `create_sniffer` with keyword arguments,
which avoids the positional-argument bug in the packaged CLI (see notes.md).

The kernel caps the buffer at `net.core.rmem_max`, so raise that too:

    sudo sysctl -w net.core.rmem_max=33554432

Usage (stop with Ctrl+C or SIGINT so the flows are flushed to the CSV):

    uv run python scripts/flowmeter_capture.py -i docker0 -c data/capture.csv
"""
import argparse
import signal
import sys
import threading

from scapy.config import conf
from cicflowmeter.sniffer import create_sniffer

DEFAULT_BUFSIZE = 16 * 1024 * 1024  # bytes (the kernel doubles this internally)


def _rmem_max() -> int | None:
    try:
        with open("/proc/sys/net/core/rmem_max") as f:
            return int(f.read())
    except (OSError, ValueError):
        return None


def main() -> None:
    ap = argparse.ArgumentParser(description="Capture flows from an interface to a CSV.")
    ap.add_argument("-i", "--interface", required=True)
    ap.add_argument("-c", "--csv", dest="output", required=True, help="output CSV path")
    ap.add_argument("--bufsize", type=int, default=DEFAULT_BUFSIZE,
                    help="socket receive buffer in bytes (default 16 MiB)")
    args = ap.parse_args()

    limit = _rmem_max()
    if limit is not None and limit < args.bufsize:
        print(f"WARNING: net.core.rmem_max is {limit}, below the requested {args.bufsize}. "
              f"The kernel will cap the buffer; raise it with "
              f"'sudo sysctl -w net.core.rmem_max={args.bufsize}'.", file=sys.stderr)

    conf.bufsize = args.bufsize  # must be set before the sniffer opens its socket

    sniffer, session = create_sniffer(
        input_file=None,
        input_interface=args.interface,
        output_mode="csv",
        output=args.output,
    )
    # Stop on SIGINT *or* SIGTERM, and install the handlers explicitly: a process
    # started from a background job inherits "ignore SIGINT", which would
    # otherwise make Ctrl+C-style shutdown silently do nothing.
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())

    sniffer.start()
    try:
        while sniffer.running and not stop.wait(0.2):
            pass
    finally:
        if sniffer.running:
            sniffer.stop()
        if hasattr(session, "_gc_stop"):
            session._gc_stop.set()
            session._gc_thread.join(timeout=2.0)
        session.flush_flows()  # write every flow still in memory

if __name__ == "__main__":
    main()
