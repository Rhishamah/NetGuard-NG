import pandas as pd

from model.scan_detector import detect_port_scans


def _flows(rows):
    return pd.DataFrame(rows, columns=[
        "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp", "tot_bwd_pkts",
    ])


def _t(seconds):
    return pd.Timestamp("2026-11-25 20:00:00") + pd.Timedelta(seconds=seconds)


def test_scan_without_replies_is_flagged():
    # 200 ports probed within one second; the target never answers.
    rows = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 6, _t(i / 200), 0) for i in range(200)]
    peaks = detect_port_scans(_flows(rows))
    top = peaks.iloc[0]
    assert top["flagged"] and top["peak_ports"] == 200
    assert top["protocol"] == "6"
    assert top["severity"] == "anomaly"
    assert top["no_reply_flows"] == 200
    # the reported window spans the real ~1 second the probes took
    assert 0.9 <= (top["window_end"] - top["window_start"]).total_seconds() <= 1.0


def test_small_scan_is_suspicious_not_anomaly():
    rows = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 6, _t(i / 50), 0) for i in range(30)]
    top = detect_port_scans(_flows(rows)).iloc[0]
    assert top["flagged"] and top["severity"] == "suspicious"


def test_browsing_one_port_is_not_flagged():
    # Many connections to the same server and port, with replies.
    rows = [("10.0.0.5", "10.0.0.9", 50000 + i, 443, 6, _t(i * 0.1), 3) for i in range(300)]
    top = detect_port_scans(_flows(rows)).iloc[0]
    assert not top["flagged"] and top["peak_ports"] == 1 and top["severity"] == "normal"


def test_slow_probing_outside_the_window_is_not_flagged():
    # 30 distinct ports, one every 5 seconds: at most 3 fit in a 10 s window.
    rows = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 6, _t(i * 5), 0) for i in range(30)]
    top = detect_port_scans(_flows(rows), window_seconds=10).iloc[0]
    assert not top["flagged"] and top["peak_ports"] <= 3
    assert top["total_ports"] == 30   # visible in the report, just not within one window


def test_udp_counts_and_icmp_is_ignored():
    udp = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 17, _t(i / 100), 0) for i in range(40)]
    icmp = [("10.0.0.6", "10.0.0.9", 0, 1 + i, 1, _t(i / 100), 0) for i in range(40)]
    peaks = detect_port_scans(_flows(udp + icmp))
    assert list(peaks["src_ip"]) == ["10.0.0.5"]
    assert peaks.iloc[0]["flagged"] and peaks.iloc[0]["protocol"] == "17"


def test_multicast_destinations_are_ignored():
    rows = [("10.0.0.5", "239.255.255.250", 40000, 1 + i, 17, _t(i / 100), 0) for i in range(50)]
    assert detect_port_scans(_flows(rows)).empty


def test_each_source_is_counted_separately():
    # Two sources each probe 15 ports: neither reaches 20, even though 30 distinct
    # ports hit the target in total.
    a = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 6, _t(i / 100), 0) for i in range(15)]
    b = [("10.0.0.6", "10.0.0.9", 40000, 100 + i, 6, _t(i / 100), 0) for i in range(15)]
    assert not detect_port_scans(_flows(a + b))["flagged"].any()


def test_missing_timestamp_falls_back_to_whole_capture():
    rows = [("10.0.0.5", "10.0.0.9", 40000, 1 + i, 6, None, 0) for i in range(60)]
    peaks = detect_port_scans(_flows(rows).drop(columns=["timestamp"]))
    assert peaks.attrs["windowed"] is False
    assert peaks.iloc[0]["flagged"] and peaks.iloc[0]["peak_ports"] == 60


def test_ignore_reply_like_drops_server_replies():
    # A busy server answering a client with many ephemeral destination ports.
    rows = [("10.0.0.9", "10.0.0.5", 80, 50000 + i, 6, _t(i / 100), 5) for i in range(100)]
    assert detect_port_scans(_flows(rows)).iloc[0]["flagged"]
    assert detect_port_scans(_flows(rows), ignore_reply_like=True).empty
