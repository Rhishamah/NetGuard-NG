import numpy as np
import pandas as pd
import pytest

from api.services.analyzer import analyze_capture
from model.live_bridge import COLUMN_MAPPING, UNMAPPED_DEFAULTS

FEATURES = list(COLUMN_MAPPING.values()) + list(UNMAPPED_DEFAULTS) + ["Total TCP Flow Time"]
ATTACKER, TARGET = "172.17.0.1", "172.17.0.2"


class StubRF:
    """Random Forest stand-in: flags the flows at `attack_rows` with prob 0.9."""

    feature_names_in_ = np.array(FEATURES)

    def __init__(self, attack_rows=()):
        self.attack_rows = set(attack_rows)

    def predict(self, X):
        return np.array([1 if i in self.attack_rows else 0 for i in X.index])

    def predict_proba(self, X):
        p = np.array([0.9 if i in self.attack_rows else 0.1 for i in X.index])
        return np.column_stack([1 - p, p])


def _capture(tmp_path, scan_ports=0):
    """A benign web flow, plus an optional no-reply port scan from the same host."""
    rng = np.random.default_rng(0)
    n = 1 + scan_ports
    df = pd.DataFrame(rng.random((n, len(COLUMN_MAPPING))), columns=list(COLUMN_MAPPING))
    df["src_ip"] = ATTACKER
    df["dst_ip"] = TARGET
    df["protocol"] = 6
    df["src_port"] = 40000
    df["dst_port"] = [80] + [1 + i for i in range(scan_ports)]
    df["tot_fwd_pkts"] = 1
    df["tot_bwd_pkts"] = [3] + [0] * scan_ports
    df["fwd_header_len"] = 20
    df["bwd_header_len"] = 20
    df["totlen_fwd_pkts"] = 60
    df["totlen_bwd_pkts"] = 60
    df["flow_duration"] = 0.01
    df["timestamp"] = [
        str(pd.Timestamp("2026-11-25 20:00:00") + pd.Timedelta(milliseconds=i)) for i in range(n)
    ]
    path = tmp_path / "capture.csv"
    df.to_csv(path, index=False)
    return str(path)


def test_benign_capture_has_no_detections(tmp_path):
    result = analyze_capture(_capture(tmp_path), StubRF())
    assert result["prediction"] == "BENIGN"
    assert result["detectors"] == [] and result["scans"] == []


def test_port_scan_alone_makes_the_capture_an_attack(tmp_path):
    # The model sees nothing wrong (the blind spot), the port-count detector does.
    result = analyze_capture(_capture(tmp_path, scan_ports=120), StubRF())
    assert result["prediction"] == "ATTACK"
    assert result["detectors"] == ["port_scan"]
    assert result["source_ip"] == ATTACKER and result["destination_ip"] == TARGET
    assert result["severity"] == "anomaly" and result["confidence"] == 1.0
    scan = result["scans"][0]
    assert scan["distinct_ports"] >= 120 and scan["no_reply_flows"] == 120


def test_random_forest_alone(tmp_path):
    result = analyze_capture(_capture(tmp_path), StubRF(attack_rows=[0]))
    assert result["prediction"] == "ATTACK"
    assert result["detectors"] == ["random_forest"]
    assert result["confidence"] == pytest.approx(0.9) and result["scans"] == []


def test_both_detectors_can_fire(tmp_path):
    result = analyze_capture(_capture(tmp_path, scan_ports=120), StubRF(attack_rows=[5]))
    assert result["detectors"] == ["random_forest", "port_scan"]
    assert result["confidence"] == pytest.approx(0.9)   # top-level stays the model's flow
    assert len(result["scans"]) == 1


def test_detector_failure_does_not_lose_the_model_result(tmp_path, monkeypatch):
    import api.services.analyzer as analyzer

    def boom(*args, **kwargs):
        raise KeyError("dst_port")

    monkeypatch.setattr(analyzer, "detect_port_scans", boom)
    result = analyze_capture(_capture(tmp_path), StubRF(attack_rows=[0]))
    assert result["detectors"] == ["random_forest"] and result["scans"] == []
