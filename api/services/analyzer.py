import logging

import pandas as pd

from model.live_bridge import prepare_live_flows
from model.predict import predict, classify_severity
from model.scan_detector import DEFAULT_ANOMALY_PORTS, detect_port_scans

logger = logging.getLogger(__name__)


def _scan_detections(raw: pd.DataFrame) -> list[dict]:
    """Flagged (source, target) pairs from the port-count detector, strongest first.

    `score` is a rule score (distinct ports / DEFAULT_ANOMALY_PORTS, capped at
    1), not a probability.
    """
    try:
        peaks = detect_port_scans(raw)
    except Exception:
        # Never lose the Random Forest result because the extra detector failed.
        logger.exception("Port-scan detector failed; using the Random Forest result only")
        return []

    return [
        {
            "source_ip": row.src_ip,
            "destination_ip": row.dst_ip,
            "protocol": row.protocol,
            "distinct_ports": int(row.peak_ports),
            "flows": int(row.flows),
            "no_reply_flows": int(row.no_reply_flows),
            "severity": row.severity,
            "score": round(min(1.0, row.peak_ports / DEFAULT_ANOMALY_PORTS), 2),
        }
        for row in peaks[peaks["flagged"]].itertuples()
    ]


def analyze_capture(csv_path: str, rf) -> dict:
    """
    Analyze a prepared capture CSV with both detectors and return the combined
    verdict together with flow metadata.

    The capture is ATTACK if the Random Forest flags its highest-confidence
    flow or the port-count detector flags any source. `detectors` says which
    fired. When only the port-count detector fires, the top-level fields
    describe its strongest detection.
    """

    # Get the exact feature schema expected by the trained model.
    features = list(rf.feature_names_in_)

    # Prepare the captured traffic for inference.
    X = prepare_live_flows(csv_path, features)

    # Run the Random Forest prediction.
    results = predict(X, rf)

    if results.empty:
        return {
            "prediction": "BENIGN",
            "confidence": 0.0,
            "severity": "normal",
            "source_ip": "",
            "destination_ip": "",
            "protocol": "",
            "flows_analyzed": 0,
            "detectors": [],
            "scans": [],
        }

    # Read the original capture so we can retrieve metadata that isn't part of
    # the model feature matrix, and run the port-count detector on it.
    raw = pd.read_csv(csv_path)
    scans = _scan_detections(raw)

    # Select the flow with the highest probability of ATTACK.
    highest_confidence = results.loc[results["confidence"].idxmax()]
    rf_flagged = bool(highest_confidence["prediction"] == 1)

    detectors = []
    if rf_flagged:
        detectors.append("random_forest")
    if scans:
        detectors.append("port_scan")

    if scans and not rf_flagged:
        top = scans[0]
        return {
            "prediction": "ATTACK",
            "confidence": top["score"],
            "severity": top["severity"],
            "source_ip": top["source_ip"],
            "destination_ip": top["destination_ip"],
            "protocol": top["protocol"],
            "flows_analyzed": len(X),
            "detectors": detectors,
            "scans": scans,
        }

    confidence = float(highest_confidence["confidence"])
    idx = highest_confidence.name

    def _cell(column: str) -> str:
        return str(raw.at[idx, column]) if column in raw.columns else ""

    return {
        "prediction": "ATTACK" if rf_flagged else "BENIGN",
        "confidence": confidence,
        "severity": classify_severity(confidence),
        "source_ip": _cell("src_ip"),
        "destination_ip": _cell("dst_ip"),
        "protocol": _cell("protocol"),
        "flows_analyzed": len(X),
        "detectors": detectors,
        "scans": scans,
    }
