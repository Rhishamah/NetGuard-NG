from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from api.auth import get_current_admin
from api.dependencies import get_db
from api.limiter import limiter
from api.models.alert import Alert
from api.schemas.analyze import AnalyzeRequest, AnalyzeResponse
from api.services.analyzer import analyze_capture
from api.services.capture_service import run_live_capture, capture_lock, CAPTURE_DIR
from api.services.model_registry import registry
from api.services.validation import validate_interface

router = APIRouter(prefix="/analyze", tags=["Analyze"], dependencies=[Depends(get_current_admin)])

CAPTURE_PATH = str(CAPTURE_DIR / "analyze_latest.csv")


def build_alerts(result: dict) -> list[Alert]:
    """One alert per scanning pair, plus one for the top-level result if it is an
    attack on a different pair. When both detectors fire on the same pair, the
    port-scan alert is kept (it is the more specific one)."""
    alerts: list[Alert] = []
    covered: set[tuple[str, str]] = set()

    for scan in result.get("scans", []):
        alerts.append(Alert(
            source_ip=scan["source_ip"],
            destination_ip=scan["destination_ip"],
            protocol=scan["protocol"],
            prediction="ATTACK",
            confidence=scan["score"],
            severity=scan["severity"],
        ))
        covered.add((scan["source_ip"], scan["destination_ip"]))

    top_pair = (result["source_ip"], result["destination_ip"])
    if result["prediction"] == "ATTACK" and top_pair not in covered:
        alerts.append(Alert(
            source_ip=result["source_ip"],
            destination_ip=result["destination_ip"],
            protocol=result["protocol"],
            prediction=result["prediction"],
            confidence=result["confidence"],
            severity=result["severity"],
        ))
    return alerts


@router.post("/", response_model=AnalyzeResponse)
@limiter.limit("5/minute")
async def analyze(request: Request, body: AnalyzeRequest, db: Session = Depends(get_db)):
    validate_interface(body.interface)
    if capture_lock.locked():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A capture is already running")
    try:
        async with capture_lock:
            await run_live_capture(body.interface, 60, CAPTURE_PATH)
    except RuntimeError as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(e))

    try:
        rf = registry.get_random_forest()
        result = analyze_capture(CAPTURE_PATH, rf)
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))

    # Only attacks become alerts; benign or empty captures are just returned.
    alerts = build_alerts(result)
    if alerts:
        db.add_all(alerts)
        db.commit()

    return AnalyzeResponse(**result)
