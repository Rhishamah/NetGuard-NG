from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    """Request body for starting a traffic analysis."""

    interface: str = Field(
        ...,
        min_length=1,
        description="Network interface to capture traffic from",
        examples=["eth0"],
    )


class ScanDetection(BaseModel):
    """One (source, target) pair flagged by the port-count detector."""

    source_ip: str
    destination_ip: str
    protocol: str
    distinct_ports: int
    flows: int
    no_reply_flows: int
    severity: str
    score: float = Field(..., description="Rule score (distinct ports / 100, max 1), not a probability")


class AnalyzeResponse(BaseModel):
    prediction: str
    confidence: float
    severity: str
    source_ip: str
    destination_ip: str
    protocol: str
    flows_analyzed: int
    detectors: list[str] = Field(default_factory=list)
    scans: list[ScanDetection] = Field(default_factory=list)
