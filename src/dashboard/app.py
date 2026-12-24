"""FastAPI backend for the Early Cyberattack Detection SOC Dashboard."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from src.schemas import HostRiskAssessment


app = FastAPI(title="AI Early Cyberattack Detection SOC", version="1.0.0")

# In-memory store populated by pipeline or demo
STATE: Dict[str, object] = {
    "assessments": [],
    "metrics": {},
}

STATIC_DIR = Path(__file__).parent / "static"


class FeedbackRequest(BaseModel):
    host_ip: str
    feedback: str  # "true_positive", "false_positive", "benign_expected"


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/assessments")
def get_assessments() -> List[HostRiskAssessment]:
    return STATE["assessments"]  # type: ignore[return-value]


@app.get("/api/metrics")
def get_metrics() -> Dict[str, object]:
    return STATE["metrics"]  # type: ignore[return-value]


@app.post("/api/feedback")
def submit_feedback(req: FeedbackRequest) -> Dict[str, str]:
    assessments: List[HostRiskAssessment] = STATE["assessments"]  # type: ignore[assignment]
    for a in assessments:
        if a.host_ip == req.host_ip:
            a.analyst_feedback = req.feedback
            return {"status": "ok", "host_ip": req.host_ip, "feedback": req.feedback}
    raise HTTPException(status_code=404, detail="Host assessment not found")
