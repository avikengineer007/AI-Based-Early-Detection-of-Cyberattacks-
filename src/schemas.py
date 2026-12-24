"""Unified data schemas for telemetry, features, detections, and alerts."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AttackStage(str, Enum):
    BENIGN = "benign"
    RECONNAISSANCE = "reconnaissance"
    INITIAL_ACCESS = "initial_access"
    LATERAL_MOVEMENT = "lateral_movement"
    COMMAND_AND_CONTROL = "command_and_control"


MITRE_TACTIC_MAP: Dict[AttackStage, Dict[str, str]] = {
    AttackStage.RECONNAISSANCE: {"tactic_id": "TA0043", "name": "Reconnaissance"},
    AttackStage.INITIAL_ACCESS: {"tactic_id": "TA0001", "name": "Initial Access"},
    AttackStage.LATERAL_MOVEMENT: {"tactic_id": "TA0008", "name": "Lateral Movement"},
    AttackStage.COMMAND_AND_CONTROL: {"tactic_id": "TA0011", "name": "Command and Control"},
}


class ZeekFlow(BaseModel):
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str = "tcp"
    service: str = "-"
    duration: float = 0.0
    orig_bytes: int = 0
    resp_bytes: int = 0
    conn_state: str = "SF"
    orig_pkts: int = 1
    resp_pkts: int = 1
    session_id: Optional[str] = None
    label: str = "benign"


class SuricataAlert(BaseModel):
    timestamp: datetime
    src_ip: str
    dst_ip: str
    dst_port: int
    signature: str
    signature_id: int
    category: str
    severity: int = 2  # 1=high, 2=medium, 3=low


class HostLogEvent(BaseModel):
    timestamp: datetime
    host_ip: str
    event_type: str  # auth_failure, auth_success, process_exec, smb_access
    user: str = "unknown"
    process: str = "-"
    src_ip: Optional[str] = None
    details: str = ""


class HostWindowFeatures(BaseModel):
    host_ip: str
    window_start: datetime
    window_end: datetime
    flow_count: int
    unique_dst_ips: int
    unique_dst_ports: int
    syn_only_ratio: float
    failed_conn_ratio: float
    total_orig_bytes: int
    total_resp_bytes: int
    bytes_out_in_ratio: float
    mean_iat_sec: float
    std_iat_sec: float
    iat_cv: float  # Coefficient of variation of inter-arrival times (low = beaconing)
    internal_dst_ratio: float
    suricata_alert_count: int
    auth_failure_count: int
    process_exec_count: int
    label: str = "benign"
    session_id: Optional[str] = None


class DetectionSignal(BaseModel):
    timestamp: datetime
    host_ip: str
    detector: str  # "rule", "gbdt", "anomaly"
    stage: AttackStage
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    evidence: Dict[str, Any] = Field(default_factory=dict)


class HostRiskAssessment(BaseModel):
    host_ip: str
    timestamp: datetime
    risk_score: float = Field(ge=0.0, le=100.0)
    severity: str  # low, medium, high, critical
    stages_observed: List[AttackStage]
    mitre_tactics: List[str]
    primary_reason: str
    signals: List[DetectionSignal]
    recommended_action: str = "Investigate (Detection-only mode; blocking requires analyst approval)"
    analyst_feedback: Optional[str] = None  # "true_positive", "false_positive", "benign_expected"
