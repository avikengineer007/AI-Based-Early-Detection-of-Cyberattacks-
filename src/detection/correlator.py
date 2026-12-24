"""Multi-stage ATT&CK chain correlator and explainable per-host risk scorer."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Sequence

from src.schemas import (
    MITRE_TACTIC_MAP,
    AttackStage,
    DetectionSignal,
    HostRiskAssessment,
)


STAGE_WEIGHTS: Dict[AttackStage, float] = {
    AttackStage.RECONNAISSANCE: 15.0,
    AttackStage.INITIAL_ACCESS: 25.0,
    AttackStage.LATERAL_MOVEMENT: 30.0,
    AttackStage.COMMAND_AND_CONTROL: 35.0,
}


class AttackChainCorrelator:
    """Correlates weak signals per host over a lookback window into an explainable risk score."""

    def __init__(self, lookback_minutes: int = 30, alert_threshold: float = 25.0) -> None:
        self.lookback = timedelta(minutes=lookback_minutes)
        self.alert_threshold = alert_threshold

    def correlate(self, signals: Sequence[DetectionSignal]) -> List[HostRiskAssessment]:
        if not signals:
            return []

        by_host: Dict[str, List[DetectionSignal]] = defaultdict(list)
        for sig in sorted(signals, key=lambda s: s.timestamp):
            by_host[sig.host_ip].append(sig)

        assessments: List[HostRiskAssessment] = []
        for host_ip, h_sigs in by_host.items():
            latest_ts = h_sigs[-1].timestamp
            recent = [s for s in h_sigs if latest_ts - s.timestamp <= self.lookback]
            if not recent:
                continue

            # Best confidence per stage
            stage_best: Dict[AttackStage, float] = {}
            for s in recent:
                if s.stage != AttackStage.BENIGN:
                    stage_best[s.stage] = max(stage_best.get(s.stage, 0.0), s.confidence)

            if not stage_best:
                continue

            base_score = sum(STAGE_WEIGHTS[st] * conf for st, conf in stage_best.items())
            # Multi-stage progression bonus (chain correlation)
            chain_bonus = max(0, len(stage_best) - 1) * 15.0
            risk_score = min(100.0, round(base_score + chain_bonus, 1))

            if risk_score < self.alert_threshold:
                continue

            if risk_score >= 80:
                severity = "critical"
            elif risk_score >= 55:
                severity = "high"
            elif risk_score >= 35:
                severity = "medium"
            else:
                severity = "low"

            stages_sorted = sorted(stage_best.keys(), key=lambda s: list(STAGE_WEIGHTS.keys()).index(s))
            tactics = [
                f"{MITRE_TACTIC_MAP[s]['tactic_id']} ({MITRE_TACTIC_MAP[s]['name']})"
                for s in stages_sorted
                if s in MITRE_TACTIC_MAP
            ]
            top_sig = max(recent, key=lambda s: s.confidence)
            primary_reason = (
                f"{len(stages_sorted)}-stage chain detected ({', '.join(s.value for s in stages_sorted)}). "
                f"Top signal: {top_sig.reason}"
            )

            assessments.append(
                HostRiskAssessment(
                    host_ip=host_ip,
                    timestamp=latest_ts,
                    risk_score=risk_score,
                    severity=severity,
                    stages_observed=stages_sorted,
                    mitre_tactics=tactics,
                    primary_reason=primary_reason,
                    signals=recent,
                )
            )

        return sorted(assessments, key=lambda a: a.risk_score, reverse=True)
