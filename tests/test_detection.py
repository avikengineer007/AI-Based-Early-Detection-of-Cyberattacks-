"""Tests for rules, GBDT, anomaly detector, and ATT&CK chain correlator."""

from datetime import datetime, timedelta, timezone

from src.detection.anomaly_model import AnomalyDetector
from src.detection.correlator import AttackChainCorrelator
from src.detection.gbdt_model import GBDTDetector
from src.detection.rules import RuleDetector
from src.features.window_features import extract_host_window_features
from src.simulation.lab_simulator import (
    generate_benign_traffic,
    generate_evasive_attack_session,
    generate_fast_attack_session,
)


def test_hybrid_catches_evasive_attack():
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
    b_flows, b_alerts, b_logs = generate_benign_traffic(t0, duration_minutes=30, seed=1)
    f_flows, f_alerts, f_logs = generate_fast_attack_session(t0 + timedelta(minutes=10))
    train_w = extract_host_window_features(b_flows + f_flows, b_alerts + f_alerts, b_logs + f_logs)

    e_flows, e_alerts, e_logs = generate_evasive_attack_session(t0 + timedelta(minutes=40))
    test_w = extract_host_window_features(e_flows, e_alerts, e_logs)

    rules = RuleDetector()
    gbdt = GBDTDetector().fit(train_w)
    anomaly = AnomalyDetector(contamination=0.02).fit([w for w in train_w if w.label == "benign"])

    rule_sigs = rules.predict(test_w)
    hybrid_sigs = rule_sigs + gbdt.predict(test_w) + anomaly.predict(test_w)

    # Rules alone miss the slow scan & low-rate C2 beacon
    assert len(rule_sigs) == 0
    # Hybrid catches it
    assert len(hybrid_sigs) > 0

    correlator = AttackChainCorrelator()
    assessments = correlator.correlate(hybrid_sigs)
    assert len(assessments) == 1
    assert assessments[0].risk_score >= 25.0
    assert len(assessments[0].mitre_tactics) >= 1
