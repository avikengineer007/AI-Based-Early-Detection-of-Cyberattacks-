"""End-to-end demo: time/session split, training, evasion testing, evaluation, and dashboard state."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from src.detection.anomaly_model import AnomalyDetector
from src.detection.correlator import AttackChainCorrelator
from src.detection.gbdt_model import GBDTDetector
from src.detection.rules import RuleDetector
from src.evaluation.evaluate import compute_detection_metrics
from src.features.window_features import extract_host_window_features
from src.simulation.lab_simulator import (
    generate_benign_traffic,
    generate_evasive_attack_session,
    generate_fast_attack_session,
)


def run_demo() -> dict:
    t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)

    # --- TRAIN SPLIT (first 60 min: benign + known fast attack) ---
    tr_flows, tr_alerts, tr_logs = generate_benign_traffic(t0, duration_minutes=60, seed=42)
    fa_flows, fa_alerts, fa_logs = generate_fast_attack_session(t0 + timedelta(minutes=20))
    train_windows = extract_host_window_features(
        tr_flows + fa_flows, tr_alerts + fa_alerts, tr_logs + fa_logs
    )
    benign_train = [w for w in train_windows if w.label == "benign"]

    # --- TEST SPLIT (next 60 min: unseen benign + unseen evasive attack) ---
    t_test = t0 + timedelta(hours=2)
    te_flows, te_alerts, te_logs = generate_benign_traffic(t_test, duration_minutes=60, seed=99)
    ev_flows, ev_alerts, ev_logs = generate_evasive_attack_session(t_test + timedelta(minutes=15))
    test_windows = extract_host_window_features(
        te_flows + ev_flows, te_alerts + ev_alerts, te_logs + ev_logs
    )

    # --- DETECTORS ---
    rules = RuleDetector()
    gbdt = GBDTDetector().fit(train_windows)
    anomaly = AnomalyDetector(contamination=0.02).fit(benign_train)
    correlator = AttackChainCorrelator()

    rule_signals = rules.predict(test_windows)
    gbdt_signals = gbdt.predict(test_windows)
    anom_signals = anomaly.predict(test_windows)
    hybrid_signals = rule_signals + gbdt_signals + anom_signals

    rule_metrics = compute_detection_metrics(test_windows, rule_signals, total_hours=1.0)
    hybrid_metrics = compute_detection_metrics(test_windows, hybrid_signals, total_hours=1.0)
    assessments = correlator.correlate(hybrid_signals)

    report = {
        "rules_only": rule_metrics,
        "hybrid": hybrid_metrics,
        "hosts_flagged": len(assessments),
        "top_assessment": assessments[0].model_dump(mode="json") if assessments else None,
    }
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    run_demo()
