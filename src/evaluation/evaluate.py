"""Evaluation module: time/session split, precision, recall, FPs/day, detection delay, stage at first alert."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Sequence, Tuple

from src.schemas import DetectionSignal, HostWindowFeatures


def compute_detection_metrics(
    windows: Sequence[HostWindowFeatures],
    signals: Sequence[DetectionSignal],
    total_hours: float,
) -> Dict[str, object]:
    """Compute window-level precision, recall, FPs/day, detection delay, and stage at first alert."""
    # Map (host_ip, window_end) -> predicted positive
    sig_by_key: Dict[Tuple[str, datetime], List[DetectionSignal]] = {}
    for s in signals:
        sig_by_key.setdefault((s.host_ip, s.timestamp), []).append(s)

    tp = fp = fn = tn = 0
    for w in windows:
        is_attack = w.label != "benign"
        preds = sig_by_key.get((w.host_ip, w.window_end), [])
        pred_pos = len(preds) > 0
        if is_attack and pred_pos:
            tp += 1
        elif not is_attack and pred_pos:
            fp += 1
        elif is_attack and not pred_pos:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    days = max(total_hours / 24.0, 1e-6)
    fps_per_day = fp / days

    # Detection delay & stage at first alert for attack windows
    attack_windows = [w for w in windows if w.label != "benign"]
    detection_delay_sec = None
    first_stage = None
    if attack_windows:
        attack_start = min(w.window_start for w in attack_windows)
        matched_sigs = [
            s
            for w in attack_windows
            for s in sig_by_key.get((w.host_ip, w.window_end), [])
        ]
        if matched_sigs:
            first_sig = min(matched_sigs, key=lambda s: s.timestamp)
            detection_delay_sec = max(0.0, (first_sig.timestamp - attack_start).total_seconds())
            first_stage = first_sig.stage.value

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_alerts_per_day": round(fps_per_day, 2),
        "detection_delay_sec": round(detection_delay_sec, 1) if detection_delay_sec is not None else None,
        "stage_at_first_alert": first_stage,
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }
