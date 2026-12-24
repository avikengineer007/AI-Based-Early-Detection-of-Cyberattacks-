"""Unsupervised anomaly detection for novel and evasive behaviors (e.g. slow scans, low-rate beaconing)."""

from __future__ import annotations

from typing import List, Sequence
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.features.window_features import FEATURE_COLUMNS, features_to_dataframe
from src.schemas import AttackStage, DetectionSignal, HostWindowFeatures


class AnomalyDetector:
    """IsolationForest trained on benign windows + behavioral stage attribution."""

    def __init__(self, contamination: float = 0.02, random_state: int = 42) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
        )
        self.is_fitted = False

    def fit(self, benign_windows: Sequence[HostWindowFeatures]) -> "AnomalyDetector":
        if not benign_windows:
            return self
        df = features_to_dataframe(benign_windows)
        X = self.scaler.fit_transform(df[FEATURE_COLUMNS].astype(float))
        self.model.fit(X)
        self.is_fitted = True
        return self

    def _infer_stage_and_reason(self, w: HostWindowFeatures) -> tuple[AttackStage, str]:
        if w.iat_cv < 0.25 and w.flow_count >= 3 and w.bytes_out_in_ratio > 0.5:
            return (
                AttackStage.COMMAND_AND_CONTROL,
                f"Periodic low-variance beaconing (iat_cv={w.iat_cv:.2f}, flows={w.flow_count})",
            )
        if w.unique_dst_ports >= 4 and w.syn_only_ratio >= 0.4:
            return (
                AttackStage.RECONNAISSANCE,
                f"Low-rate/anomalous port probing (ports={w.unique_dst_ports}, syn_ratio={w.syn_only_ratio:.2f})",
            )
        if w.internal_dst_ratio >= 0.8 and (w.process_exec_count > 0 or w.unique_dst_ips >= 2):
            return (
                AttackStage.LATERAL_MOVEMENT,
                f"Anomalous internal east-west activity (internal_ratio={w.internal_dst_ratio:.2f}, proc={w.process_exec_count})",
            )
        return (
            AttackStage.INITIAL_ACCESS,
            f"Anomalous host behavior (flows={w.flow_count}, failed_ratio={w.failed_conn_ratio:.2f})",
        )

    def predict(self, windows: Sequence[HostWindowFeatures]) -> List[DetectionSignal]:
        if not self.is_fitted or not windows:
            return []
        df = features_to_dataframe(windows)
        X = self.scaler.transform(df[FEATURE_COLUMNS].astype(float))
        preds = self.model.predict(X)  # -1 = anomaly, 1 = normal
        scores = -self.model.decision_function(X)  # higher = more anomalous

        signals: List[DetectionSignal] = []
        for idx, w in enumerate(windows):
            if preds[idx] == -1:
                raw_score = float(scores[idx])
                conf = float(np.clip(0.5 + raw_score, 0.5, 0.99))
                stage, reason = self._infer_stage_and_reason(w)
                signals.append(
                    DetectionSignal(
                        timestamp=w.window_end,
                        host_ip=w.host_ip,
                        detector="anomaly",
                        stage=stage,
                        confidence=conf,
                        reason=f"Anomaly: {reason}",
                        evidence={
                            "anomaly_score": round(raw_score, 3),
                            "iat_cv": round(w.iat_cv, 3),
                            "unique_dst_ports": w.unique_dst_ports,
                            "internal_dst_ratio": round(w.internal_dst_ratio, 3),
                        },
                    )
                )
        return signals
