"""Gradient Boosting (LightGBM) detector for known attack patterns."""

from __future__ import annotations

from typing import Dict, List, Sequence
import lightgbm as lgb
import numpy as np

from src.features.window_features import FEATURE_COLUMNS, features_to_dataframe
from src.schemas import AttackStage, DetectionSignal, HostWindowFeatures


STAGE_TO_INT: Dict[str, int] = {
    "benign": 0,
    "reconnaissance": 1,
    "initial_access": 2,
    "lateral_movement": 3,
    "command_and_control": 4,
}
INT_TO_STAGE: Dict[int, AttackStage] = {v: AttackStage(k) for k, v in STAGE_TO_INT.items()}


class GBDTDetector:
    """LightGBM multi-class classifier for early-stage attack detection."""

    def __init__(self, prob_threshold: float = 0.55, random_state: int = 42) -> None:
        self.prob_threshold = prob_threshold
        self.random_state = random_state
        self.model = lgb.LGBMClassifier(
            n_estimators=120,
            learning_rate=0.08,
            num_leaves=31,
            class_weight="balanced",
            random_state=random_state,
            verbose=-1,
        )
        self.is_fitted = False

    def fit(self, windows: Sequence[HostWindowFeatures]) -> "GBDTDetector":
        df = features_to_dataframe(windows)
        X = df[FEATURE_COLUMNS].astype(float)
        y = df["label"].map(lambda lbl: STAGE_TO_INT.get(lbl, 0)).astype(int)
        self.model.fit(X, y)
        self.is_fitted = True
        return self

    def predict(self, windows: Sequence[HostWindowFeatures]) -> List[DetectionSignal]:
        if not self.is_fitted or not windows:
            return []
        df = features_to_dataframe(windows)
        X = df[FEATURE_COLUMNS].astype(float)
        probs = self.model.predict_proba(X)
        classes = list(self.model.classes_)

        signals: List[DetectionSignal] = []
        for idx, w in enumerate(windows):
            row_probs = probs[idx]
            # Find highest non-benign class probability
            best_cls = 0
            best_prob = 0.0
            for c_idx, cls_id in enumerate(classes):
                if cls_id != 0 and row_probs[c_idx] > best_prob:
                    best_prob = float(row_probs[c_idx])
                    best_cls = int(cls_id)

            if best_prob >= self.prob_threshold and best_cls in INT_TO_STAGE:
                stage = INT_TO_STAGE[best_cls]
                signals.append(
                    DetectionSignal(
                        timestamp=w.window_end,
                        host_ip=w.host_ip,
                        detector="gbdt",
                        stage=stage,
                        confidence=min(1.0, best_prob),
                        reason=f"GBDT classified {stage.value} (prob={best_prob:.2f})",
                        evidence={
                            "flow_count": w.flow_count,
                            "unique_dst_ports": w.unique_dst_ports,
                            "iat_cv": round(w.iat_cv, 3),
                            "internal_dst_ratio": round(w.internal_dst_ratio, 3),
                        },
                    )
                )
        return signals
