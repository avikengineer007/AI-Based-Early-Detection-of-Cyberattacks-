"""Rule-based baseline detector (fast scans, brute-force, Suricata/host signatures)."""

from __future__ import annotations

from typing import List, Sequence
from src.schemas import AttackStage, DetectionSignal, HostWindowFeatures


class RuleDetector:
    """Deterministic rule-based detector for known high-signal patterns."""

    def __init__(
        self,
        port_scan_threshold: int = 12,
        ip_sweep_threshold: int = 8,
        auth_fail_threshold: int = 5,
        suricata_threshold: int = 1,
    ) -> None:
        self.port_scan_threshold = port_scan_threshold
        self.ip_sweep_threshold = ip_sweep_threshold
        self.auth_fail_threshold = auth_fail_threshold
        self.suricata_threshold = suricata_threshold

    def evaluate_window(self, feat: HostWindowFeatures) -> List[DetectionSignal]:
        signals: List[DetectionSignal] = []

        if feat.unique_dst_ports >= self.port_scan_threshold and feat.syn_only_ratio >= 0.5:
            signals.append(
                DetectionSignal(
                    timestamp=feat.window_end,
                    host_ip=feat.host_ip,
                    detector="rule",
                    stage=AttackStage.RECONNAISSANCE,
                    confidence=0.90,
                    reason=f"Port scan rule: {feat.unique_dst_ports} unique dst ports, SYN-only ratio {feat.syn_only_ratio:.2f}",
                    evidence={"unique_dst_ports": feat.unique_dst_ports, "syn_only_ratio": feat.syn_only_ratio},
                )
            )

        if feat.unique_dst_ips >= self.ip_sweep_threshold and feat.failed_conn_ratio >= 0.5:
            signals.append(
                DetectionSignal(
                    timestamp=feat.window_end,
                    host_ip=feat.host_ip,
                    detector="rule",
                    stage=AttackStage.RECONNAISSANCE,
                    confidence=0.85,
                    reason=f"Host sweep rule: {feat.unique_dst_ips} unique dst IPs, failed ratio {feat.failed_conn_ratio:.2f}",
                    evidence={"unique_dst_ips": feat.unique_dst_ips, "failed_conn_ratio": feat.failed_conn_ratio},
                )
            )

        if feat.auth_failure_count >= self.auth_fail_threshold:
            signals.append(
                DetectionSignal(
                    timestamp=feat.window_end,
                    host_ip=feat.host_ip,
                    detector="rule",
                    stage=AttackStage.INITIAL_ACCESS,
                    confidence=0.92,
                    reason=f"Brute-force rule: {feat.auth_failure_count} auth failures in window",
                    evidence={"auth_failure_count": feat.auth_failure_count},
                )
            )

        if feat.suricata_alert_count >= self.suricata_threshold:
            signals.append(
                DetectionSignal(
                    timestamp=feat.window_end,
                    host_ip=feat.host_ip,
                    detector="rule",
                    stage=AttackStage.INITIAL_ACCESS,
                    confidence=0.88,
                    reason=f"Suricata IDS rule: {feat.suricata_alert_count} IDS alert(s) triggered",
                    evidence={"suricata_alert_count": feat.suricata_alert_count},
                )
            )

        return signals

    def predict(self, windows: Sequence[HostWindowFeatures]) -> List[DetectionSignal]:
        all_signals: List[DetectionSignal] = []
        for w in windows:
            all_signals.extend(self.evaluate_window(w))
        return all_signals
