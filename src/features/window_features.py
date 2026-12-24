"""Per-host sliding time-window feature extractor."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta
from typing import Dict, List, Sequence
import numpy as np
import pandas as pd

from src.schemas import HostLogEvent, HostWindowFeatures, SuricataAlert, ZeekFlow


FEATURE_COLUMNS: List[str] = [
    "flow_count",
    "unique_dst_ips",
    "unique_dst_ports",
    "syn_only_ratio",
    "failed_conn_ratio",
    "total_orig_bytes",
    "total_resp_bytes",
    "bytes_out_in_ratio",
    "mean_iat_sec",
    "std_iat_sec",
    "iat_cv",
    "internal_dst_ratio",
    "suricata_alert_count",
    "auth_failure_count",
    "process_exec_count",
]


def _is_internal_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False


def extract_host_window_features(
    flows: Sequence[ZeekFlow],
    suricata_alerts: Sequence[SuricataAlert] = (),
    host_logs: Sequence[HostLogEvent] = (),
    window_sec: int = 60,
    step_sec: int = 30,
) -> List[HostWindowFeatures]:
    """Compute per-host behavioral features over sliding time windows."""
    if not flows:
        return []

    sorted_flows = sorted(flows, key=lambda f: f.timestamp)
    t_min = sorted_flows[0].timestamp
    t_max = sorted_flows[-1].timestamp

    # Group by source host
    flows_by_host: Dict[str, List[ZeekFlow]] = {}
    for f in sorted_flows:
        flows_by_host.setdefault(f.src_ip, []).append(f)

    alerts_by_host: Dict[str, List[SuricataAlert]] = {}
    for a in suricata_alerts:
        alerts_by_host.setdefault(a.src_ip, []).append(a)

    logs_by_host: Dict[str, List[HostLogEvent]] = {}
    for lg in host_logs:
        logs_by_host.setdefault(lg.host_ip, []).append(lg)

    results: List[HostWindowFeatures] = []
    window_delta = timedelta(seconds=window_sec)
    step_delta = timedelta(seconds=step_sec)

    for host_ip, h_flows in flows_by_host.items():
        h_alerts = alerts_by_host.get(host_ip, [])
        h_logs = logs_by_host.get(host_ip, [])

        cur = t_min
        while cur <= t_max:
            w_end = cur + window_delta
            w_flows = [f for f in h_flows if cur <= f.timestamp < w_end]
            if w_flows:
                w_alerts = [a for a in h_alerts if cur <= a.timestamp < w_end]
                w_logs = [lg for lg in h_logs if cur <= lg.timestamp < w_end]

                n = len(w_flows)
                dst_ips = {f.dst_ip for f in w_flows}
                dst_ports = {f.dst_port for f in w_flows}
                syn_only = sum(1 for f in w_flows if f.conn_state in ("S0", "SH"))
                failed = sum(1 for f in w_flows if f.conn_state in ("S0", "REJ", "RSTO", "RSTR"))
                orig_b = sum(f.orig_bytes for f in w_flows)
                resp_b = sum(f.resp_bytes for f in w_flows)
                internal_cnt = sum(1 for f in w_flows if _is_internal_ip(f.dst_ip))

                ts_list = sorted(f.timestamp.timestamp() for f in w_flows)
                if len(ts_list) >= 2:
                    iats = np.diff(ts_list)
                    mean_iat = float(np.mean(iats))
                    std_iat = float(np.std(iats))
                    iat_cv = float(std_iat / mean_iat) if mean_iat > 1e-6 else 0.0
                else:
                    mean_iat = float(window_sec)
                    std_iat = 0.0
                    iat_cv = 1.0

                # Majority/non-benign label in window
                non_benign = [f.label for f in w_flows if f.label != "benign"]
                win_label = non_benign[0] if non_benign else "benign"
                sessions = [f.session_id for f in w_flows if f.session_id]
                win_session = sessions[0] if sessions else None

                results.append(
                    HostWindowFeatures(
                        host_ip=host_ip,
                        window_start=cur,
                        window_end=w_end,
                        flow_count=n,
                        unique_dst_ips=len(dst_ips),
                        unique_dst_ports=len(dst_ports),
                        syn_only_ratio=syn_only / n,
                        failed_conn_ratio=failed / n,
                        total_orig_bytes=orig_b,
                        total_resp_bytes=resp_b,
                        bytes_out_in_ratio=(orig_b + 1.0) / (resp_b + 1.0),
                        mean_iat_sec=mean_iat,
                        std_iat_sec=std_iat,
                        iat_cv=iat_cv,
                        internal_dst_ratio=internal_cnt / n,
                        suricata_alert_count=len(w_alerts),
                        auth_failure_count=sum(1 for lg in w_logs if lg.event_type == "auth_failure"),
                        process_exec_count=sum(1 for lg in w_logs if lg.event_type == "process_exec"),
                        label=win_label,
                        session_id=win_session,
                    )
                )
            cur += step_delta

    return results


def features_to_dataframe(features: Sequence[HostWindowFeatures]) -> pd.DataFrame:
    """Convert HostWindowFeatures list to a pandas DataFrame."""
    rows = [f.model_dump() for f in features]
    return pd.DataFrame(rows)
