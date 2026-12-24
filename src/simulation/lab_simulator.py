"""Isolated lab traffic & attack-chain simulator (benign + known + evasive attacks)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Tuple
import numpy as np

from src.schemas import HostLogEvent, SuricataAlert, ZeekFlow


def generate_benign_traffic(
    start_time: datetime,
    duration_minutes: int = 60,
    hosts: Tuple[str, ...] = ("172.28.0.10", "172.28.0.11", "172.28.0.12"),
    seed: int = 42,
) -> Tuple[List[ZeekFlow], List[SuricataAlert], List[HostLogEvent]]:
    rng = np.random.default_rng(seed)
    flows: List[ZeekFlow] = []
    alerts: List[SuricataAlert] = []
    logs: List[HostLogEvent] = []

    total_sec = duration_minutes * 60
    for host in hosts:
        t = 0.0
        while t < total_sec:
            t += float(rng.exponential(scale=12.0))
            if t >= total_sec:
                break
            ts = start_time + timedelta(seconds=t)
            dst_port = int(rng.choice([80, 443, 53, 22]))
            dst_ip = f"93.184.216.{int(rng.integers(10, 50))}" if dst_port in (80, 443, 53) else "172.28.0.20"
            flows.append(
                ZeekFlow(
                    timestamp=ts,
                    src_ip=host,
                    dst_ip=dst_ip,
                    src_port=int(rng.integers(32768, 60999)),
                    dst_port=dst_port,
                    proto="udp" if dst_port == 53 else "tcp",
                    service="dns" if dst_port == 53 else ("https" if dst_port == 443 else "http"),
                    duration=float(rng.uniform(0.05, 1.5)),
                    orig_bytes=int(rng.integers(120, 1800)),
                    resp_bytes=int(rng.integers(400, 8000)),
                    conn_state="SF",
                    session_id=f"benign-{host}-{int(t)}",
                    label="benign",
                )
            )
    return flows, alerts, logs


def generate_fast_attack_session(
    start_time: datetime,
    attacker_ip: str = "172.28.0.99",
    victim_ip: str = "172.28.0.20",
    session_id: str = "sess-fast-1",
) -> Tuple[List[ZeekFlow], List[SuricataAlert], List[HostLogEvent]]:
    """Known attack pattern: fast port scan -> brute force -> lateral movement."""
    flows: List[ZeekFlow] = []
    alerts: List[SuricataAlert] = []
    logs: List[HostLogEvent] = []

    # 1. Fast port scan (20 ports in 10 seconds)
    for i in range(20):
        ts = start_time + timedelta(seconds=i * 0.5)
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=victim_ip,
                src_port=40000 + i,
                dst_port=20 + i,
                conn_state="S0",
                orig_bytes=60,
                resp_bytes=0,
                session_id=session_id,
                label="reconnaissance",
            )
        )
    alerts.append(
        SuricataAlert(
            timestamp=start_time + timedelta(seconds=3),
            src_ip=attacker_ip,
            dst_ip=victim_ip,
            dst_port=22,
            signature="ET SCAN Nmap Scripting Engine User-Agent Detected",
            signature_id=2009582,
            category="Attempted Information Leak",
            severity=2,
        )
    )

    # 2. SSH Brute Force (8 auth failures in 15 seconds)
    bf_start = start_time + timedelta(seconds=25)
    for i in range(8):
        ts = bf_start + timedelta(seconds=i * 1.8)
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=victim_ip,
                src_port=41000 + i,
                dst_port=22,
                service="ssh",
                conn_state="REJ",
                orig_bytes=320,
                resp_bytes=180,
                session_id=session_id,
                label="initial_access",
            )
        )
        logs.append(
            HostLogEvent(
                timestamp=ts,
                host_ip=attacker_ip,
                event_type="auth_failure",
                user="admin",
                process="sshd",
                src_ip=attacker_ip,
                details=f"Failed password for admin on {victim_ip}",
            )
        )

    return flows, alerts, logs


def generate_evasive_attack_session(
    start_time: datetime,
    attacker_ip: str = "172.28.0.55",
    victim_ip: str = "172.28.0.21",
    c2_ip: str = "198.51.100.42",
    session_id: str = "sess-evasive-1",
) -> Tuple[List[ZeekFlow], List[SuricataAlert], List[HostLogEvent]]:
    """Evasive unseen attack: slow port scan + low-rate periodic C2 beaconing + stealthy lateral."""
    flows: List[ZeekFlow] = []
    alerts: List[SuricataAlert] = []
    logs: List[HostLogEvent] = []

    # 1. Slow port scan: 6 ports spaced 8 seconds apart (evades fast 12-port rule)
    for i in range(6):
        ts = start_time + timedelta(seconds=i * 8)
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=victim_ip,
                src_port=50000 + i,
                dst_port=[22, 80, 443, 445, 3389, 8080][i],
                conn_state="S0",
                orig_bytes=60,
                resp_bytes=0,
                session_id=session_id,
                label="reconnaissance",
            )
        )

    # 2. Low-rate periodic C2 beaconing: exact 10s interval (low iat_cv), small outbound bytes
    c2_start = start_time + timedelta(seconds=70)
    for i in range(5):
        ts = c2_start + timedelta(seconds=i * 10.0)
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=c2_ip,
                src_port=52000 + i,
                dst_port=443,
                service="https",
                duration=0.2,
                orig_bytes=240,
                resp_bytes=120,
                conn_state="SF",
                session_id=session_id,
                label="command_and_control",
            )
        )

    # 3. Stealthy lateral movement (internal SMB + process exec)
    lat_start = start_time + timedelta(seconds=130)
    for i in range(3):
        ts = lat_start + timedelta(seconds=i * 5)
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=attacker_ip,
                dst_ip=f"172.28.0.{22 + i}",
                src_port=53000 + i,
                dst_port=445,
                service="smb",
                duration=0.8,
                orig_bytes=1200,
                resp_bytes=900,
                conn_state="SF",
                session_id=session_id,
                label="lateral_movement",
            )
        )
        logs.append(
            HostLogEvent(
                timestamp=ts,
                host_ip=attacker_ip,
                event_type="process_exec",
                user="svc_acct",
                process="smbclient",
                details="Remote SMB share enumeration",
            )
        )

    return flows, alerts, logs
