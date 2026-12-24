"""Suricata eve.json alert parser."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable, List
from src.schemas import SuricataAlert


def parse_suricata_eve_lines(lines: Iterable[str]) -> List[SuricataAlert]:
    """Parse Suricata eve.json lines, filtering for event_type == 'alert'."""
    alerts: List[SuricataAlert] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        rec = json.loads(raw)
        if rec.get("event_type") != "alert":
            continue
        alert_info = rec.get("alert", {})
        ts = datetime.fromisoformat(str(rec["timestamp"]).replace("Z", "+00:00"))
        alerts.append(
            SuricataAlert(
                timestamp=ts,
                src_ip=rec["src_ip"],
                dst_ip=rec["dest_ip"],
                dst_port=int(rec.get("dest_port", 0)),
                signature=alert_info.get("signature", "Unknown"),
                signature_id=int(alert_info.get("signature_id", 0)),
                category=alert_info.get("category", "Unknown"),
                severity=int(alert_info.get("severity", 2)),
            )
        )
    return alerts


def load_suricata_file(path: str | Path) -> List[SuricataAlert]:
    with open(path, "r", encoding="utf-8") as f:
        return parse_suricata_eve_lines(f)
