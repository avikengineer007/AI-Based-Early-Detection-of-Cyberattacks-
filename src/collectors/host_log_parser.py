"""Host log parser (auth failures, process executions, lateral SMB/SSH events)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Iterable, List
from src.schemas import HostLogEvent


def parse_host_log_lines(lines: Iterable[str]) -> List[HostLogEvent]:
    events: List[HostLogEvent] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        rec = json.loads(raw)
        ts = datetime.fromisoformat(str(rec["timestamp"]).replace("Z", "+00:00"))
        events.append(
            HostLogEvent(
                timestamp=ts,
                host_ip=rec["host_ip"],
                event_type=rec["event_type"],
                user=rec.get("user", "unknown"),
                process=rec.get("process", "-"),
                src_ip=rec.get("src_ip"),
                details=rec.get("details", ""),
            )
        )
    return events


def load_host_log_file(path: str | Path) -> List[HostLogEvent]:
    with open(path, "r", encoding="utf-8") as f:
        return parse_host_log_lines(f)
