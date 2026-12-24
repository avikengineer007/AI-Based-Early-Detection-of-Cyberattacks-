"""Zeek conn.log JSON/dict parser."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List
from src.schemas import ZeekFlow


def parse_zeek_json_lines(lines: Iterable[str]) -> List[ZeekFlow]:
    """Parse Zeek JSON lines (conn.log) into ZeekFlow objects."""
    flows: List[ZeekFlow] = []
    for raw in lines:
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        rec = json.loads(raw)
        ts_val = rec.get("ts")
        if isinstance(ts_val, (int, float)):
            ts = datetime.fromtimestamp(ts_val, tz=timezone.utc)
        else:
            ts = datetime.fromisoformat(str(ts_val).replace("Z", "+00:00"))
        flows.append(
            ZeekFlow(
                timestamp=ts,
                src_ip=rec["id.orig_h"],
                dst_ip=rec["id.resp_h"],
                src_port=int(rec.get("id.orig_p", 0)),
                dst_port=int(rec.get("id.resp_p", 0)),
                proto=rec.get("proto", "tcp"),
                service=rec.get("service", "-"),
                duration=float(rec.get("duration", 0.0) or 0.0),
                orig_bytes=int(rec.get("orig_bytes", 0) or 0),
                resp_bytes=int(rec.get("resp_bytes", 0) or 0),
                conn_state=rec.get("conn_state", "SF"),
                orig_pkts=int(rec.get("orig_pkts", 1) or 1),
                resp_pkts=int(rec.get("resp_pkts", 1) or 1),
                session_id=rec.get("uid"),
                label=rec.get("label", "benign"),
            )
        )
    return flows


def load_zeek_file(path: str | Path) -> List[ZeekFlow]:
    with open(path, "r", encoding="utf-8") as f:
        return parse_zeek_json_lines(f)
