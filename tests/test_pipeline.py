"""Tests for telemetry parsers, public dataset cleaning, and sliding-window features."""

from datetime import datetime, timezone
import numpy as np
import pandas as pd

from src.collectors.public_datasets import clean_public_dataframe, map_to_early_stage
from src.collectors.zeek_parser import parse_zeek_json_lines
from src.collectors.suricata_parser import parse_suricata_eve_lines
from src.features.window_features import extract_host_window_features


def test_clean_public_dataframe():
    df = pd.DataFrame({
        " Flow Duration ": [100, np.inf, 100, 200],
        "Label": ["BENIGN", "PortScan", "BENIGN", "Bot"],
    })
    cleaned = clean_public_dataframe(df)
    assert len(cleaned) == 2
    assert "Flow Duration" in cleaned.columns
    assert map_to_early_stage("PortScan") == "reconnaissance"
    assert map_to_early_stage("Bot") == "command_and_control"


def test_zeek_and_suricata_parsers():
    zeek_lines = [
        '{"ts": 1700000000.0, "id.orig_h": "172.28.0.10", "id.resp_h": "172.28.0.20", "id.orig_p": 50000, "id.resp_p": 22, "conn_state": "S0"}'
    ]
    flows = parse_zeek_json_lines(zeek_lines)
    assert len(flows) == 1
    assert flows[0].dst_port == 22

    eve_lines = [
        '{"timestamp": "2023-11-14T22:13:25Z", "event_type": "alert", "src_ip": "172.28.0.10", "dest_ip": "172.28.0.20", "dest_port": 22, "alert": {"signature": "ET SCAN", "signature_id": 1, "category": "Scan", "severity": 2}}'
    ]
    alerts = parse_suricata_eve_lines(eve_lines)
    assert len(alerts) == 1
    assert alerts[0].signature == "ET SCAN"

    windows = extract_host_window_features(flows, alerts, [])
    assert len(windows) >= 1
    assert windows[0].suricata_alert_count == 1
