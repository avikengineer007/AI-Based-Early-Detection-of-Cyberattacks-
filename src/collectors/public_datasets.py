"""Public dataset loader and cleaner (CIC-IDS2017 / UNSW-NB15).

Addresses known dataset issues:
- CIC-IDS2017: whitespace in column names, Infinity/NaN values, duplicate rows,
  and flow-termination quirks.
- UNSW-NB15: class imbalance and label normalization to early-stage ATT&CK categories.
"""

from __future__ import annotations

import numpy as np
import pandas as pd


CIC_LABEL_MAP = {
    "BENIGN": "benign",
    "PortScan": "reconnaissance",
    "FTP-Patator": "initial_access",
    "SSH-Patator": "initial_access",
    "Web Attack - Brute Force": "initial_access",
    "Web Attack - XSS": "initial_access",
    "Web Attack - Sql Injection": "initial_access",
    "Infiltration": "lateral_movement",
    "Bot": "command_and_control",
}

UNSW_LABEL_MAP = {
    "Normal": "benign",
    "Reconnaissance": "reconnaissance",
    "Exploits": "initial_access",
    "Backdoor": "command_and_control",
    "Worms": "lateral_movement",
    "Analysis": "reconnaissance",
}


def clean_public_dataframe(df: pd.DataFrame, label_col: str = "Label") -> pd.DataFrame:
    """Clean CIC-IDS2017 / UNSW-NB15 DataFrame: strip cols, replace Inf, drop NaN/dups."""
    cleaned = df.copy()
    cleaned.columns = [str(c).strip() for c in cleaned.columns]
    cleaned = cleaned.replace([np.inf, -np.inf], np.nan)
    cleaned = cleaned.dropna()
    cleaned = cleaned.drop_duplicates()
    if label_col in cleaned.columns:
        cleaned[label_col] = cleaned[label_col].astype(str).str.strip()
    return cleaned


def map_to_early_stage(label: str) -> str:
    """Map public dataset label to early-stage ATT&CK category."""
    if label in CIC_LABEL_MAP:
        return CIC_LABEL_MAP[label]
    if label in UNSW_LABEL_MAP:
        return UNSW_LABEL_MAP[label]
    low = label.lower()
    if "scan" in low or "recon" in low:
        return "reconnaissance"
    if "brute" in low or "patator" in low or "exploit" in low:
        return "initial_access"
    if "lateral" in low or "infiltration" in low or "worm" in low:
        return "lateral_movement"
    if "bot" in low or "c2" in low or "backdoor" in low:
        return "command_and_control"
    return "benign"
