"""Download and prepare a real, balanced CICIDS2017 subset for CyberShield AI.

Streams official CICIDS2017 CSV files from HuggingFace (`c01dsnap/CIC-IDS2017`),
normalizes column headers, maps labels to the 5 CyberShield AI classes
(BENIGN, PORT SCAN, BRUTE FORCE, SQL INJECTION, DOS), cleans invalid values,
and saves a reproducible dataset to CyberShield-AI/datasets/cicids2017_cybershield.csv.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd
import requests

from app.config import settings
from app.ml.feature_schema import FEATURE_COLUMNS


HF_BASE = "https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/resolve/main"

# Each tuple: (filename, target_attack_class, max_attack_rows_to_collect_before_stopping)
SOURCE_FILES = [
    ("Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv", "PORT SCAN", 6000),
    ("Tuesday-WorkingHours.pcap_ISCX.csv", "BRUTE FORCE", 6000),
    ("Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv", "SQL INJECTION", 500),
    ("Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", "DOS", 3500),
    ("Wednesday-workingHours.pcap_ISCX.csv", "DOS", 3500),
]

TARGET_SAMPLES_PER_CLASS = {
    "BENIGN": 8000,
    "PORT SCAN": 6000,
    "BRUTE FORCE": 6000,
    "SQL INJECTION": 500,
    "DOS": 6000,
}


def map_cicids_label(raw_label: str) -> str | None:
    if not isinstance(raw_label, str):
        return None
    label = raw_label.strip().lower()
    if label == "benign":
        return "BENIGN"
    if "portscan" in label:
        return "PORT SCAN"
    if "patator" in label or ("web attack" in label and "brute force" in label):
        return "BRUTE FORCE"
    if "sql injection" in label:
        return "SQL INJECTION"
    if (
        "ddos" in label
        or "dos hulk" in label
        or "dos goldeneye" in label
        or "dos slowloris" in label
        or "dos slowhttptest" in label
    ):
        return "DOS"
    return None


def download_and_sample_csv(
    filename: str, primary_attack_class: str, max_attack_rows: int
) -> pd.DataFrame:
    url = f"{HF_BASE}/{filename}"
    print(f"[Dataset] Streaming {filename} ...", flush=True)
    with requests.get(url, stream=True, timeout=120) as resp:
        resp.raise_for_status()
        resp.raw.decode_content = True

        collected: List[pd.DataFrame] = []
        attack_count = 0
        benign_count = 0

        for chunk in pd.read_csv(
            resp.raw, chunksize=40000, encoding="latin1", low_memory=False
        ):
            chunk.columns = [c.strip() for c in chunk.columns]
            sub = chunk[FEATURE_COLUMNS + ["Label"]].copy()
            sub["target"] = sub["Label"].apply(map_cicids_label)
            sub = sub.dropna(subset=["target"])
            if sub.empty:
                continue

            sampled_parts = []
            for cls_name, grp in sub.groupby("target"):
                if cls_name == "SQL INJECTION":
                    sampled_parts.append(grp)
                    attack_count += len(grp)
                elif cls_name == "BENIGN":
                    if benign_count < 2000:
                        take = min(len(grp), 2000 - benign_count)
                        sampled_parts.append(grp.sample(n=take, random_state=42))
                        benign_count += take
                else:
                    if attack_count < max_attack_rows:
                        take = min(len(grp), max_attack_rows - attack_count)
                        sampled_parts.append(grp.sample(n=take, random_state=42))
                        if cls_name == primary_attack_class:
                            attack_count += take

            if sampled_parts:
                collected.append(pd.concat(sampled_parts, ignore_index=True))

            # For non-WebAttack files, stop streaming once we have enough attack + benign rows
            if primary_attack_class != "SQL INJECTION" and attack_count >= max_attack_rows and benign_count >= 1500:
                break

    if not collected:
        return pd.DataFrame(columns=FEATURE_COLUMNS + ["Label", "target"])
    return pd.concat(collected, ignore_index=True)


def build_dataset(output_path: Path | None = None) -> Path:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    dataset_dir = settings.resolved_dataset_dir
    dataset_dir.mkdir(parents=True, exist_ok=True)
    out_csv = output_path or (dataset_dir / "cicids2017_cybershield.csv")

    frames: List[pd.DataFrame] = []
    for fname, atk_cls, limit in SOURCE_FILES:
        df_part = download_and_sample_csv(fname, atk_cls, limit)
        print(
            f"  -> Extracted {len(df_part)} mapped rows from {fname}: {df_part['target'].value_counts().to_dict()}",
            flush=True,
        )
        frames.append(df_part)

    full_df = pd.concat(frames, ignore_index=True)
    for col in FEATURE_COLUMNS:
        full_df[col] = pd.to_numeric(full_df[col], errors="coerce")
    full_df = full_df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURE_COLUMNS)

    final_parts: List[pd.DataFrame] = []
    for cls_name, limit in TARGET_SAMPLES_PER_CLASS.items():
        cls_df = full_df[full_df["target"] == cls_name]
        if len(cls_df) > limit:
            cls_df = cls_df.sample(n=limit, random_state=42)
        final_parts.append(cls_df)

    final_df = (
        pd.concat(final_parts, ignore_index=True)
        .sample(frac=1.0, random_state=42)
        .reset_index(drop=True)
    )
    final_df.to_csv(out_csv, index=False)

    summary = {
        "source": "CICIDS2017 (c01dsnap/CIC-IDS2017)",
        "total_rows": int(len(final_df)),
        "features": FEATURE_COLUMNS,
        "class_distribution": final_df["target"].value_counts().to_dict(),
    }
    (dataset_dir / "dataset_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"[Dataset] Saved {len(final_df)} cleaned CICIDS2017 rows to {out_csv}", flush=True)
    print("[Dataset] Class counts:", summary["class_distribution"], flush=True)
    return out_csv


if __name__ == "__main__":
    build_dataset()
