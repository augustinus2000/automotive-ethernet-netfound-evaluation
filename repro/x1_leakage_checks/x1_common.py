"""Shared paths for step X1 (data-leakage checks for TOW-IDS step 2 and CarDS C2/C3).

Read-only on every input (raw pcaps, CarDS zips, derived data and results of earlier steps).
Writes only results/x1_leakage_checks/ and data/derived/x1_leakage_checks/.
Splits: repro/00_dataset/splits.assign_split (TOW-IDS), repro/c0_cards_dataset/splits.assign_split_cards (CarDS).
"""
import hashlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
for p in ("repro/02_shortcut", "repro/c1_cards_coverage", "repro/c0_cards_dataset"):
    sys.path.insert(0, str(PROJECT_ROOT / p))

OUT_DIR = Path(os.environ.get("X1_OUT_DIR", PROJECT_ROOT / "results/x1_leakage_checks"))
DERIVED_DIR = Path(os.environ.get("X1_DERIVED_DIR", PROJECT_ROOT / "data/derived/x1_leakage_checks"))
STEP2_DERIVED = PROJECT_ROOT / "data/derived/02_shortcut"
C2_RESULTS = PROJECT_ROOT / "results/c2_cards_shortcut"
N_PROC = int(os.environ.get("X1_NPROC", "8"))

SPLITS = ("train", "val", "test")


def h64(b):
    """Same frame hash as C0 (02_packets.h64): blake2b, 8 bytes, little endian, signed."""
    return int.from_bytes(hashlib.blake2b(b, digest_size=8).digest(), "little", signed=True)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
