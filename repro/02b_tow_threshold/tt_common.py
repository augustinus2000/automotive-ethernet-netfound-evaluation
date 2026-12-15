"""Shared paths for step 2b (TOW-IDS: netFound input check and val-based thresholds on step-2 embeddings).

Post-hoc analysis added after the step-2 results. Reads step-2 derived data and results (read-only), writes only
results/02b_tow_threshold/ and data/derived/02b_tow_threshold/. Split: repro/00_dataset/splits.assign_split (via the
step-2 subflow table). Threshold: repro/c3_cards_baselines/03_evaluate.threshold, alphas = C2 c2_common.ALPHAS.
"""
import importlib
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
for p in ("repro/02_shortcut",):
    sys.path.insert(0, str(PROJECT_ROOT / p))

OUT_DIR = Path(os.environ.get("TT_OUT_DIR", PROJECT_ROOT / "results/02b_tow_threshold"))
DERIVED_DIR = Path(os.environ.get("TT_DERIVED_DIR", PROJECT_ROOT / "data/derived/02b_tow_threshold"))
STEP2_DERIVED = PROJECT_ROOT / "data/derived/02_shortcut"
STEP2_RESULTS = PROJECT_ROOT / "results/02_shortcut"
ARROW_MODEL_FIELDS = ("flow_duration", "burst_tokens", "directions", "bytes", "iats", "counts", "protocol")  # = C2


def import_from(path, name):
    """Import module `name` from repro/<path> without leaving that directory on sys.path."""
    sys.path.insert(0, str(PROJECT_ROOT / path))
    try:
        return importlib.import_module(name)
    finally:
        sys.path.pop(0)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
