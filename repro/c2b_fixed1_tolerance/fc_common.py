"""Shared paths for step C2b (cause of the fixed1 dedup tolerance in C2). Reads C2 derived data; writes only
results/c2b_fixed1_tolerance/ and data/derived/c2b_fixed1_tolerance/. One GPU (CUDA_VISIBLE_DEVICES=0)."""
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "repro/c2_cards_shortcut"))

OUT_DIR = Path(os.environ.get("FC_OUT_DIR", PROJECT_ROOT / "results/c2b_fixed1_tolerance"))
DERIVED_DIR = Path(os.environ.get("FC_DERIVED_DIR", PROJECT_ROOT / "data/derived/c2b_fixed1_tolerance"))
