"""Shared paths / helpers for step 1b (netFound preprocessing funnel: filter -> split -> extract -> tokenize).

Split always comes from repro/00_dataset/splits.assign_split. Input = step-1 outputs.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "repro/00_dataset"))
sys.path.insert(0, str(PROJECT_ROOT / "repro/01_coverage"))

import common as C          # noqa: E402  step-0 parser
import splits as SP         # noqa: E402  official split
import cov_common as K1     # noqa: E402  step-1 paths (filtered pcap, kept idx)

OUT_DIR = Path(os.environ.get("FUNNEL_OUT_DIR", PROJECT_ROOT / "results/01b_netfound_funnel"))
DERIVED_DIR = Path(os.environ.get("FUNNEL_DERIVED_DIR", PROJECT_ROOT / "data/derived/01b_netfound_funnel"))
PRE = PROJECT_ROOT / "pre_process_src"
CONF = PROJECT_ROOT / "configs/DefaultConfigNoTCPOptions.json"
PCAPPP_BIN = Path(os.environ.get("PCAPPLUSPLUS_BIN", "/usr/local/pcapplusplus/bin"))
PYTHON = os.environ.get("PYTHON", sys.executable)

DUMPS = ("dump1", "dump2")
# file stem used inside the pipeline (same stems as the old runs, so flow file names are comparable)
STEM = {"dump1": "tow_training", "dump2": "tow_test"}
CLASSES = ("Normal", "C_D", "C_R", "P_I", "F_I", "M_F")
SPLITS = ("train", "val", "test", "excluded")

# Tokenize.py variants. "default" = Tokenize.py defaults (as called by scripts/preprocess_data.py).
# "larger" = settings INFERRED from the old output data/tow_test_larger (no command was recorded).
VARIANTS = {
    "default": dict(flow_size_limit=12, burst_size_limit=6, burst_split_border=10000000),
    "larger": dict(flow_size_limit=64, burst_size_limit=8, burst_split_border=10000000),
}
OLD_RUNS = {  # old outputs of the same pipeline on the same pcap (read-only)
    ("dump1", "default"): PROJECT_ROOT / "data/tow_test/pretraining",
    ("dump1", "larger"): PROJECT_ROOT / "data/tow_test_larger/pretraining",
}


def d(dump, *parts):
    return DERIVED_DIR.joinpath(dump, *parts)


def filtered_dir(dump):
    return d(dump, "filtered")


def split_dir(dump):
    return d(dump, "split", STEM[dump])


def extracted_dir(dump):
    return d(dump, "extracted", STEM[dump])


def shards_dir(dump, variant, labelled=True):
    return d(dump, "final", f"{variant}_{'label' if labelled else 'nolabel'}", "shards", STEM[dump])


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
