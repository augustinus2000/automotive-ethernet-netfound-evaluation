"""Shared paths/constants for step 2 (subflow representation vs packet-count shortcut).

Split: repro/00_dataset/splits.assign_split only. Input: step-1 netFound filter output.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
for p in ("repro/00_dataset", "repro/01_coverage", "repro/01b_netfound_funnel"):
    sys.path.insert(0, str(PROJECT_ROOT / p))

import common as C          # noqa: E402  step-0 parser / labels
import splits as SP         # noqa: E402  official split
import cov_common as K1     # noqa: E402  step-1 filter outputs
import fn_common as FN      # noqa: E402  step-1b paths (for verification only)

OUT_DIR = Path(os.environ.get("SHORTCUT_OUT_DIR", PROJECT_ROOT / "results/02_shortcut"))
DERIVED_DIR = Path(os.environ.get("SHORTCUT_DERIVED_DIR", PROJECT_ROOT / "data/derived/02_shortcut"))
PRE = PROJECT_ROOT / "pre_process_src"
CONF = PROJECT_ROOT / "configs/DefaultConfigNoTCPOptions.json"
PKTCAP_TOKENIZER = PRE / "Tokenize_subflow_meta_pktcap.py"     # user-added tokenizer under study (used unchanged)
CHECKPOINT = PROJECT_ROOT / "checkpoints/netFound-small"
PCAPPP_BIN = Path(os.environ.get("PCAPPLUSPLUS_BIN", "/usr/local/pcapplusplus/bin"))
PYTHON = os.environ.get("PYTHON", sys.executable)

DUMPS = ("dump1", "dump2")
STEM = {"dump1": "tow_training", "dump2": "tow_test"}
METHODS = ("pktcap", "fixed12")       # subflow construction
POOLINGS = ("masked", "original")     # masked = primary; original = mean incl. padding (batch-dependent)
ORIGINAL_POOLING_BATCH = 128          # reproduces the old outputs/tow_pktcap_embeddings exactly
FIXED_N = 12                          # packets per subflow in the fixed-length control
BURST_SIZE_LIMIT = 6
BURST_SPLIT_BORDER = 10_000_000
K_FIXED = 10                          # fixed a priori (val has no attacks -> k cannot be tuned)
K_SENS = (1, 3, 5, 10, 20, 50, 100)
OLD = {  # old artefacts, read-only, comparison only
    "arrow": {"dump1": PROJECT_ROOT / "data/tow_train_subflow_meta_pktcap/final/combined/tow_training.arrow",
              "dump2": PROJECT_ROOT / "data/tow_test_subflow_meta_pktcap/final/combined/tow_test.arrow"},
    "aligned_labels": {"dump1": PROJECT_ROOT / "experiments/input_audit/aligned_labels/train_labels_aligned.csv",
                       "dump2": PROJECT_ROOT / "experiments/input_audit/aligned_labels/test_labels_aligned.csv"},
}


def d(*parts):
    return DERIVED_DIR.joinpath(*parts)


def extracted_dir(dump):
    return d(dump, "extracted", STEM[dump])


def arrow_dir(dump, method):
    return d(dump, "subflows", method)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
