"""Shared paths for step 1c (coverage of other foundation-model preprocessing on TOW-IDS).

Models are NOT downloaded or run. Their public preprocessing code is read from ~/external/<repo> (clones, read-only).
Split: repro/00_dataset/splits.assign_split only.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
for p in ("repro/00_dataset", "repro/01_coverage"):
    sys.path.insert(0, str(PROJECT_ROOT / p))

import common as C          # noqa: E402
import splits as SP         # noqa: E402
import cov_common as K1     # noqa: E402

OUT_DIR = Path(os.environ.get("FM_OUT_DIR", PROJECT_ROOT / "results/01c_fm_coverage"))
DERIVED_DIR = Path(os.environ.get("FM_DERIVED_DIR", PROJECT_ROOT / "data/derived/01c_fm_coverage"))
EXTERNAL = Path(os.environ.get("EXTERNAL_DIR", Path.home() / "external"))
REPOS = {"ET-BERT": EXTERNAL / "ET-BERT", "YaTC": EXTERNAL / "YaTC", "NetMamba": EXTERNAL / "NetMamba"}
PCAPSPLITTER = Path(os.environ.get("PCAPPLUSPLUS_BIN", "/usr/local/pcapplusplus/bin")) / "PcapSplitter"
DUMPS = ("dump1", "dump2")
STEM = {"dump1": "tow_training", "dump2": "tow_test"}
CLASSES = ("Normal", "C_D", "C_R", "P_I", "F_I", "M_F")
FIRST_N = 5          # YaTC / NetMamba / ET-BERT flow-level use the first 5 packets of a flow


def split_dir(dump):
    return DERIVED_DIR / dump / "split"


def repo_commit(name):
    return subprocess.run(["git", "-C", str(REPOS[name]), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
