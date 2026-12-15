"""Shared paths / constants for step C2 (CarDS: netFound subflow representation vs simple statistics and
session shortcuts; the CarDS counterpart of TOW-IDS step 2).

Split / evaluation sets: repro/c0_cards_dataset/splits.assign_split_cards and eval_masks only (via C1 traces()).
Inputs: the C1 view pcaps (V2 merged = main, V1 Tx only = sensitivity; classic pcap without pcapng comments),
read-only and checked against the C1 manifest. Stages 1-3 are re-run here and compared byte-for-byte with C1.
Runs:
  ("V2", "fix")  : stage 2 = C1 5-tuple splitter (cc_common.split_connections), stages 1/3 original  -> main
  ("V1", "fix")  : same on V1                                                                         -> sensitivity
  ("V2", "orig") : stage 2 = original PcapSplitter (2_pcap_splitting.sh, keeps its re-open failure)   -> auxiliary
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
for p in ("repro/c0_cards_dataset", "repro/c1_cards_coverage", "repro/c3_cards_baselines"):
    sys.path.insert(0, str(PROJECT_ROOT / p))

import cc_common as K       # noqa: E402  C1 paths, traces(), pcap readers, KeyIndex, split_connections
import cards_common as CC   # noqa: E402  C0 paths
import splits as SP         # noqa: E402  official CarDS split / eval masks

OUT_DIR = Path(os.environ.get("C2_OUT_DIR", PROJECT_ROOT / "results/c2_cards_shortcut"))
DERIVED_DIR = Path(os.environ.get("C2_DERIVED_DIR", PROJECT_ROOT / "data/derived/c2_cards_shortcut"))
PRE = PROJECT_ROOT / "pre_process_src"
CONF = PROJECT_ROOT / "configs/DefaultConfigNoTCPOptions.json"
PKTCAP_TOKENIZER = PRE / "Tokenize_subflow_meta_pktcap.py"     # tokenizer under study (run unchanged)
CHECKPOINT = PROJECT_ROOT / "checkpoints/netFound-small"
PCAPPP_BIN = Path(os.environ.get("PCAPPLUSPLUS_BIN", "/usr/local/pcapplusplus/bin"))
PYTHON = os.environ.get("PYTHON", sys.executable)
NPROC = int(os.environ.get("C2_NPROC", "32"))
C1_MANIFEST = PROJECT_ROOT / "results/c1_cards_coverage/manifest.json"

RUNS = (("V2", "fix"), ("V1", "fix"), ("V2", "orig"))
METHODS = {("V2", "fix"): ("pktcap", "fixed12", "fixed1"),
           ("V1", "fix"): ("pktcap", "fixed12"),
           ("V2", "orig"): ("pktcap",)}
FIXED_N = {"fixed12": 12, "fixed1": 1}
RUN_LABEL = {("V2", "fix"): "V2 분할 보정 (주)", ("V1", "fix"): "V1 분할 보정 (민감도)",
             ("V2", "orig"): "V2 원본 실행 (보조)"}
# pktcap tokenizer defaults (Tokenize_subflow_meta_pktcap.py get_args)
FLOW_SIZE_LIMIT, BURST_SIZE_LIMIT, SUBFLOW_STRIDE, MAX_PACKETS_PER_SUBFLOW = 12, 6, 12, 72
BURST_SPLIT_BORDER = 10_000_000
K_FIXED = 10                          # fixed a priori (as step 2)
K_SENS = (1, 3, 5, 10, 20, 50, 100)
ALPHAS = (0.001, 0.01)
GAP_FLAG = 0.05                       # (a)-(b) AUROC gap flag, fixed before results (as C3)
ATTACKS = K.ATTACKS                   # ("Nmap sS", "Nmap sA", "Nmap sF", "ReplaceRTP", "RestAPI crash")
SORT_KEYS = [("source_file", "ascending"), ("start_time", "ascending"), ("subflow_index", "ascending"), ("start_burst", "ascending")]
ARROW_MODEL_FIELDS = ("flow_duration", "burst_tokens", "directions", "bytes", "iats", "counts", "protocol")


def d(*parts):
    return DERIVED_DIR.joinpath(*parts)


def rdir(view, run, *parts):
    return d(view, run, *parts)


def arrow_path(view, run, method, stem):
    return rdir(view, run, "subflows", method, f"{stem}.arrow")


def pmap_path(view, run, method, stem):
    """Per subflow row: C0 obs_idx of its packets (flat + offsets)."""
    return rdir(view, run, "subflows", method, f"{stem}_obs.npz")


def emb_dir(view, run, method):
    return rdir(view, run, "emb", method)


def traces():
    return K.traces()


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")


def md(df, fmt="{:.4f}"):
    return K.md(df, fmt)
