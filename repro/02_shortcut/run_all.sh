#!/usr/bin/env bash
# Step 2: subflow representation vs packet-count shortcut.
# Usage: bash repro/02_shortcut/run_all.sh     (requires step 1 and 1b outputs)
#   CUDA_VISIBLE_DEVICES  GPU to use (default 0; exactly one GPU is used)
#   TOWIDS_RAW_DIR        original pcaps + y_*.csv (default ~/tow_ids_sparse_exp/data/raw, read-only)
#   SHORTCUT_OUT_DIR      small result files       (default <repo>/results/02_shortcut)
#   SHORTCUT_DERIVED_DIR  intermediate files       (default <repo>/data/derived/02_shortcut, not in git, recreated)
#   PCAPPLUSPLUS_BIN      directory with PcapSplitter (default /usr/local/pcapplusplus/bin)
#   PYTHON                interpreter              (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
export CUDA_VISIBLE_DEVICES="${CUDA_VISIBLE_DEVICES:-0}"
cd "$HERE"
"$PYTHON" 01_build_subflows.py   # stages 2-3 (original), pktcap subflows (unchanged script), fixed12 control
"$PYTHON" 02_map_label.py        # packet_idx mapping + verification, labels, split assignment
"$PYTHON" 03_embed.py            # netFound-small embeddings (1 GPU) with row ids, row-order check, driver validation
"$PYTHON" 04_score.py            # kNN / Mahalanobis / baselines / count-matched / distributions / boundary / old-audit comparison
"$PYTHON" 05_report.py           # SHORTCUT.md + manifest.json
