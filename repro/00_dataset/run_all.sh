#!/usr/bin/env bash
# Re-run the whole TOW-IDS dataset check (step 0) from the original pcaps + labels.
# Usage: bash repro/00_dataset/run_all.sh
#   TOWIDS_RAW_DIR   original pcaps + y_*.csv (default: ~/tow_ids_sparse_exp/data/raw, read-only)
#   AERO_REPO_DIR    clone of https://github.com/sallysooo/AERO (default: ~/external/AERO, read-only)
#   DATASET_OUT_DIR  output directory           (default: <repo>/results/00_dataset)
#   PYTHON           interpreter                (default: ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" run_checks.py
# official split regression test: exits non-zero unless AERO Table II is reproduced (12/12) with keep_length
"$PYTHON" test_splits.py
