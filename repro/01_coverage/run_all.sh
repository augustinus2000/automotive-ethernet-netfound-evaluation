#!/usr/bin/env bash
# Step 1: preprocessing coverage (scope: netFound stage-1 filter only).
# Usage: bash repro/01_coverage/run_all.sh
#   TOWIDS_RAW_DIR        original pcaps + y_*.csv (default ~/tow_ids_sparse_exp/data/raw, read-only)
#   COVERAGE_OUT_DIR      small result files       (default <repo>/results/01_coverage)
#   COVERAGE_DERIVED_DIR  intermediate pcaps / idx (default <repo>/data/derived/01_coverage, not in git)
#   PYTHON                interpreter              (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_run_netfound_filter.py   # run netFound 1_filter, map output to packet_idx (1:1 check)
"$PYTHON" 02_analyze.py               # rule cross-check, coverage, dropped groups, E4 comparison
"$PYTHON" 03_report.py                # COVERAGE.md + manifest.json
