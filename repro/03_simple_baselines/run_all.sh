#!/usr/bin/env bash
# Step 3: simple rule baselines for the five TOW-IDS attacks.
# Usage: bash repro/03_simple_baselines/run_all.sh
#   TOWIDS_RAW_DIR, BASELINE_OUT_DIR (results/03_simple_baselines), BASELINE_DERIVED_DIR (data/derived/03_simple_baselines),
#   PYTHON (~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_scores.py     # per-packet causal rule scores R1-R7 learned from train Normal
"$PYTHON" 02_evaluate.py   # packet / X-SPUR / AERO units, AUROC/AUPRC, val-Normal thresholds, unions
"$PYTHON" 03_report.py     # BASELINES.md + manifest.json
