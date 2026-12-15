#!/bin/bash
# Step 2b: TOW-IDS netFound input check (addresses / ports) and val-based thresholds on the step-2 embeddings.
# Post-hoc analysis added after the step-2 results. Needs step 2 (data/derived/02_shortcut, results/02_shortcut).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
export CUDA_VISIBLE_DEVICES="${CUDA_VISIBLE_DEVICES:-0}"
cd "$HERE"
"$PYTHON" 01_input_checks.py   # addresses ^ 0x01010101, ports ^ 0x5A5A -> identical model columns; internalIPs membership
"$PYTHON" 02_thresholds.py     # kNN k=10 on step-2 masked embeddings, val Normal thresholds (alpha 0.1 %, 1 %), AUROC check
"$PYTHON" 03_report.py         # THRESHOLD.md + manifest.json
