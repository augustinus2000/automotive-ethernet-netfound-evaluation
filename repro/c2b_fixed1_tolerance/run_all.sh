#!/bin/bash
# Step C2b: cause of the C2 fixed1 dedup tolerance (padding / batch size / bf16). Needs C2 derived data. One GPU.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
export CUDA_VISIBLE_DEVICES="${CUDA_VISIBLE_DEVICES:-0}"
cd "$HERE"
"$PYTHON" 01_tolerance.py      # same 4,096 rows as C2; alone / pair / batch 256, bf16 and fp32
"$PYTHON" 02_report.py         # TOLERANCE.md + manifest.json
