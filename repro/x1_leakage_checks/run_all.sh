#!/bin/bash
# Step X1: data-leakage checks (TOW-IDS step 2, CarDS C2/C3). Read-only on all inputs; CPU only.
# Needs: step 0-2 (TOW-IDS) and C0-C2 (CarDS) derived data and results.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_tow_preboundary.py     # values computed from packets outside a subflow (anchor, IAT reference) by split
"$PYTHON" 02_tow_overlap.py         # split exclusivity, boundary / same-flow subflows, dump1 vs dump2 frames
"$PYTHON" 03_cards_traces.py        # sha256, time ranges, (frame, time) and frame sharing across 76 traces; C2 roles
"$PYTHON" 04_cards_splitter_loss.py # PcapSplitter loss per P1 role (from C2 coverage)
"$PYTHON" 05_manifest.py            # manifest.json
