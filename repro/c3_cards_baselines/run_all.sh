#!/usr/bin/env bash
# Step C3: simple rule baselines on CarDS Ethernet (TOW-IDS step 3 applied to CarDS).
# Usage: bash repro/c3_cards_baselines/run_all.sh        (requires C0: bash repro/c0_cards_dataset/run_all.sh)
#   C3_OUT_DIR      small result files (default <repo>/results/c3_cards_baselines)
#   C3_DERIVED_DIR  intermediate files (default <repo>/data/derived/c3_cards_baselines, not in git)
#   C3_NPROC        worker processes   (default 16)
#   CARDS_DIR       CarDS curated zips (read-only, see repro/c0_cards_dataset/cards_common.py)
#   PYTHON          interpreter        (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_fields.py            # TCP flags / window / options, payload hash, RTP header per observation
"$PYTHON" 02_scores.py            # rule scores R1-R10 (+ R9orig) per view, learned from P1 train benign
"$PYTHON" 02b_dev_rtp_check.py    # RTP SSRC / steps on dev traces used by neither P1 nor any eval set (R9 revision)
"$PYTHON" 03_evaluate.py          # packet / X-SPUR window units, (a) (b) other_fp attack_extra, val thresholds, unions
"$PYTHON" 04_diagnostics.py       # session-shortcut diagnostic (excluded items, oracle separability)
"$PYTHON" test_c3.py              # checks -> 05_tests.csv
"$PYTHON" 06_report.py            # CARDS_BASELINES.md + manifest.json
