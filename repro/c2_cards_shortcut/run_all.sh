#!/usr/bin/env bash
# Step C2: CarDS - netFound subflow representation vs simple statistics and session shortcuts.
# Usage: bash repro/c2_cards_shortcut/run_all.sh      (requires C0, C1 and C3 outputs; step-2 outputs for the driver check)
#   CUDA_VISIBLE_DEVICES  GPU to use (default 0; exactly one GPU is used)
#   C2_OUT_DIR            small result files       (default <repo>/results/c2_cards_shortcut)
#   C2_DERIVED_DIR        intermediate files       (default <repo>/data/derived/c2_cards_shortcut, not in git, recreated)
#   C2_NPROC              worker processes         (default 32)
#   PCAPPLUSPLUS_BIN      directory with PcapSplitter (default /usr/local/pcapplusplus/bin)
#   PYTHON                interpreter              (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
export CUDA_VISIBLE_DEVICES="${CUDA_VISIBLE_DEVICES:-0}"
cd "$HERE"
"$PYTHON" 01_build_flows.py      # stages 1-3 (fix: C1 splitter / orig: PcapSplitter), mapping to obs_idx, C1 byte comparison
"$PYTHON" 02_build_subflows.py   # pktcap (unchanged tokenizer, re-derived and verified), fixed12, fixed1
"$PYTHON" 03_label.py            # subflow table: features, labels, eval sets, diagnostic columns; coverage, distributions
"$PYTHON" 04_embed.py            # netFound-small masked embeddings (1 GPU), row ids, fixed1 dedup check, driver check
"$PYTHON" 05_score.py            # kNN (k = 10 fixed) / baselines / diagnostics, (a)/(b), count-matched, thresholds
"$PYTHON" 06_input_checks.py     # which excluded information can reach the netFound input (tests)
"$PYTHON" 07_report.py           # CARDS_SHORTCUT.md + manifest.json
