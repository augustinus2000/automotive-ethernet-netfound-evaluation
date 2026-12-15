#!/usr/bin/env bash
# Step C0: CarDS Ethernet dataset check and split definition.
# Usage: bash repro/c0_cards_dataset/run_all.sh
#   CARDS_DIR       CarDS curated download (default: ~/tow_ids_sparse_exp/data/external/cards, read-only)
#   C0_OUT_DIR      results            (default: <repo>/results/c0_cards_dataset)
#   C0_DERIVED_DIR  derived data       (default: <repo>/data/derived/c0_cards_dataset, ~11 GB, not in git)
#   C0_NPROC        worker processes   (default: 16)
#   PYTHON          interpreter        (default: ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_extract.py   # input sha256, extract benign + ethernet traces, CRC check
"$PYTHON" 02_packets.py   # per-trace observation parquet (all 76 traces), off-timeline imputation, Rx/Tx pairing
"$PYTHON" 03_checks.py    # 03_*.csv tables
"$PYTHON" test_c0.py      # scapy / capinfos / probe cross-checks, data premises, split invariants (fails on error)
"$PYTHON" 04_report.py    # CARDS_DATASET.md + manifest.json
