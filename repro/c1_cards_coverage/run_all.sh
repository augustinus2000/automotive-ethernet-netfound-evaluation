#!/usr/bin/env bash
# Step C1: foundation-model preprocessing coverage on CarDS Ethernet (netFound run end to end; ET-BERT / YaTC / NetMamba
# public preprocessing functions and rules).
# Usage: bash repro/c1_cards_coverage/run_all.sh        (requires C0: bash repro/c0_cards_dataset/run_all.sh)
#   C1_OUT_DIR        small result files   (default <repo>/results/c1_cards_coverage)
#   C1_DERIVED_DIR    intermediate files   (default <repo>/data/derived/c1_cards_coverage, not in git, recreated each run)
#   C1_NPROC          worker processes     (default 32)
#   PCAPPLUSPLUS_BIN  directory with PcapSplitter (default /usr/local/pcapplusplus/bin)
#   EXTERNAL_DIR      clones of ET-BERT / YaTC / NetMamba (default ~/external, read-only)
#   PYTHON            interpreter          (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_write_inputs.py          # V2/V1 pcap, V0 hard link, input -> obs_idx map, pre-flight resource check
"$PYTHON" 02_netfound_run.py          # original netFound stages 1-4 (V2, V1, V0)
"$PYTHON" 02b_netfound_fixsplit.py    # diagnostic: stage 2 replaced (V2), original stages 3-4
"$PYTHON" 03_netfound_map.py          # map every stage to obs_idx and verify (fails on error)
"$PYTHON" 04_fm_split_crosscheck.py   # 5-tuple split for the other FMs, run YaTC / NetMamba functions per flow
"$PYTHON" 05_analyze.py               # coverage, information loss, front-N, attack flows, TOW-IDS 1b comparison
"$PYTHON" 05b_pcapsplitter_repro.py  # synthetic reproduction of the PcapSplitter re-open failure
"$PYTHON" 06_report.py                # CARDS_COVERAGE.md + manifest.json
