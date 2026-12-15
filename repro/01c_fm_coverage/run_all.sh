#!/usr/bin/env bash
# Step 1c: coverage of other foundation-model preprocessing (ET-BERT, YaTC, NetMamba) on TOW-IDS.
# No model is downloaded or run. Needs code-only clones in ~/external/{ET-BERT,YaTC,NetMamba} (read-only).
# Usage: bash repro/01c_fm_coverage/run_all.sh
#   TOWIDS_RAW_DIR, FM_OUT_DIR (results/01c_fm_coverage), FM_DERIVED_DIR (data/derived/01c_fm_coverage, recreated),
#   EXTERNAL_DIR (~/external), PCAPPLUSPLUS_BIN (/usr/local/pcapplusplus/bin), PYTHON (~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_split_map.py          # PcapSplitter -m connection on the original pcaps, 1:1 map to packet_idx
"$PYTHON" 02_code_crosscheck.py    # run YaTC read_MFR_bytes / NetMamba read_5hp_list on every flow pcap (~10 min)
"$PYTHON" 03_coverage_report.py    # coverage rules per model, FM_COVERAGE.md, manifest.json
