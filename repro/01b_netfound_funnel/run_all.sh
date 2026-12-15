#!/usr/bin/env bash
# Step 1b: netFound original preprocessing funnel (filter -> split -> extract -> tokenize).
# Usage: bash repro/01b_netfound_funnel/run_all.sh     (requires step 1 outputs: bash repro/01_coverage/run_all.sh)
#   TOWIDS_RAW_DIR      original pcaps + y_*.csv (default ~/tow_ids_sparse_exp/data/raw, read-only)
#   FUNNEL_OUT_DIR      small result files       (default <repo>/results/01b_netfound_funnel)
#   FUNNEL_DERIVED_DIR  intermediate files       (default <repo>/data/derived/01b_netfound_funnel, not in git, recreated each run)
#   PCAPPLUSPLUS_BIN    directory with PcapSplitter (default /usr/local/pcapplusplus/bin)
#   PYTHON              interpreter              (default ~/.conda/envs/netfound/bin/python)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHON="${PYTHON:-$HOME/.conda/envs/netfound/bin/python}"
cd "$HERE"
"$PYTHON" 01_run_stages.py    # run original 2_pcap_splitting.sh, 3_extract_fields.sh, Tokenize.py (default/larger)
"$PYTHON" 02_map_analyze.py   # map every stage to packet_idx, verify, funnel / flow tables
"$PYTHON" 03_report.py        # FUNNEL.md + manifest.json
