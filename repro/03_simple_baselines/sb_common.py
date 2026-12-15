"""Shared settings for step 3 (simple rule baselines on TOW-IDS).

All rules learn their "normal range" from train-split Normal packets only (dump1 + dump2 pooled); thresholds are set on
val-split Normal only; test labels are used for evaluation only. No attack-specific value is hard-coded.
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT_ROOT = HERE.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "repro/00_dataset"))

import common as C      # noqa: E402
import splits as SP     # noqa: E402

OUT_DIR = Path(os.environ.get("BASELINE_OUT_DIR", PROJECT_ROOT / "results/03_simple_baselines"))
DERIVED_DIR = Path(os.environ.get("BASELINE_DERIVED_DIR", PROJECT_ROOT / "data/derived/03_simple_baselines"))
DUMPS = ("dump1", "dump2")
ATTACKS = ("C_D", "C_R", "P_I", "F_I", "M_F")
ALPHAS = (0.001, 0.01)          # target val-Normal FPR: 0.1 % (primary threshold), 1 % (supplementary)
RATE_WINDOW_S = 0.1             # R6 / R7: packets in the last 100 ms
SEQ_WINDOW_S = 1.0              # R3b: same (source, sequenceId) Syncs in the last 1 s
XSPUR_WIN = 10                  # X-SPUR style: windows of at most 10 packets inside a flow, stride 1 (short flow -> one window)
AERO_WIN = 2048                 # AERO style: 2048-packet windows over keep_length packets, stride 1
RULES = {
    "R1_udp_dport_unseen": "UDP destination port not seen in train Normal (1/0)",
    "R2_address_unseen": "number of {src MAC, dst MAC, src IP, dst IP} not seen in train Normal (0-4)",
    "R3a_gptp_sync_interval": "-log10(seconds since the previous gPTP Sync from the same source MAC)",
    "R3b_gptp_seq_repeat": "number of gPTP Syncs with the same (source MAC, sequenceId) in the last 1 s",
    "R4_avtp_pdu_repeat": "number of earlier packets in the capture with an identical AVTP PDU",
    "R5_can_payload_unseen": "(UDP destination port, payload) not seen in train Normal (1/0), for UDP packets whose port was seen in train Normal",
    "R6_protocol_rate": "z-score of packets of the same protocol group in the last 100 ms vs train Normal",
    "R7_stream_rate": "z-score of packets of the same stream key in the last 100 ms vs train Normal (per key; unseen key -> its protocol group)",
}


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str) + "\n")
