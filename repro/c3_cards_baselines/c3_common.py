"""Shared paths, constants and the feature whitelist for step C3 (CarDS simple rule baselines).

Split and evaluation sets come only from repro/c0_cards_dataset/splits.assign_split_cards / eval_masks.
Rules may read only FEATURE_COLS (+ the C3 header fields from 01_fields.py). Everything in EXCLUDED_COLS
(CARDS_DATASET section 10) is bookkeeping: used for view selection, labels, evaluation or the shortcut diagnostic only.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "repro/c0_cards_dataset"))
import cards_common as C  # noqa: E402
import splits as SP  # noqa: E402

OUT_DIR = Path(os.environ.get("C3_OUT_DIR", REPO / "results/c3_cards_baselines"))
DERIVED_DIR = Path(os.environ.get("C3_DERIVED_DIR", REPO / "data/derived/c3_cards_baselines"))
N_PROC = int(os.environ.get("C3_NPROC", "16"))

VIEWS = ("V2", "V1", "V2_noimp")   # V2 main; V1 Tx-only (sensitivity); V2 without ts_imputed rows (sensitivity)
ALPHAS = (0.001, 0.01)             # target val-benign FPR: 0.1 % (primary threshold), 1 % (supplementary)
RATE_WINDOW_S = 0.1                # R7 / R8: packets in the last 100 ms
EVENT_WINDOW_S = 1.0               # R5 / R6: events in the last 1 s; R9 conflict horizon
XSPUR_WIN = 10                     # X-SPUR style: windows of at most 10 packets inside a flow, stride 1
RTP_MIN_PKTS = 100                 # R9: a UDP stream is "RTP" if in train benign it has >= this many packets,
RTP_MIN_FRAC = 0.99                #     >= this fraction parse as RTP v2, and its dominant SSRC covers >= this fraction
AUROC_GAP_FLAG = 0.05              # report: (a) - (b) AUROC gap at or above this is flagged (fixed before results)

# Columns of the C0 packet parquet that rules may read (header fields of the frame itself; time only as relative time).
FEATURE_COLS = ("obs_idx", "ts_ns", "wirelen", "dst_mac", "src_mac", "n_vlan", "vlan_id", "vlan_pcp", "inner_type",
                "ip_ver", "ip_proto", "ip_ttl", "ip_src", "ip_dst", "sport", "dport", "l4_payload_len", "h_frame")
# C3 fields re-parsed from the frame bytes (01_fields.py)
FIELD_COLS = ("tcp_flags", "tcp_window", "tcp_opts", "pl_hash", "rtp_v2", "rtp_pt", "rtp_seq", "rtp_ts", "rtp_ssrc")
# CARDS_DATASET section 10: never features
EXCLUDED_COLS = ("interface", "direction", "port", "propagation", "origin", "label", "malicious", "iface", "link", "iid",
                 "paired", "partner_idx", "frame_id", "v1", "v2", "rxtx_delay_ns", "ts_imputed", "ts_ns_raw",
                 "trace", "name", "curated_split", "category", "driving", "location", "target", "variant", "activity")
# Bookkeeping read alongside (never passed to rules)
BOOK_COLS = ("malicious", "v1", "v2", "ts_imputed", "iface", "link", "paired", "rxtx_delay_ns", "direction")

RULES = {
    "R1_address_unseen": "number of {src MAC, dst MAC, src IP, dst IP} not seen in train benign (0-4)",
    "R2_endpoint_unseen": "TCP/UDP packet whose two endpoints (IP, proto, port) were both not seen in train benign (1/0)",
    "R3_length_unseen": "(protocol, src port, dst port, frame length) not seen in train benign; a port whose endpoint was "
                        "not seen in train benign is replaced by 'ephemeral'; non-IP: (EtherType, frame length) (1/0)",
    "R4_tcp_flags_unseen": "TCP flag byte not seen in train benign (1/0)",
    "R5_tcp_unanswered": "TCP packets to the same destination IP in the last 1 s whose reverse 4-tuple had not yet appeared "
                         "in the trace (count; TCP packets only)",
    "R6_new_flow_rate": "flow keys (MAC, IP, ports) appearing for the first time in the trace and not seen in train benign, "
                        "in the last 1 s (count, whole trace)",
    "R7_stream_rate": "z-score of packets of the same stream key in the last 100 ms vs train benign "
                      "(per key; unseen key -> its protocol group)",
    "R8_protocol_rate": "z-score of packets of the same protocol group in the last 100 ms vs train benign",
    "R9_rtp_continuity": "in UDP streams identified as RTP in train benign: number of violations (0-5): sequence step not "
                         "seen in train, same (SSRC, seq) within 1 s with a different payload, SSRC different from the "
                         "stream's first SSRC in this trace, RTP timestamp step below the train minimum (backwards), "
                         "packet not parseable as RTP v2",
    "R10_sender_fingerprint": "for a source MAC seen in train benign: hop limit / TTL, TCP window or TCP option-kind sequence "
                              "not seen for that MAC in train benign (1/0; unseen MACs are R1's job)",
}
# Scores evaluated like rules but NOT part of the unions (reported separately).
EXTRA_SCORES = {
    "R9orig_rtp_vs_train": "first R9 definition (replaced): SSRC not seen in train and timestamp step outside the train "
                           "[min, max] instead of the within-trace SSRC / backwards-only components. SSRC is random per "
                           "RTP session (RFC 3550); dev check on curated train CAN-category traces (no eval set) showed a "
                           "different SSRC per capture",
}
TIME_RULES = ("R5_tcp_unanswered", "R6_new_flow_rate", "R7_stream_rate", "R8_protocol_rate", "R9_rtp_continuity",
              "R9orig_rtp_vs_train")


def attack_type(name):
    """Attack type from the trace file name (labels carry no type)."""
    for key, t in (("ReplaceRTP", "RTP_replace"), ("Nmap_sS", "Nmap_sS"), ("Nmap_sA", "Nmap_sA"),
                   ("Nmap_sF", "Nmap_sF"), ("RestAPI_Crash", "RestAPI_crash")):
        if key in name:
            return t
    return "none"


ATTACK_TYPES = ("RTP_replace", "Nmap_sS", "Nmap_sA", "Nmap_sF", "RestAPI_crash")


def catalog():
    """Split catalogue (assign_split_cards) restricted to the traces C3 uses."""
    cat = SP.assign_split_cards(C.catalog())
    use = cat.p1_role.isin(["train", "val", "test"]) | cat.eval_other_fp | cat.eval_attack_extra
    cat = cat[use].reset_index(drop=True)
    cat["attack_type"] = cat.name.map(attack_type)
    return cat


def fields_path(trace):
    return DERIVED_DIR / "fields" / f"{trace}.parquet"


def scores_path(view):
    return DERIVED_DIR / "scores" / f"{view}.parquet"


def h64(b):
    return int.from_bytes(hashlib.blake2b(b, digest_size=8).digest(), "little", signed=True)


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, indent=1, sort_keys=True, default=_np) + "\n")


def _np(o):
    if isinstance(o, np.integer):
        return int(o)
    if isinstance(o, np.floating):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    raise TypeError(type(o))
