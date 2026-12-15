"""Read-only comparison with the AERO reproduction repository sallysooo/AERO.

The repository code is NOT imported or executed. Its rules are extracted from the
source text with regular expressions, checked against the expected rule text, and
then re-implemented here (`proto_original`, `proto_ver2`) so they can be applied to
our own parsed packets.
"""
import hashlib
import os
import re
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd

AERO_DIR = Path(os.environ.get("AERO_REPO_DIR", Path.home() / "external/AERO"))
AERO_URL = "https://github.com/sallysooo/AERO"
ORIG = Path("Modularization/src/utils/data_utils.py")
VER2 = Path("Modularization/src/utils/data_utils_ver2.py")
LOCAL_SCRIPT = Path.home() / "tow_ids_sparse_exp/scripts/extract_aero_features.py"


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def repo_info():
    if not (AERO_DIR / ORIG).exists():
        return None
    git = lambda *a: subprocess.run(["git", "-C", str(AERO_DIR), *a], capture_output=True, text=True).stdout.strip()
    return dict(url=AERO_URL, path=str(AERO_DIR), commit=git("rev-parse", "HEAD"),
                commit_date=git("log", "-1", "--format=%ad", "--date=iso"),
                dirty=bool(git("status", "--porcelain")),
                authors=sorted(set(git("log", "--format=%an <%ae>").splitlines())),
                files={str(ORIG): _sha(AERO_DIR / ORIG), str(VER2): _sha(AERO_DIR / VER2)})


def extract_original_rules(text):
    """wirelen -> protocol rules, label special case, split args, interval closure."""
    length_map = {}
    for m in re.finditer(r"df\.loc\[df\['wirelen'\]\s*==\s*(\d+),\s*'ProtocolType'\]\s*=\s*'(\w+)'", text):
        length_map[int(m.group(1))] = m.group(2)
    for m in re.finditer(r"df\.loc\[df\['wirelen'\]\.isin\(\[([\d,\s]+)\]\),\s*'ProtocolType'\]\s*=\s*'(\w+)'", text):
        for v in m.group(1).split(","):
            length_map[int(v)] = m.group(2)
    special = re.findall(r"df\.loc\[df\['y_desc'\]\s*==\s*'(\w+)',\s*'ProtocolType'\]\s*=\s*'(\w+)'", text)
    split_args = re.findall(r"\[(dataset_\w+),\s*'(\w+)',\s*([\d.]+),\s*([\d.]+|None),\s*(True|False)\]", text)
    return dict(
        length_map=length_map,
        label_special=special,
        drop_unassigned="df[df['ProtocolType'] != '']" in text,
        split_args=split_args,
        inclusive_query="'{time_start} <= monotime <= {time_end}'" in text,
        last5_rule="time_end = monotime_max - time_end" in text,
        dup_ts_shift_1ms="abstime[duplicated] += pd.Timedelta(milliseconds=1)" in text,
        sorted_by_abstime="df = df.sort_values('abstime')" in text,
        time_base_first_packet="monotime = (abstime - abstime.min())" in text,
    )


def extract_ver2_rules(text):
    return dict(
        ethertype_avtp="if et == 0x22F0" in text,
        ethertype_ptp="if et == 0x88F7" in text,
        ipv4_udp_only="return ip_proto == 17" in text and "if et == 0x0800 and _is_ipv4_udp(frame)" in text,
        unknown_dropped="return ''  # unknown/other" in text,
        vlan_single_tag_at_12="if et == 0x8100 and len(frame) >= 18" in text,
        label_special_if_missed="if ydesc == 'P_I' and proto == ''" in text,
        train_valid_benign_assert="contains abnormal labels" in text,
        no_wirelen_rule="df['wirelen'] ==" not in text,
    )


def extract_local_script_rules(text):
    vl = re.search(r"VALID_LENGTHS\s*=\s*\{([\d,\s]+)\}", text)
    return dict(
        valid_lengths=sorted(int(v) for v in vl.group(1).split(",")) if vl else None,
        udp_60='if wirelen == 60:\n        return "UDP"' in text,
        ptp_68_90='if wirelen in (68, 90):\n        return "PTP"' in text,
        avtp_82_434='if wirelen in (82, 434):\n        return "AVTP"' in text,
        label_special_pi='if attack_type == "P_I":\n                proto = "PTP"' in text,
        inclusive_query="if start <= r[\"time\"] <= end" in text,
        trim_last5="cutoff = current_max - 5.0" in text,
        mentions_third_party="third-party" in text.lower(),
        dup_ts_shift=("Timedelta(milliseconds=1)" in text) or ("+ 0.001" in text),
    )


# ---- re-implementations (from the source text above), applied to our parsed packets ----
def proto_original(df, length_map):
    p = df.wirelen.map(length_map).fillna("").to_numpy(dtype=object)
    p[df.label.to_numpy() == "P_I"] = "PTP"          # label-dependent special treatment
    return p


def proto_ver2(df):
    et = np.where(df.eth_type.to_numpy() == 0x8100, df.inner_type.to_numpy(), df.eth_type.to_numpy())
    p = np.full(len(df), "", dtype=object)
    p[et == 0x22F0] = "AVTP"
    p[et == 0x88F7] = "PTP"
    p[(et == 0x0800) & (df.ip_proto.to_numpy() == 17)] = "UDP"
    p[(df.label.to_numpy() == "P_I") & (p == "")] = "PTP"
    return p


PTP_NAMES = {0: "Sync", 2: "Pdelay_Req", 8: "Follow_Up"}


def classify_table(dumps, length_map):
    rows = []
    for name, df in dumps.items():
        d = df.assign(
            orig=proto_original(df, length_map), ver2=proto_ver2(df),
            kind=np.where(df.group == "gPTP", "gPTP/" + df.ptp_type.map(lambda v: PTP_NAMES.get(v, str(v))), df.group))
        g = d.groupby(["kind", "label", "wirelen", "orig", "ver2"]).size().reset_index(name="packets")
        g.insert(0, "dump", name)
        rows.append(g)
    t = pd.concat(rows)
    t["orig"] = t["orig"].replace("", "(dropped)")
    t["ver2"] = t["ver2"].replace("", "(dropped)")
    return t


# ---- P_I label-dependent rule: code locations (text search only, nothing is executed) ----
# (file, exact substring, role). Line numbers are looked up at run time.
PI_RULE_TRACE = [
    (ORIG, "df.loc[df['y_desc'] == 'P_I', 'ProtocolType'] = 'PTP'", "P_I 특례: 라벨이 P_I인 패킷의 ProtocolType을 PTP로 설정"),
    (VER2, "if ydesc == 'P_I' and proto == '':", "ver2 P_I 특례(조건): 파싱 결과가 ''일 때만"),
    (VER2, "proto = 'PTP'", "ver2 P_I 특례(대입)"),
    (ORIG, "def _load_towids_dataset(cls, path_pcap, usec_unit, path_csv=None, **kwargs):", "특례가 들어 있는 로더"),
    (ORIG, "self.df = df[df['ProtocolType'] != ''].copy()", "ProtocolType이 ''인 패킷 제거(생성자)"),
    (ORIG, "dataset_train = PktDataset.towids_train()", "모듈 import 시 dump1 로드"),
    (ORIG, "dataset_test = PktDataset.towids_test()", "모듈 import 시 dump2 로드"),
    (ORIG, "def do(dataset, purpose, time_start, time_end, trim_last_5sec):", "구간 자르기(ProtocolType 열 유지)"),
    (ORIG, "proto_seq = df['ProtocolType'].map(idx).values", "FG1 전이 행렬 입력"),
    (ORIG, "protos = df['ProtocolType'].map(idx).values", "FG3 시간 통계 입력"),
    (ORIG, "def do_fg2_payload(", "FG2 (ProtocolType 미사용)"),
    (ORIG, "_, dataset_sub = do(*arg)", "process_split: 6개 구간 모두 자름"),
    (ORIG, "T = dataset.do_fg1_transition_matrix()", "process_split: FG1 생성"),
    (ORIG, "S = dataset.do_fg3_statistics()", "process_split: FG3 생성"),
    (ORIG, "splits = {'train': [0, 3], 'valid': [1, 4], 'test': [2, 5]}", "test = args[2](dump1 Test), args[5](dump2 Test)"),
    (Path("Modularization/src/training/step5.2-threshold_determining.py"), "_, _, test_loader = get_processed_dataloader()", "test 특징 사용처"),
    (Path("Modularization/src/training/validate_test.py"), "_, _, test_loader = get_processed_dataloader()", "test 특징 사용처"),
    (Path("Modularization/src/training/validate_test.py"), "# Number of anomalous samples(test_labels : 1) in test set:", "저장소에 기록된 test 이상 창 수"),
    (Path("Modularization/src/evaluation/eval_by_attack.py"), "T = dataset.do_fg1_transition_matrix(window_size=window_size)", "공격별 평가: FG1 직접 생성"),
    (Path("Modularization/src/evaluation/eval_by_attack.py"), "S = dataset.do_fg3_statistics(window_size=window_size)", "공격별 평가: FG3 직접 생성"),
    (Path("Modularization/src/evaluation/eval_by_attack.py"), "for split_idx in range(6):", "공격별 평가: 6개 구간 모두"),
]


def find_trace():
    rows = []
    for rel, needle, role in PI_RULE_TRACE:
        lines = (AERO_DIR / rel).read_text().splitlines()
        hits = [i + 1 for i, l in enumerate(lines) if needle in l]
        for h in hits or [None]:
            rows.append(dict(file=str(rel), line=h, code=lines[h - 1].strip() if h else "(not found)", role=role))
    return pd.DataFrame(rows)


def recorded_test_anomalous_windows():
    txt = (AERO_DIR / "Modularization/src/training/validate_test.py").read_text()
    m = re.search(r"# Number of anomalous samples\(test_labels : 1\) in test set:\s*(\d+)", txt)
    return int(m.group(1)) if m else None
