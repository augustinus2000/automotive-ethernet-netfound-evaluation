"""TOW-IDS dataset verification (step 0).

Reads the original pcaps + labels (read-only), computes every check directly from
them, writes CSVs to results/00_dataset/ and generates DATASET_CHECK.md.

Verdicts: 일치 / 불일치 / 확인 불가. The rule used for each verdict is written
next to it in the report (column "판정 기준").
"""
import json
import platform
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

import aero_code as A
import common as C
import splits as SP
import test_splits as TS

OUT = C.OUT_DIR
OUT.mkdir(parents=True, exist_ok=True)
VERDICTS = []          # rows of the summary table
SECTIONS = []          # markdown detail sections
THIRD_PARTY_SCRIPT = Path.home() / "tow_ids_sparse_exp/scripts/extract_aero_features.py"
THIRD_PARTY_LENGTHS = set(SP.LENGTH_KEEP)   # wirelen rule of sallysooo/AERO data_utils.py (original); see check_aero_code
# protocol filter variant (user-specified): keep these protocol groups, drop ARP/0x88f5/0x22ea/IPv6/AVTP(untagged)
PROTOCOL_KEEP = set(SP.PROTOCOL_KEEP)
PROVENANCE = json.loads((Path(__file__).resolve().parent / "aero_provenance.json").read_text())

PACKET_FILTERS = ("none", "length", "protocol")


def verdict(item, check, paper, observed, result, rule, source):
    VERDICTS.append(dict(item=item, check=check, paper=paper, observed=observed,
                         verdict=result, rule=rule, source=source))


def save(df, name):
    df.to_csv(OUT / name, index=False)
    return name


def md_table(df, floatfmt="{:.4f}"):
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, (float, np.floating)):
                cells.append(floatfmt.format(v))
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def section(title, body):
    SECTIONS.append(f"### {title}\n\n{body}\n")


def pct(x):
    return f"{100 * x:.2f}%"


# ---------------------------------------------------------------------------
# 0. loading + parser validation
# ---------------------------------------------------------------------------
def scapy_spot_check(dumps, n_per_label=200, seed=0):
    """Compare our struct parser to scapy on a deterministic random sample."""
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Dot1Q, Ether
    from scapy.utils import RawPcapReader

    rows = []
    rng = np.random.default_rng(seed)
    for name, df in dumps.items():
        want = set()
        for lab, g in df.groupby("label"):
            want.update(rng.choice(g["idx"].to_numpy(), size=min(n_per_label, len(g)), replace=False).tolist())
        want.update(range(1, 1001))
        path = C.RAW_DIR / C.REF["dump_files"][name]["pcap"]
        mism = 0
        for i, (raw, meta) in enumerate(RawPcapReader(str(path)), start=1):
            if i not in want:
                continue
            r = df.iloc[i - 1]
            pk = Ether(raw)
            exp = {"eth_type": pk.type, "wirelen": meta.wirelen}
            if pk.haslayer(Dot1Q):
                exp["vlan_id"] = pk[Dot1Q].vlan
                exp["inner_type"] = pk[Dot1Q].type
            else:
                exp["inner_type"] = pk.type
            if pk.haslayer(IP):
                exp["ip_proto"] = pk[IP].proto
                exp["ip_src"] = int.from_bytes(bytes(map(int, pk[IP].src.split("."))), "big")
            if pk.haslayer(UDP):
                exp["dport"] = pk[UDP].dport
                exp["sport"] = pk[UDP].sport
            bad = [k for k, v in exp.items() if int(r[k]) != int(v)]
            mism += bool(bad)
            if bad and len(rows) < 50:
                rows.append(dict(dump=name, idx=i, fields=",".join(bad)))
        rows.append(dict(dump=name, idx="TOTAL", fields=f"checked={len(want)} mismatched={mism}"))
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 1. packet counts vs TOW-IDS Table I
# ---------------------------------------------------------------------------
def check_counts(dumps):
    comp = {}
    for name, df in dumps.items():
        comp[C.REF["dump_files"][name]["split"]] = df["label"].value_counts()
    rows = []
    t1 = C.REF["towids_table1"]
    totals = {s: int(v.sum()) for s, v in comp.items()}
    for cls, ref in t1.items():
        if cls.startswith("_"):
            continue
        lab = ref["label"]
        for split in ("train", "test"):
            other = "test" if split == "train" else "train"
            printed_count, printed_ratio = ref[split]
            n = int(comp[split].get(lab, 0))
            r_same = 100 * n / totals[split]
            r_other = 100 * int(comp[other].get(lab, 0)) / totals[other]
            rows.append(dict(cls=cls, label=lab, split=split, printed_count=printed_count, computed_count=n,
                             printed_ratio=printed_ratio, computed_ratio_same_split=round(r_same, 3),
                             computed_ratio_other_split=round(r_other, 3)))
    t = pd.DataFrame(rows)
    src = save(t, "01_counts_vs_table1.csv")

    def digits(s):
        return re.sub(r"\D", "", s)

    for _, r in t.iterrows():
        d = digits(r.printed_count)
        if int(d) == r.computed_count and re.fullmatch(r"\d{1,3}(,\d{3})*", r.printed_count):
            v, note = "일치", ""
        else:
            # does deleting one digit from the printed number give the computed value?
            one_off = any(int(d[:k] + d[k + 1:]) == r.computed_count for k in range(len(d)))
            v = "불일치"
            note = " (인쇄값에서 숫자 하나를 지우면 계산값과 같음 → 오타로 판단)" if one_off else ""
        verdict("1 패킷 수", f"{r.cls} {r.split} 패킷 수", r.printed_count, f"{r.computed_count:,}{note}", v,
                "정수 값이 정확히 같으면 일치", src)

    tol = 0.05 + 1e-9
    same = (abs(t.printed_ratio - t.computed_ratio_same_split) <= tol)
    other = (abs(t.printed_ratio - t.computed_ratio_other_split) <= tol)
    for split in ("train", "test"):
        m = t.split == split
        verdict("1 패킷 수", f"{split} 비율 열(같은 split 기준)", f"{split} 열 6개",
                f"6개 중 {int(same[m].sum())}개 일치", "일치" if same[m].all() else "불일치",
                "인쇄 비율과 같은 split 계산 비율(소수 첫째 자리 반올림)이 ±0.05%p 이내", src)
    verdict("1 패킷 수", "비율 열 train/test 뒤바뀜 여부", "train↔test 교차 비교",
            f"12개 중 {int(other.sum())}개가 반대 split의 계산 비율과 일치",
            "일치" if other.all() else "불일치",
            "모든 인쇄 비율이 반대 split 계산 비율과 ±0.05%p 이내이면 '뒤바뀜' 가설 일치", src)
    section("1. 패킷 수 (TOW-IDS Table I)", md_table(t, "{:.3f}") +
            f"\n\nsplit 합계(계산): train {totals['train']:,}, test {totals['test']:,}.")


# ---------------------------------------------------------------------------
# 2. protocol composition
# ---------------------------------------------------------------------------
def check_protocols(dumps):
    rows, shares = [], []
    for name, df in dumps.items():
        key = df.assign(
            eth_type=df.eth_type.map(lambda v: f"0x{v:04x}"),
            inner_type=df.inner_type.map(lambda v: f"0x{v:04x}"),
            vlan_id=df.vlan_id, ip_proto=df.ip_proto)
        g = key.groupby(["eth_type", "vlan_id", "inner_type", "ip_proto", "group", "label"]).size().reset_index(name="packets")
        g.insert(0, "dump", name)
        g["share_of_dump"] = g.packets / len(df)
        rows.append(g)
        udp = df.group == "IPv4/UDP"
        can = udp & df.dport.between(60000, 60999)
        for nm, m in [("IPv4/UDP (all labels)", udp), ("CAN-over-UDP dport 60000-60999 (all labels)", can),
                      ("IPv4/UDP (Normal only, / Normal)", udp & (df.label == "Normal"))]:
            denom = (df.label == "Normal").sum() if "Normal only" in nm else len(df)
            shares.append(dict(dump=name, measure=nm, packets=int(m.sum()), denominator=int(denom), share=m.sum() / denom))
        grp = df.groupby("group").size()
        for k, v in grp.items():
            shares.append(dict(dump=name, measure=f"group={k}", packets=int(v), denominator=len(df), share=v / len(df)))
    full = pd.concat(rows)
    src = save(full, "02_protocol_breakdown.csv")
    s = pd.DataFrame(shares)
    src2 = save(s, "02_protocol_shares.csv")
    ref = C.REF["aero_other"]["can_udp_share_percent"]
    for name in dumps:
        v = s[(s.dump == name) & (s.measure == "IPv4/UDP (all labels)")].share.iloc[0]
        verdict("2 프로토콜", f"{name} CAN/UDP 비율", f"약 {ref}% (AERO)", pct(v),
                "일치" if abs(100 * v - ref) <= 2 else "불일치",
                "IPv4/UDP 패킷 / 전체 패킷이 기준값 ±2%p 이내", src2)
    allv = s[s.measure == "IPv4/UDP (all labels)"]
    comb = allv.packets.sum() / allv.denominator.sum()
    verdict("2 프로토콜", "dump1+dump2 합산 CAN/UDP 비율", f"약 {ref}% (AERO)", pct(comb),
            "일치" if abs(100 * comb - ref) <= 2 else "불일치", "합산 기준, ±2%p 이내", src2)
    section("2. 프로토콜 구성", md_table(s, "{:.4f}") +
            f"\n\n전체 조합(EtherType × VLAN ID × inner type × IP proto × label)은 `{src}`.")


# ---------------------------------------------------------------------------
# 3. packet sizes
# ---------------------------------------------------------------------------
def check_sizes(dumps):
    rows = []
    for name, df in dumps.items():
        d = df.assign(ptp_type=df.ptp_type.where(df.group == "gPTP", -1))
        g = d.groupby(["group", "ptp_type", "label", "wirelen"]).size().reset_index(name="packets")
        g.insert(0, "dump", name)
        rows.append(g)
    t = pd.concat(rows)
    src = save(t, "03_size_distribution.csv")
    capeq = {n: float((df.caplen == df.wirelen).mean()) for n, df in dumps.items()}
    sz = C.REF["towids_packet_sizes"]
    defs = {
        "AVTP": lambda df: df.group == "VLAN/AVTP",
        "gPTP": lambda df: df.group == "gPTP",
        "CAN_UDP": lambda df: (df.group == "IPv4/UDP") & df.dport.between(60000, 60999),
    }
    for k, f in defs.items():
        lo, hi = sz[k]
        for name, df in dumps.items():
            m = f(df)
            w = df.wirelen[m]
            ok = w.between(lo, hi).mean()
            vc = w.value_counts().head(4).to_dict()
            verdict("3 패킷 크기", f"{name} {k} 길이", f"{lo}" if lo == hi else f"{lo}–{hi}",
                    f"{pct(ok)} 범위 내, 상위 길이 {vc}", "일치" if ok >= 0.99 else "불일치",
                    "해당 그룹 패킷의 ≥99%가 기준 길이(wire length, FCS 제외) 범위", src)
    untag = {n: int((df.group == "AVTP(untagged)").sum()) for n, df in dumps.items()}
    section("3. 패킷 크기", f"caplen == wirelen 비율: {capeq} (잘린 패킷 없음 여부).\n\n"
            f"VLAN 없는 0x22f0 프레임 수(크기 기준에서 제외, 상세는 CSV): {untag}.\n\n"
            f"그룹·PTP 메시지·라벨별 길이 분포는 `{src}`.")


# ---------------------------------------------------------------------------
# 4. attack characteristics
# ---------------------------------------------------------------------------
def tvd(a, b):
    pa, pb = a.value_counts(normalize=True), b.value_counts(normalize=True)
    idx = pa.index.union(pb.index)
    return 0.5 * float((pa.reindex(idx, fill_value=0) - pb.reindex(idx, fill_value=0)).abs().sum())


def check_fi(dumps):
    rows = []
    for name, df in dumps.items():
        a = df[df.group == "VLAN/AVTP"].copy()
        a["seq_step"] = np.r_[-1, np.diff(a.avtp_seq.to_numpy()) % 256]
        a["iat_us"] = np.r_[np.nan, np.diff(a.ts_ns.to_numpy()) / 1e3]
        normal_hash = set(a.avtp_hash[a.label == "Normal"])
        for lab in ("Normal", "F_I"):
            s = a[a.label == lab]
            rows.append(dict(
                dump=name, label=lab, frames=len(s),
                ts1_sync_0x47=(s.ts1_sync == 0x47).mean(), ts2_sync_0x47=(s.ts2_sync == 0x47).mean(),
                ts1_bytes_47_40=((s.ts1_sync == 0x47) & (s.ts1_b1 == 0x40)).mean(),
                ts2_bytes_47_40=((s.ts2_sync == 0x47) & (s.ts2_b1 == 0x40)).mean(),
                ts1_pusi=(s.ts1_pusi == 1).mean(), ts1_pid_65=(s.ts1_pid == 65).mean(),
                ts1_afc_3=(s.ts1_afc == 3).mean(),
                unique_pdu_ratio=s.avtp_hash.nunique() / max(len(s), 1),
                pdu_identical_to_normal=s.avtp_hash.isin(normal_hash).mean() if lab != "Normal" else np.nan,
                seq_step_1=(s.seq_step == 1).mean(), iat_us_median=s.iat_us.median(),
                n_src_mac=s.src_mac.nunique(), n_stream_id=s.avtp_stream.nunique(),
                sdl_392=(s.avtp_sdl == 392).mean(),
            ))
        n, f = a[a.label == "Normal"], a[a.label == "F_I"]
        for c in ("ts1_b1", "ts1_pid", "ts1_afc", "ts1_cc", "ts2_b1", "ts2_pid", "seq_step"):
            rows.append(dict(dump=name, label=f"TVD(Normal,F_I) {c}", frames=np.nan, **{"tvd": tvd(n[c], f[c])}))
    t = pd.DataFrame(rows)
    src = save(t, "04_fi_vs_normal_avtp.csv")
    main = t[t.label.isin(["Normal", "F_I"])]
    for name in dumps:
        fi = main[(main.dump == name) & (main.label == "F_I")].iloc[0]
        no = main[(main.dump == name) & (main.label == "Normal")].iloc[0]
        has = min(fi.ts1_sync_0x47, fi.ts2_sync_0x47)
        verdict("4 공격 특성", f"{name} F_I: AVTP 페이로드에 MPEG-TS 헤더",
                "MPEG-TS 헤더(0x47 0x40) 존재",
                f"F_I sync 0x47 {pct(has)}, '47 40' {pct(fi.ts1_bytes_47_40)} / 정상 AVTP sync {pct(min(no.ts1_sync_0x47, no.ts2_sync_0x47))}, '47 40' {pct(no.ts1_bytes_47_40)}",
                "일치" if has >= 0.99 else "불일치",
                "F_I 프레임 ≥99%의 두 TS 위치에 0x47 존재 (정상과의 차이는 별도 행)", src)
        verdict("4 공격 특성", f"{name} F_I vs 정상 AVTP 분포 차이",
                "(논문 비교값 없음)",
                f"고유 PDU 비율 F_I {fi.unique_pdu_ratio:.4f} vs 정상 {no.unique_pdu_ratio:.4f}; 정상과 동일 PDU {pct(fi.pdu_identical_to_normal)}; "
                f"PUSI {pct(fi.ts1_pusi)} vs {pct(no.ts1_pusi)}; seq 연속 {pct(fi.seq_step_1)} vs {pct(no.seq_step_1)}; IAT 중앙값 {fi.iat_us_median:.0f}us vs {no.iat_us_median:.0f}us",
                "확인 불가", "관찰 항목. 헤더 위치·스트림 ID·MAC 등 정적 필드는 같고 위 분포가 다름", src)
    section("4-1. F_I vs 정상 AVTP", md_table(t, "{:.4f}") +
            "\n\nTS 위치: AVTP 헤더 24B + CIP 8B + SPH 4B 뒤(오프셋 36)와 그다음 source packet(오프셋 228). "
            "'47 40'은 sync byte 0x47 다음 바이트가 0x40(PUSI=1, PID 상위 비트 0)인 경우.")


def check_mf(dumps):
    rows = []
    normal_sets = {c: set().union(*[set(df.loc[df.label == "Normal", c]) for df in dumps.values()])
                   for c in ("src_mac", "dst_mac", "ip_src", "ip_dst")}
    for name, df in dumps.items():
        m = df[df.label == "M_F"]
        for c in ("src_mac", "dst_mac", "ip_src", "ip_dst"):
            vals = m[c].to_numpy()
            nbytes = 6 if "mac" in c else 4
            u = np.unique(vals)
            b = np.array([[(int(v) >> (8 * k)) & 0xFF for k in range(nbytes - 1, -1, -1)] for v in u], dtype=np.uint8)
            rows.append(dict(dump=name, field=c, packets=len(m), unique=len(u), unique_ratio=len(u) / len(m),
                             in_normal_any_dump=float(np.isin(vals, list(normal_sets[c])).mean()),
                             bit_mean=float(np.unpackbits(b, axis=1).mean()),
                             multicast_bit=float(((u >> 40) & 1).mean()) if "mac" in c else np.nan,
                             max_repeats=int(m[c].value_counts().max())))
        rows.append(dict(dump=name, field="(src_mac,dst_mac,ip_src,ip_dst) tuples", packets=len(m),
                         unique=m.groupby(["src_mac", "dst_mac", "ip_src", "ip_dst"]).ngroups))
    t = pd.DataFrame(rows)
    src = save(t, "04_mf_addresses.csv")
    for name in dumps:
        s = t[(t.dump == name) & t.field.isin(["src_mac", "dst_mac", "ip_src", "ip_dst"])]
        verdict("4 공격 특성", f"{name} M_F: 주소가 정상 트래픽에 없음", "정상에 없는 주소",
                f"정상(두 dump)에 존재 비율 최대 {pct(s.in_normal_any_dump.max())}",
                "일치" if s.in_normal_any_dump.max() <= 0.001 else "불일치", "4개 필드 모두 ≤0.1%", src)
        rnd = s.bit_mean.between(0.45, 0.55).all()
        verdict("4 공격 특성", f"{name} M_F: MAC/IP 무작위", "무작위 MAC/IP",
                f"비트 평균 {s.bit_mean.round(3).tolist()}, 고유 주소 {s.unique.tolist()}개, 주소당 최대 {s.max_repeats.max()}회 반복",
                "일치" if rnd else "불일치",
                "고유 주소의 비트 평균이 0.45–0.55 (반복 사용은 별도 기록)", src)
    section("4-2. M_F 주소", md_table(t, "{:.4f}"))


def check_cd_cr(dumps):
    rows = []
    normal_pairs = set()
    normal_payloads = set()
    for df in dumps.values():
        u = df[(df.group == "IPv4/UDP") & (df.label == "Normal")]
        normal_pairs |= set(zip(u.dport, u.pl_hash))
        normal_payloads |= set(u.pl_hash)
    for name, df in dumps.items():
        u = df[df.group == "IPv4/UDP"]
        nu = u[u.label == "Normal"]
        can_ports = sorted(p for p in nu.dport.unique() if 60000 <= p <= 60999)
        own_pairs = set(zip(nu.dport, nu.pl_hash))
        for lab in ("Normal", "C_D", "C_R"):
            s = u[u.label == lab]
            pairs = list(zip(s.dport, s.pl_hash))
            rows.append(dict(
                dump=name, label=lab, packets=len(s), dports=",".join(map(str, sorted(s.dport.unique())[:40])),
                n_dports=s.dport.nunique(), dports_subset_of_normal=set(s.dport) <= set(nu.dport),
                min_dport=int(s.dport.min()), normal_can_port_min=can_ports[0], normal_can_port_max=can_ports[-1],
                n_src_mac=s.src_mac.nunique(), n_src_ip=s.ip_src.nunique(), n_sport=s.sport.nunique(),
                unique_payloads=s.pl_hash.nunique(),
                port_payload_seen_in_normal_same_dump=np.mean([p in own_pairs for p in pairs]) if lab != "Normal" else np.nan,
                port_payload_seen_in_normal_any_dump=np.mean([p in normal_pairs for p in pairs]) if lab != "Normal" else np.nan,
                payload_seen_in_normal_any_port=s.pl_hash.isin(normal_payloads).mean() if lab != "Normal" else np.nan,
                dlc_values=str(s.pl_b0.value_counts().head(4).to_dict()),
                top_data=str({hex(k & (2**64 - 1)): v for k, v in s.pl_data.value_counts().head(2).items()}),
            ))
    t = pd.DataFrame(rows)
    src = save(t, "04_cd_cr_udp.csv")
    for name in dumps:
        cd = t[(t.dump == name) & (t.label == "C_D")].iloc[0]
        cr = t[(t.dump == name) & (t.label == "C_R")].iloc[0]
        lowest = cd.min_dport < cd.normal_can_port_min and not cd.dports_subset_of_normal
        verdict("4 공격 특성", f"{name} C_D: 최고 우선순위 ID, 정상과 다른 포트", "최고 우선순위 arbitration ID",
                f"C_D 포트 {cd.dports} / 정상 CAN 포트 {cd.normal_can_port_min}–{cd.normal_can_port_max}; data {cd.top_data}",
                "일치" if lowest else "불일치",
                "C_D 포트가 정상 CAN 포트 최솟값보다 작고 정상 집합에 없음 (포트=ID, 낮을수록 우선이라는 가정)", src)
        verdict("4 공격 특성", f"{name} C_D: 포트 = CAN arbitration ID 대응", "포트 = arbitration ID",
                "payload(9B)는 DLC 1B + data 8B로 ID 필드가 없음", "확인 불가",
                "pcap만으로는 포트↔ID 매핑을 검증할 수 없음", src)
        verdict("4 공격 특성", f"{name} C_R: ID(포트)가 정상과 같음", "정상과 같은 ID",
                f"C_R 포트 {cr.n_dports}개, 정상 포트의 부분집합={cr.dports_subset_of_normal}",
                "일치" if cr.dports_subset_of_normal else "불일치", "C_R 포트 집합 ⊆ 같은 dump의 정상 포트 집합", src)
        diff = 1 - cr.port_payload_seen_in_normal_any_dump
        verdict("4 공격 특성", f"{name} C_R: 데이터만 다름", "데이터가 정상과 다름",
                f"(포트, payload)가 정상(두 dump)에 없는 비율 {pct(diff)}; payload가 어느 포트의 정상에도 없는 비율 {pct(1 - cr.payload_seen_in_normal_any_port)}",
                "일치" if diff >= 0.99 else "불일치",
                "C_R (포트, payload) 쌍의 ≥99%가 정상에 없음 (재전송이면 같은 쌍이 나와야 함)", src)
    section("4-3. C_D / C_R (CAN-over-UDP)", md_table(t, "{:.4f}"))


def check_pi(dumps):
    rows = []
    names = {0: "Sync", 1: "Delay_Req", 2: "Pdelay_Req", 3: "Pdelay_Resp", 8: "Follow_Up", 10: "Pdelay_Resp_FU", 11: "Announce", 12: "Signaling"}
    for name, df in dumps.items():
        p = df[df.group == "gPTP"].copy()
        p["msg"] = p.ptp_type.map(lambda v: names.get(v, str(v)))
        fu = p[p.msg == "Follow_Up"]
        fu_keys = set(zip(fu.ptp_seq, fu.src_mac))
        for lab in ("Normal", "P_I"):
            s = p[p.label == lab]
            sync = s[s.msg == "Sync"]
            st = np.sort(sync.ts_ns.to_numpy())
            rows.append(dict(
                dump=name, label=lab, packets=len(s), msg_types=str(s.msg.value_counts().to_dict()),
                src_macs=",".join(sorted({C.mac_str(v) for v in s.src_mac.unique()})),
                dst_macs=",".join(sorted({C.mac_str(v) for v in s.dst_mac.unique()})),
                n_clock_id=s.ptp_clock.nunique(), sync_n=len(sync), sync_unique_seq=sync.ptp_seq.nunique(),
                sync_seq_top=str(sync.ptp_seq.value_counts().head(2).to_dict()),
                sync_flags=str(sync.ptp_flags.value_counts().head(2).to_dict()),
                sync_with_followup_same_seq=np.mean([(q, m) in fu_keys for q, m in zip(sync.ptp_seq, sync.src_mac)]) if len(sync) else np.nan,
                sync_interval_ms_median=float(np.median(np.diff(st)) / 1e6) if len(st) > 1 else np.nan,
                sync_logint=str(sync.ptp_logint.value_counts().head(2).to_dict()),
            ))
        # normal sync rate inside vs outside the P_I window
        pi = p[p.label == "P_I"]
        if len(pi):
            lo, hi = pi.t_rel.min(), pi.t_rel.max()
            ns = p[(p.label == "Normal") & (p.msg == "Sync")]
            inside = ns[(ns.t_rel >= lo) & (ns.t_rel <= hi)]
            rows.append(dict(dump=name, label="Normal Sync inside P_I window", packets=len(inside),
                             sync_interval_ms_median=float(np.median(np.diff(inside.ts_ns.to_numpy())) / 1e6) if len(inside) > 1 else np.nan))
    t = pd.DataFrame(rows)
    src = save(t, "04_pi_gptp.csv")
    for name in dumps:
        pi = t[(t.dump == name) & (t.label == "P_I")].iloc[0]
        no = t[(t.dump == name) & (t.label == "Normal")].iloc[0]
        verdict("4 공격 특성", f"{name} P_I: gPTP 메시지 유형·Sync/Follow-Up 패턴", "(논문 비교값 없음)",
                f"P_I {pi.msg_types}, Sync seq 고유값 {pi.sync_unique_seq}개, Follow_Up 동반 {pct(pi.sync_with_followup_same_seq)}, Sync 간격 중앙값 {pi.sync_interval_ms_median:.3f}ms / "
                f"정상 {no.msg_types}, Follow_Up 동반 {pct(no.sync_with_followup_same_seq)}, Sync 간격 {no.sync_interval_ms_median:.1f}ms; 송신 MAC P_I {pi.src_macs} / 정상 {no.src_macs}",
                "확인 불가", "관찰 항목(논문 수치 없음)", src)
    section("4-4. P_I (gPTP)", md_table(t, "{:.4f}"))


# ---------------------------------------------------------------------------
# 5. temporal structure
# ---------------------------------------------------------------------------
def check_time(dumps, gap_s=1.0):
    seg_rows, pps_rows, info = [], [], []
    for name, df in dumps.items():
        dur = df.t_rel.iloc[-1]
        info.append(dict(dump=name, first_ts=df.ts_ns.iloc[0] / 1e9, last_ts=df.ts_ns.iloc[-1] / 1e9, duration_s=dur,
                         packets=len(df), mean_pps=len(df) / dur,
                         ts_monotonic=bool((np.diff(df.ts_ns.to_numpy()) >= 0).all())))
        for lab in C.ATTACKS:
            t = df.t_rel[df.label == lab].to_numpy()
            if not len(t):
                continue
            cut = np.where(np.diff(t) > gap_s)[0]
            starts = np.r_[0, cut + 1]
            ends = np.r_[cut, len(t) - 1]
            for k, (a, b) in enumerate(zip(starts, ends)):
                seg_rows.append(dict(dump=name, attack=lab, segment=k + 1, start_s=t[a], end_s=t[b],
                                     length_s=t[b] - t[a], packets=b - a + 1))
        sec = np.floor(df.t_rel.to_numpy()).astype(int)
        full = sec < int(np.floor(dur))
        g = pd.DataFrame({"sec": sec[full], "label": df.label.to_numpy()[full], "group": df.group.to_numpy()[full]})
        per = g.groupby("sec").agg(total=("label", "size"), attack=("label", lambda s: (s != "Normal").sum()),
                                   normal=("label", lambda s: (s == "Normal").sum()))
        per_udp = g[(g.label == "Normal") & (g.group == "IPv4/UDP")].groupby("sec").size()
        per["normal_udp"] = per_udp.reindex(per.index, fill_value=0)
        clean = per[per.attack == 0]
        for col in ("normal", "normal_udp", "total"):
            pps_rows.append(dict(dump=name, measure=f"{col} pkt/s (attack-free full seconds)", seconds=len(clean),
                                 median=clean[col].median(), mean=clean[col].mean(), p5=clean[col].quantile(.05),
                                 p95=clean[col].quantile(.95)))
    segs, pps, inf = pd.DataFrame(seg_rows), pd.DataFrame(pps_rows), pd.DataFrame(info)
    src_s, src_p, src_i = save(segs, "05_attack_segments.csv"), save(pps, "05_pps.csv"), save(inf, "05_capture_info.csv")
    ref = C.REF["aero_other"]
    for name in dumps:
        v = pps[(pps.dump == name) & pps.measure.str.startswith("normal pkt/s")].iloc[0]
        verdict("5 시간 구조", f"{name} 정상 초당 패킷 수", f"약 {ref['normal_ecu_pps']} pkt/s (AERO Fig.3)",
                f"공격 없는 1초 구간 {v.seconds}개의 중앙값 {v['median']:.0f} (평균 {v['mean']:.0f})",
                "일치" if abs(v["median"] - ref["normal_ecu_pps"]) <= 0.1 * ref["normal_ecu_pps"] else "불일치",
                "정상 패킷 전체 기준 중앙값이 ±10% 이내 (정상 UDP만의 값은 CSV)", src_p)
        s = segs[segs.dump == name]
        order = s.groupby("attack").start_s.min().sort_values().index.tolist()
        verdict("5 시간 구조", f"{name} 공격 순서", " → ".join(ref["attack_order"]), " → ".join(order),
                "일치" if order == ref["attack_order"] else "불일치", "공격 유형별 첫 패킷 시각 순서", src_s)
        i = inf[inf.dump == name].iloc[0]
        verdict("5 시간 구조", f"{name} pcap 길이", "(논문 수치 없음)",
                f"{i.duration_s:.3f}s, 평균 {i.mean_pps:.0f} pkt/s, timestamp 단조 증가={i.ts_monotonic}",
                "확인 불가", "관찰 항목", src_i)
    section("5. 시간 구조", "capture 정보\n\n" + md_table(inf, "{:.6f}") + "\n\n공격 구간(간격 > "
            f"{gap_s}s이면 구간 분리, 시각은 pcap 첫 패킷 기준 초)\n\n" + md_table(segs, "{:.3f}") +
            "\n\n초당 패킷 수\n\n" + md_table(pps, "{:.1f}"))


# ---------------------------------------------------------------------------
# 6. AERO Table II split
# ---------------------------------------------------------------------------
def filter_mask(df, packet_filter):
    if packet_filter == "length":
        return df.wirelen.isin(THIRD_PARTY_LENGTHS).to_numpy()
    if packet_filter == "protocol":
        return df.group.isin(PROTOCOL_KEEP).to_numpy()
    return np.ones(len(df), dtype=bool)


def count_interval(t, lab, keep, a, b, closure):
    if closure == "[a,b)":
        m = (t >= a) & (t < b)
    elif closure == "(a,b]":
        m = (t > a) & (t <= b)
    else:
        m = (t >= a) & (t <= b)
    m &= keep
    return int((m & (lab == "Normal")).sum()), int((m & (lab != "Normal")).sum())


def check_aero(dumps):
    rows = []
    # end_mode: "printed" uses the printed end; "last_minus_5s" replaces the printed test end with the
    # exact (last packet time - 5 s) of the same time base (the printed value rounded to 0.01 s).
    variants = [(base, cl, lf, em) for base in ("first_packet", "first_packet_floor_sec")
                for cl in ("[a,b)", "(a,b]", "[a,b]") for lf in PACKET_FILTERS for em in ("printed", "last_minus_5s")]
    for r in C.REF["aero_table2"]:
        df = dumps[r["dump"]]
        lab = df.label.to_numpy()
        keeps = {f: filter_mask(df, f) for f in PACKET_FILTERS}
        for base, cl, lf, em in variants:
            t0 = df.ts_ns.iloc[0] / 1e9
            if base == "first_packet_floor_sec":
                t0 = np.floor(t0)
            t = df.ts_ns.to_numpy() / 1e9 - t0
            end = r["end"]
            if em == "last_minus_5s":
                if r["split"] != "test":
                    continue
                end = t[-1] - 5.0
            b_, i_ = count_interval(t, lab, keeps[lf], r["start"], end, cl)
            rows.append(dict(dump=r["dump"], split=r["split"], start=r["start"], end=r["end"], time_base=base,
                             closure=cl, packet_filter=lf, end_mode=em, end_used=round(end, 6),
                             benign=b_, intrusion=i_, paper_benign=r["benign"],
                             paper_intrusion=r["intrusion"], d_benign=b_ - r["benign"], d_intrusion=i_ - r["intrusion"]))
    t = pd.DataFrame(rows)
    src = save(t, "06_aero_split_variants.csv")
    prim = t[(t.time_base == "first_packet") & (t.closure == "[a,b)") & (t.packet_filter == "none") & (t.end_mode == "printed")]
    for _, r in prim.iterrows():
        for col in ("benign", "intrusion"):
            ok = r[col] == r[f"paper_{col}"]
            vm = t[(t.dump == r.dump) & (t.split == r.split) & (t[col] == t[f"paper_{col}"])]
            alt = "" if ok else (f"; 정확히 맞는 변형: {len(vm)}개" + (f" (예: {vm.iloc[0].time_base}, {vm.iloc[0].closure}, 필터={vm.iloc[0].packet_filter}, 끝={vm.iloc[0].end_mode})" if len(vm) else ""))
            verdict("6 AERO 분할", f"{r.dump} {r.split} {r.start:.2f}–{r.end:.2f}s {col}", f"{r[f'paper_{col}']:,}",
                    f"{r[col]:,} (차이 {r[col] - r[f'paper_{col}']:+,}){alt}", "일치" if ok else "불일치",
                    "기본 정의: 첫 패킷 기준 상대시각, [a,b), 길이 필터 없음", src)
    # time base evidence: test end == duration - 5 s ?
    for name, df in dumps.items():
        end = [r["end"] for r in C.REF["aero_table2"] if r["dump"] == name and r["split"] == "test"][0]
        dur = df.t_rel.iloc[-1]
        verdict("6 AERO 분할", f"{name} 시간 기준 = pcap 첫 패킷", f"test 끝 {end:.2f}s",
                f"첫 패킷 기준 pcap 길이 {dur:.3f}s, 길이−5s = {dur - 5:.3f}s",
                "일치" if abs(dur - 5 - end) < 0.01 else "불일치",
                "test 끝값이 (첫 패킷 기준 마지막 패킷 시각 − 5s)와 0.01s 이내이면 첫 패킷 기준·마지막 5초 제외로 판단", "05_capture_info.csv")
    # dump2 gap between validation end and test start
    df = dumps["dump2"]
    tt = df.t_rel.to_numpy()
    gap = df[(tt >= 91.88) & (tt < 91.89)]
    gap_tbl = gap.assign(t_rel=gap.t_rel.round(6))[["idx", "t_rel", "label", "group", "wirelen"]]
    save(gap_tbl, "06_dump2_gap_91.88_91.89.csv")
    verdict("6 AERO 분할", "dump2 검증 끝(91.88)–테스트 시작(91.89) 공백", "구간 사이 0.01s",
            f"91.88 ≤ t < 91.89 패킷 {len(gap)}개 (라벨 {gap.label.value_counts().to_dict()})",
            "확인 불가", "논문에 이 구간 처리 기술 없음. 개수만 보고", "06_dump2_gap_91.88_91.89.csv")
    # third-party script values (comparison only)
    tp_rows = []
    if THIRD_PARTY_SCRIPT.exists():
        txt = THIRD_PARTY_SCRIPT.read_text()
        vals = list(zip(map(int, re.findall(r'"paper_benign":\s*(\d+)', txt)), map(int, re.findall(r'"paper_attack":\s*(\d+)', txt))))
        for r, v in zip(C.REF["aero_table2"], vals):
            tp_rows.append(dict(dump=r["dump"], split=r["split"], script_benign=v[0], script_attack=v[1],
                                paper_benign=r["benign"], paper_intrusion=r["intrusion"],
                                same=(v[0] == r["benign"] and v[1] == r["intrusion"])))
    tp = pd.DataFrame(tp_rows)
    save(tp, "06_third_party_script_values.csv")
    if len(tp):
        verdict("6 AERO 분할", "extract_aero_features.py 값 = AERO Table II", "Table II 12개 값",
                f"{int(tp.same.sum())}/{len(tp)}행 동일", "일치" if tp.same.all() else "불일치",
                "스크립트의 paper_benign/paper_attack이 Table II와 같은지 (같으면 논문에서 옮긴 값으로 보고 계산 근거로 쓰지 않음)",
                "06_third_party_script_values.csv")
    # total error per variant over all 6 intervals; for end_mode=last_minus_5s the train/val rows come
    # from the printed boundaries (they have no "last packet" end).
    e = t.assign(err=(t.d_benign.abs() + t.d_intrusion.abs()))
    combos = []
    for (base, cl, lf), g in e.groupby(["time_base", "closure", "packet_filter"]):
        for em in ("printed", "last_minus_5s"):
            tv = g[(g.split != "test") & (g.end_mode == "printed")]
            ts = g[(g.split == "test") & (g.end_mode == em)]
            combos.append(dict(time_base=base, closure=cl, packet_filter=lf, end_mode=em,
                               err=int(tv.err.sum() + ts.err.sum()), cells_exact=int(((tv.d_benign == 0).sum() + (tv.d_intrusion == 0).sum() + (ts.d_benign == 0).sum() + (ts.d_intrusion == 0).sum()))))
    best = pd.DataFrame(combos).sort_values(["err", "time_base", "closure"])
    save(best, "06_aero_variant_total_error.csv")
    b0 = best.iloc[0]
    verdict("6 AERO 분할", "Table II 12개 값을 모두 재현하는 집계 정의", "Table II 전체",
            f"최소 오차 변형: 시간기준={b0.time_base}, 경계={b0.closure}, 필터={b0.packet_filter}, test 끝={b0.end_mode} → 총 절대오차 {b0.err}, 정확히 맞은 칸 {b0.cells_exact}/12",
            "일치" if b0.err == 0 else "불일치",
            "변형 중 하나라도 12칸이 모두 같으면 일치. 길이 필터의 출처는 sallysooo/AERO data_utils.py(original)의 wirelen 규칙(7절). 이 저장소는 AERO 1저자 지도로 작성된 PyTorch 재현 코드(7절 출처)", "06_aero_variant_total_error.csv")
    # per-filter: does (first packet, [a,b), test end = last-5s) reproduce all 12 cells?
    filt_rows = []
    for lf in PACKET_FILTERS:
        g = e[(e.time_base == "first_packet") & (e.closure == "[a,b)") & (e.packet_filter == lf)
              & (((e.split != "test") & (e.end_mode == "printed")) | ((e.split == "test") & (e.end_mode == "last_minus_5s")))]
        exact = int((g.d_benign == 0).sum() + (g.d_intrusion == 0).sum())
        filt_rows.append(dict(packet_filter=lf, cells_exact=exact, total_abs_err=int(g.err.sum()),
                              d_benign=",".join(f"{x:+d}" for x in g.d_benign), d_intrusion=",".join(f"{x:+d}" for x in g.d_intrusion)))
        if lf != "none":
            verdict("6 AERO 분할", f"{lf} 필터로 Table II 12칸 재현", "Table II 전체",
                    f"정확히 맞은 칸 {exact}/12, 총 절대오차 {int(g.err.sum())} (benign 차이 {filt_rows[-1]['d_benign']}; intrusion 차이 {filt_rows[-1]['d_intrusion']})",
                    "일치" if exact == 12 else "불일치",
                    "첫 패킷 기준, [a,b), test 끝 = 마지막 패킷−5s, 해당 필터 적용 시 12칸 모두 같으면 일치", "06_aero_split_variants.csv")
    filt = pd.DataFrame(filt_rows)
    save(filt, "06_aero_filter_summary.csv")
    # do the two filters select the same packets?
    cmp_rows = []
    for name, df in dumps.items():
        lm, pm = filter_mask(df, "length"), filter_mask(df, "protocol")
        for which, m in (("length_only", lm & ~pm), ("protocol_only", pm & ~lm)):
            g = df[m].groupby(["group", "wirelen", "label"]).size().reset_index(name="packets")
            g.insert(0, "selected_by", which)
            g.insert(0, "dump", name)
            cmp_rows.append(g)
        verdict("6 AERO 분할", f"{name} 길이 필터와 프로토콜 필터가 같은 패킷 집합을 고름", "동일 집합",
                f"길이 필터에만 포함 {int((lm & ~pm).sum()):,}개, 프로토콜 필터에만 포함 {int((pm & ~lm).sum()):,}개",
                "일치" if not (lm ^ pm).any() else "불일치", "두 필터의 선택 결과가 패킷 단위로 완전히 같으면 일치",
                "06_filter_set_difference.csv")
    diff = pd.concat(cmp_rows)
    save(diff, "06_filter_set_difference.csv")
    section("6. AERO Table II 분할", "기본 정의 결과\n\n" + md_table(prim.drop(columns=["time_base", "closure", "packet_filter", "end_mode"]), "{:.2f}") +
            "\n\n변형별 총 절대오차(6구간 × benign/intrusion 합)\n\n" + md_table(best, "{:.0f}") +
            f"\n\n변형: 시간 기준(첫 패킷 / 첫 패킷 초 단위 내림) × 경계(`[a,b)`, `(a,b]`, `[a,b]`) × 패킷 필터(none / length: sallysooo/AERO data_utils.py(original)의 wirelen 규칙 {sorted(THIRD_PARTY_LENGTHS)} / protocol: {sorted(PROTOCOL_KEEP)}만 유지) × test 끝(인쇄값 / 마지막 패킷−5s 정확값). "
            "길이 필터의 출처는 7절(AERO 재현 코드 대조) 참고. AERO 논문 본문에 이 규칙이 있는지는 별도 확인 필요.\n\n"
            "필터별 재현 결과(첫 패킷 기준, [a,b), test 끝 = 마지막 패킷−5s; 차이 순서는 dump1 train,val,test, dump2 train,val,test)\n\n" + md_table(filt) +
            "\n\n길이 필터와 프로토콜 필터의 선택 차이\n\n" + md_table(diff) + "\n\n"
            "dump2 91.88–91.89s 패킷\n\n" + (md_table(gap_tbl, "{:.6f}") if len(gap_tbl) else "(없음)") +
            ("\n\n`~/tow_ids_sparse_exp/scripts/extract_aero_features.py`의 paper_benign/paper_attack 값 비교\n\n" + md_table(tp) if len(tp) else ""))


# ---------------------------------------------------------------------------
# 7. AERO reproduction code (sallysooo/AERO) comparison + official split test
# ---------------------------------------------------------------------------
def check_aero_code(dumps):
    info = A.repo_info()
    if info is None:
        verdict("7 AERO 재현 코드", "sallysooo/AERO 저장소", "-", f"{A.AERO_DIR} 없음", "확인 불가", "저장소를 clone해야 비교 가능", "-")
        section("7. AERO 재현 코드 대조", "저장소가 없어 비교하지 않음.")
        return
    orig = A.extract_original_rules((A.AERO_DIR / A.ORIG).read_text())
    ver2 = A.extract_ver2_rules((A.AERO_DIR / A.VER2).read_text())
    loc = A.extract_local_script_rules(A.LOCAL_SCRIPT.read_text()) if A.LOCAL_SCRIPT.exists() else None
    src_cls = save(A.classify_table(dumps, orig["length_map"]), "08_aero_protocol_assignment.csv")
    rule_rows = [dict(source="original", rule=k, value=str(v)) for k, v in orig.items()] + \
                [dict(source="ver2", rule=k, value=str(v)) for k, v in ver2.items()] + \
                ([dict(source="extract_aero_features.py", rule=k, value=str(v)) for k, v in loc.items()] if loc else [])
    src_rules = save(pd.DataFrame(rule_rows), "08_aero_code_rules.csv")
    (OUT / "08_aero_repo_info.json").write_text(json.dumps(info, indent=2, ensure_ascii=False) + "\n")

    verdict("7 AERO 재현 코드", "sallysooo/AERO 출처", "AERO 저자 측 코드 여부",
            f"{PROVENANCE['status']}: {PROVENANCE['statement']}", PROVENANCE["status"],
            "저장소 밖 근거(사용자 제공): " + " / ".join(PROVENANCE["evidence"]), "aero_provenance.json (repro/00_dataset/)")
    lens = sorted(orig["length_map"])
    verdict("7 AERO 재현 코드", "original wirelen 규칙 = {60,68,82,90,434}", "{60,68,82,90,434}",
            f"{orig['length_map']}", "일치" if set(lens) == set(SP.LENGTH_KEEP) else "불일치",
            "data_utils.py의 df.loc[wirelen ...] 규칙에서 추출한 길이 집합이 같으면 일치", src_rules)
    same_set = all(np.array_equal(A.proto_original(df, orig["length_map"]) != "", df.wirelen.isin(SP.LENGTH_KEEP).to_numpy())
                   for df in dumps.values())
    verdict("7 AERO 재현 코드", "original 규칙(라벨 특례 포함)이 남기는 패킷 = keep_length", "같은 패킷 집합",
            "두 dump 모두 패킷 단위로 동일" if same_set else "다름", "일치" if same_set else "불일치",
            "P_I는 전부 60B라 라벨 특례가 집합을 바꾸지 않는지 확인", src_cls)
    sp_ok = orig["split_args"] == [("dataset_train", "Train", "5", "60", "False"), ("dataset_train", "Validation", "60", "71.11", "False"),
                                    ("dataset_train", "Test", "71.11", "None", "True"), ("dataset_test", "Train", "5", "80", "False"),
                                    ("dataset_test", "Validation", "80", "91.88", "False"), ("dataset_test", "Test", "91.89", "None", "True")]
    verdict("7 AERO 재현 코드", "original 분할 방식", "Table II 구간, 첫 패킷 기준, test 끝 = 마지막−5s",
            f"구간 인자 {'Table II와 동일' if sp_ok else orig['split_args']}; monotime=abstime−min={orig['time_base_first_packet']}; "
            f"[a,b] 양끝 포함 query={orig['inclusive_query']}; test는 끝 None 후 max−5s={orig['last5_rule']}; 중복 timestamp +1ms 이동·재정렬={orig['dup_ts_shift_1ms'] and orig['sorted_by_abstime']}",
            "일치" if sp_ok and orig["time_base_first_packet"] and orig["last5_rule"] else "불일치",
            "코드의 args와 trim 로직이 공식 분할 정의와 같은지", src_rules)
    if loc:
        same = (loc["valid_lengths"] == lens and loc["udp_60"] and loc["ptp_68_90"] and loc["avtp_82_434"]
                and loc["label_special_pi"] and loc["inclusive_query"] and loc["trim_last5"])
        verdict("7 AERO 재현 코드", "extract_aero_features.py가 이 코드의 규칙을 따름", "같은 규칙",
                f"길이 집합·길이→프로토콜·P_I 특례·양끝 포함·마지막 5초 제거 {'모두 동일' if same else '일부 다름'}; "
                f"자체 주석에 'third-party' 언급={loc['mentions_third_party']}; 중복 timestamp 이동 없음={not loc['dup_ts_shift']}",
                "일치" if same else "불일치",
                "규칙 단위 비교. 코드는 복사가 아니라 재작성이므로 '이 저장소에서 왔다'는 직접 증거는 없음(주석의 public third-party implementation 언급만 있음)",
                src_rules)

    cls = pd.read_csv(OUT / src_cls)
    def where(kind, label=None):
        g = cls[(cls.kind == kind) & ((cls.label == label) if label else True)]
        return "; ".join(f"{int(r.wirelen)}B→orig {r.orig}/ver2 {r.ver2} ({int(r.packets):,})" for _, r in
                         g.groupby(["wirelen", "orig", "ver2"]).packets.sum().reset_index().iterrows())
    for kind, label, title in [("IPv4/other", "M_F", "M_F"), ("ARP", None, "ARP"), ("0x88f5", None, "0x88f5"),
                               ("0x22ea", None, "0x22ea"), ("gPTP/Sync", "Normal", "정상 gPTP Sync"),
                               ("gPTP/Sync", "P_I", "P_I (gPTP Sync)"), ("AVTP(untagged)", None, "AVTP(untagged)")]:
        verdict("7 AERO 재현 코드", f"{title} 프로토콜 칸", "(코드 규칙 적용 결과)", where(kind, label), "확인 불가",
                "관찰 항목: original/ver2 규칙을 우리 파싱 결과에 적용 (두 dump 합산)", src_cls)
    verdict("7 AERO 재현 코드", "ver2에서 M_F가 빠지는 이유", "ver2: CAM table overflow 미탐지",
            "M_F는 IPv4 proto 0 → _is_ipv4_udp 거짓 → '' → trim_etc_protocols로 제거 (P_I만 라벨 특례로 복구)",
            "일치" if ver2["ipv4_udp_only"] and ver2["unknown_dropped"] and (cls[(cls.kind == "IPv4/other") & (cls.label == "M_F")].ver2 == "(dropped)").all() else "불일치",
            "ver2 규칙 적용 시 M_F 전부 (dropped)이면 README 설명과 일치", src_cls)
    n_sync = int(cls[(cls.kind == "gPTP/Sync") & (cls.label == "Normal")].packets.sum())
    verdict("7 AERO 재현 코드", "original 프로토콜 칸의 라벨 의존", "(재현 코드 특성)",
            f"정상 gPTP Sync(60B) {n_sync:,}개는 UDP, 같은 60B Sync인 P_I는 라벨 특례로 PTP → 프로토콜 특징(FG1/FG3)이 라벨에 따라 달라짐",
            "확인 불가", "관찰 항목. 이후 단계에서 이 규칙을 탐지 특징으로 쓰면 라벨 누수", src_cls)

    # official split regression test
    out, problems, tinfo = TS.run()
    verdict("7 공식 분할", "splits.assign_split + keep_length로 Table II 12칸", "Table II 전체",
            f"{int(out.ok.sum()) * 2}/12칸 일치, 문제 {len(problems)}건" + (f": {problems}" if problems else ""),
            "일치" if out.ok.all() and not problems else "불일치",
            "test_splits.py: 12칸 + 불변조건(첫·마지막 패킷 keep_length, 경계 위 패킷 없음, 중복 timestamp 이동이 split을 바꾸지 않음)",
            "07_split_test.csv")

    ver2_counts = []
    for name, df in dumps.items():
        sp = SP.assign_split(df, name).assign(keep_ver2=A.proto_ver2(df) != "")
        c = SP.table2_counts(sp, "keep_ver2").reset_index()
        c.insert(0, "dump", name)
        ver2_counts.append(c)
    v2 = pd.concat(ver2_counts)
    save(v2, "08_ver2_split_counts.csv")
    section("7. AERO 재현 코드 대조",
            f"저장소 `{info['url']}` commit `{info['commit']}` ({info['commit_date']}), 작업 트리 변경 없음={not info['dirty']}. "
            f"커밋 작성자: {', '.join(info['authors'])}. README는 스스로를 AERO의 'modular PyTorch reproduction'이라고 소개하며, "
            f"**출처: {PROVENANCE['status']}** — {PROVENANCE['statement']}. 근거(사용자 제공, 스크립트로 독립 검증하지 않음): "
            + " / ".join(PROVENANCE["evidence"]) + ". 코드는 읽기만 했고 실행하지 않았다.\n\n"
            "**original (`data_utils.py`)**: wire length로 프로토콜 판별 — 60B→UDP, 68/90B→PTP, 82/434B→AVTP, 그 외는 '' → 제거. "
            "추가로 `y_desc == 'P_I'`이면 PTP로 덮어씀(라벨 사용). 중복 timestamp는 +1ms씩 밀고 abstime으로 재정렬. monotime = abstime − 첫 패킷. "
            "분할은 `trim(start, end)`가 `start <= monotime <= end`(양끝 포함), test는 끝 None으로 자른 뒤 `max − 5s`로 다시 자름. "
            "train/valid/test = 각 dump의 Train/Validation/Test 구간을 이어붙임(splits = train [0,3], valid [1,4], test [2,5]), 창 2048·stride 1, test 창 라벨은 창 안 최대값.\n\n"
            "**ver2 (`data_utils_ver2.py`)**: EtherType 파싱으로 판별 — (VLAN이면 내부) 0x22F0→AVTP, 0x88F7→PTP, IPv4이고 proto 17→UDP, 그 외 '' → 제거; "
            "P_I가 ''이면 PTP로 복구. train/valid에 이상 라벨이 없음을 assert. 분할 구간·trim은 original과 같음.\n\n"
            "규칙 추출 결과\n\n" + md_table(pd.DataFrame(rule_rows)) +
            "\n\n원본 패킷 종류별 original / ver2 프로토콜 칸 (두 dump 합산은 CSV에서 dump별로 확인)\n\n" +
            md_table(pd.read_csv(OUT / src_cls).groupby(["kind", "label", "wirelen", "orig", "ver2"]).packets.sum().reset_index()) +
            "\n\nver2 규칙으로 집계한 분할별 패킷 수(참고)\n\n" + md_table(v2) +
            "\n\n공식 분할 테스트 (`repro/00_dataset/test_splits.py`)\n\n" + md_table(out) +
            f"\n\n전체 패킷의 split 배정(필터 없음): {json.dumps({k: v['split_sizes_all_packets'] for k, v in tinfo.items()}, ensure_ascii=False)}; "
            f"test 끝: {json.dumps({k: v['test_end'] for k, v in tinfo.items()})}; AERO 중복 timestamp 이동 대상(keep_length): "
            f"{json.dumps({k: v['aero_dup_shifted_kept_packets'] for k, v in tinfo.items()}, ensure_ascii=False)}")


# ---------------------------------------------------------------------------
# 8. P_I label-dependent protocol rule in sallysooo/AERO: location, call flow, effect on test
# ---------------------------------------------------------------------------
def check_pi_rule(dumps, window_size=2048, stride=1):
    if A.repo_info() is None:
        section("8. AERO 재현 코드의 P_I 라벨 의존 규칙", "저장소가 없어 확인하지 않음.")
        return
    trace = A.find_trace()
    src_trace = save(trace, "09_pi_rule_code_trace.csv")
    rows = []
    for name, df in dumps.items():
        sp = SP.assign_split(df, name)
        v2_empty = (A.proto_ver2(df.assign(label="Normal")) == "")   # ver2 parse result without the special case
        for split in ("train", "val", "test"):
            m = ((sp.split == split) & sp.keep_length).to_numpy()
            pi = (sp.attack_type.to_numpy() == "P_I")[m]
            ab = (sp.binary_label.to_numpy() == "Abnormal")[m]
            n = int(m.sum())
            ends = np.arange(window_size, n + 1, stride)          # AERO window ends (TimeseriesGenerator / AEGenerator)
            cpi, cab = np.r_[0, np.cumsum(pi)], np.r_[0, np.cumsum(ab)]
            aff = (cpi[ends] - cpi[ends - window_size]) > 0
            abw = (cab[ends] - cab[ends - window_size]) > 0
            wl = df.wirelen.to_numpy()[m][pi]
            rows.append(dict(dump=name, split=split, packets=n, pi_packets=int(pi.sum()),
                             pi_wirelen=str({int(k): int(v) for k, v in zip(*np.unique(wl, return_counts=True))}) if len(wl) else "{}",
                             pi_proto_without_rule=str(sorted(set(pd.Series(wl).map(A.extract_original_rules((A.AERO_DIR / A.ORIG).read_text())["length_map"]).fillna("")))) if len(wl) else "[]",
                             pi_ver2_rule_fires=int((v2_empty[m] & (sp.attack_type.to_numpy()[m] == "P_I")).sum()),
                             windows=len(ends), windows_with_pi=int(aff.sum()), windows_with_pi_ratio=float(aff.mean()) if len(ends) else np.nan,
                             abnormal_windows=int(abw.sum()),
                             windows_with_pi_ratio_of_abnormal=float(aff.sum() / abw.sum()) if abw.sum() else np.nan))
    t = pd.DataFrame(rows)
    src = save(t, "09_pi_rule_effect.csv")
    test = t[t.split == "test"]
    tot_w, tot_aff, tot_ab, tot_pi = int(test.windows.sum()), int(test.windows_with_pi.sum()), int(test.abnormal_windows.sum()), int(test.pi_packets.sum())
    rec = A.recorded_test_anomalous_windows()
    verdict("8 P_I 규칙", "P_I 특례 위치", "(코드 위치)",
            "; ".join(f"{r.file}:{r.line} `{r.code}`" for r in trace.itertuples() if "특례" in r.role),
            "확인 불가", "관찰 항목(코드 텍스트 검색)", src_trace)
    verdict("8 P_I 규칙", "특례 결과가 FG1·FG3·test 특징 생성에 쓰이는지", "(호출 흐름)",
            "ProtocolType → FG1(data_utils.py:236), FG3(:299); test = args[2], args[5] (:570) → process_split(:505, :519, :539); eval_by_attack.py:63, :85, :122(6개 구간)",
            "확인 불가", "관찰 항목(코드 텍스트 검색, 실행 안 함)", src_trace)
    verdict("8 P_I 규칙", "라벨에 따라 프로토콜 판별이 달라지는 test 패킷", "(계산)",
            f"{tot_pi:,}개 (전부 60B, 특례가 없으면 UDP) — dump1 {int(test.pi_packets.iloc[0]):,}, dump2 {int(test.pi_packets.iloc[1]):,}; train/val 0개",
            "확인 불가", "관찰 항목. keep_length 기준 test 구간의 P_I 패킷", src)
    verdict("8 P_I 규칙", f"영향받는 test 윈도우 (window {window_size}, stride {stride})", "(계산)",
            f"{tot_aff:,} / {tot_w:,} ({pct(tot_aff / tot_w)}); 이상 윈도우 {tot_ab:,} 중 {pct(tot_aff / tot_ab)}",
            "확인 불가", "관찰 항목. 창 안에 P_I 패킷이 1개 이상이면 영향", src)
    verdict("8 P_I 규칙", "윈도우 정의 교차 확인: test 이상 윈도우 수", f"{rec:,} (validate_test.py:80 주석)" if rec else "(기록 없음)",
            f"{tot_ab:,}", "일치" if rec == tot_ab else "불일치",
            "같은 창 정의로 계산한 test 이상 윈도우 수가 저장소 기록값과 같으면 일치", src)
    section("8. AERO 재현 코드의 P_I 라벨 의존 규칙",
            f"저장소 commit `{A.repo_info()['commit']}`. 코드는 텍스트로 검색만 했고 실행하지 않았다. 수치는 이 저장소(`repro/00_dataset`)의 파서·`splits.assign_split`·`keep_length`로 계산했다.\n\n"
            "**코드 위치와 호출 흐름**\n\n" + md_table(trace) +
            "\n\n흐름(original): `_load_towids_dataset`에서 wirelen 규칙 뒤 `y_desc == 'P_I'` 행의 `ProtocolType`을 `'PTP'`로 설정 → 모듈 import 시 dump1·dump2 전체에 적용 → "
            "`do()`가 구간을 잘라도 `ProtocolType` 열 유지 → `process_split`이 train [0,3], valid [1,4], test [2,5] 각각에 대해 FG1(`proto_seq`)과 FG3(`protos`)를 `ProtocolType`으로 계산. "
            "FG2는 `ProtocolType`을 쓰지 않음. test 특징은 `step5.2-threshold_determining.py`, `validate_test.py`의 `test_loader`와 `eval_by_attack.py`(6개 구간 직접 계산)에서 사용됨. "
            "ver2는 파싱 결과가 `''`일 때만 특례가 적용됨.\n\n"
            f"**영향 계산** (window {window_size}, stride {stride}; 창 끝 = `arange({window_size}, n+1, {stride})`, 창 = 끝 직전 {window_size}개 패킷)\n\n" + md_table(t) +
            f"\n\ntest 합계: P_I 패킷 {tot_pi:,}개, 윈도우 {tot_w:,}개 중 P_I 포함 {tot_aff:,}개({pct(tot_aff / tot_w)}), 이상 윈도우 {tot_ab:,}개(저장소 기록값 {rec:,}).")


# ---------------------------------------------------------------------------
def write_report(manifest, spot):
    v = pd.DataFrame(VERDICTS)
    counts = v.verdict.value_counts().to_dict()
    lines = [
        "# DATASET_CHECK — TOW-IDS 원본 데이터 검증 (0단계)",
        "",
        "이 파일은 `repro/00_dataset/run_checks.py`가 자동 생성한다. 손으로 고치지 말고 스크립트를 다시 실행할 것.",
        "",
        f"- 생성: {manifest['generated_at']}",
        f"- 입력(읽기 전용): `{manifest['raw_dir']}`",
        "- 라벨↔패킷 대응: 라벨 CSV에는 timestamp가 없음. 1열이 1..N 연속 패킷 번호이며 pcap 파일 순서의 i번째 패킷에 대응함(스크립트가 행 수·연속성·binary/attack 일관성을 확인하고, 어긋나면 중단).",
        "- 시간: 별도 표기가 없으면 pcap 첫 패킷 기준 상대 시각(초). 길이는 wire length(FCS 제외).",
        f"- 파서 검증(scapy 표본 대조): " + "; ".join(spot[spot.idx == "TOTAL"].apply(lambda r: f"{r.dump} {r.fields}", axis=1)),
        f"- 판정 집계: {counts}",
        "- '확인 불가'는 (a) 비교할 논문 수치가 없는 관찰 항목, 또는 (b) pcap만으로 검증할 수 없는 가정을 뜻한다. 어느 쪽인지는 '판정 기준' 열에 적었다.",
        "",
        "## 항목별 판정 수",
        "",
        md_table(v.groupby("item").verdict.value_counts().unstack(fill_value=0).reset_index()),
        "",
        "## 요약 표",
        "",
        md_table(v[["item", "check", "paper", "observed", "verdict", "rule", "source"]]
                 .rename(columns={"item": "항목", "check": "검사", "paper": "논문/기준", "observed": "계산 결과",
                                  "verdict": "판정", "rule": "판정 기준", "source": "근거 파일(results/00_dataset/)"})),
        "",
        "## 상세",
        "",
    ] + SECTIONS + [
        "## 입력 파일과 실행 환경",
        "",
        "```json",
        json.dumps(manifest, indent=2, ensure_ascii=False),
        "```",
    ]
    (OUT / "DATASET_CHECK.md").write_text("\n".join(lines) + "\n")
    save(v, "verdicts.csv")


def main():
    files = {}
    for name, f in C.REF["dump_files"].items():
        for k in ("pcap", "labels"):
            p = C.RAW_DIR / f[k]
            files[f[k]] = dict(path=str(p), bytes=p.stat().st_size, sha256=C.sha256(p))
    manifest = dict(generated_at=pd.Timestamp.now().isoformat(timespec="seconds"), raw_dir=str(C.RAW_DIR),
                    files=files, aero_repo=A.repo_info(), python=sys.version.split()[0], numpy=np.__version__, pandas=pd.__version__,
                    platform=platform.platform())
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")

    dumps = {}
    for name in C.REF["dump_files"]:
        print(f"[load] {name}", flush=True)
        dumps[name] = C.load_dump(name)
    print("[check] parser spot check vs scapy", flush=True)
    spot = scapy_spot_check(dumps)
    save(spot, "00_parser_spot_check.csv")
    for fn in (check_counts, check_protocols, check_sizes, check_fi, check_mf, check_cd_cr, check_pi, check_time, check_aero, check_aero_code, check_pi_rule):
        print(f"[check] {fn.__name__}", flush=True)
        fn(dumps)
    write_report(manifest, spot)
    print(f"[done] {OUT / 'DATASET_CHECK.md'}")


if __name__ == "__main__":
    main()
