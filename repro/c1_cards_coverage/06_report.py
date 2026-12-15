"""CARDS_COVERAGE.md + manifest.json for step C1 (generated; do not edit the .md by hand)."""
import json
import subprocess

import numpy as np
import pandas as pd

import cc_common as K

O = K.OUT_DIR
NF, NF_FIX = "netFound", "netFound 분할 보정 [원본 동작 아님]"
SETS = ["(a) eval_a_xspur", "(b) eval_b_session"] + [f"(a)(b) {a}" for a in K.ATTACKS]


def pct(k, t):
    return f"{k:,} ({100 * k / t:.2f}%)" if t else "–"


def wide(c, view, rules, sets=SETS, extra_benign=True):
    """rows = (model, rule), columns = set x class -> 'kept (ratio)'."""
    cols = []
    for g in sets:
        for cls in (("benign", "malicious") if g.startswith("(a) ") or g.startswith("(b) ") else ("malicious",)):
            cols.append((g, cls))
    out = []
    for model, rule in rules:
        r = {"model": model, "rule": rule}
        for g, cls in cols:
            q = c[(c.view == view) & (c.group == g) & (c.cls == cls) & (c.model == model) & (c.rule == rule)]
            r[f"{g} {cls}"] = pct(int(q.kept.iloc[0]), int(q.total.iloc[0])) if len(q) else "–"
        out.append(r)
    return pd.DataFrame(out)


def rules_of(c, model):
    return [(model, r) for r in c[c.model == model].rule.drop_duplicates()]


def main():
    c = pd.read_csv(O / "05_coverage.csv")
    tr = pd.read_csv(O / "01_traces.csv")
    inp = pd.read_csv(O / "01_inputs.csv")
    pre = json.loads((O / "01_preflight.json").read_text())
    ch = pd.read_csv(O / "03_netfound_checks.csv")
    fch = pd.read_csv(O / "04_fm_split_checks.csv")
    loss = pd.read_csv(O / "05_netfound_info_loss.csv")
    lbt = pd.read_csv(O / "05_netfound_info_loss_by_trace.csv")
    af = pd.read_parquet(K.DERIVED_DIR / "05_attack_flows.parquet")
    xc = pd.read_csv(O / "05_fm_crosscheck.csv")
    rs = pd.read_csv(O / "05_etbert_drop_reasons.csv")
    cmp_ = pd.read_csv(O / "05_compare_towids_1b.csv").astype(
        {c_: "Int64" for c_ in ("fixsplit_tokenize_default", "fixsplit_tokenize_larger", "first5_connection")})
    imp = pd.read_csv(O / "05_imputed_ts.csv")
    L = []
    w = L.append

    w("# CARDS_COVERAGE — CarDS에서 foundation model 전처리 커버리지 (C1)\n")
    w("이 파일은 `repro/c1_cards_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.\n")
    w("- 대상: netFound(원본 전처리 1–4단계를 실제 실행), YaTC·NetMamba(공개 전처리 함수를 flow마다 실행), ET-BERT(규칙 재현, 근사).")
    w("- 범위: P1 train 10 / val 2 / test 10 trace와 `eval_attack_extra` 6 trace(합계 28). CAN 분류 trace 48개는 제외.")
    w("- 분할·평가 집합: `repro/c0_cards_dataset/splits.assign_split_cards`와 `eval_masks`만 사용. 양성 = `malicious`.")
    w("- view: **V2 병합(주)**, V1 Tx만(민감도), V0 원본 pcapng 그대로(진단: netFound default, (a)(b) trace만).")
    w("- 모든 수치는 해당 view의 패킷 수다. 단계마다 모든 패킷을 C0 `obs_idx`로 1:1 매핑해 검증했다(2절).\n")

    # ---------------- 1. summary ----------------
    w("## 1. 최종 요약 (V2, test: (a) X-SPUR 방식, (b) 같은 세션, 공격별 malicious)\n")
    w("질문에 따라 주 결과가 다르다.\n")
    w("| 질문 | 주 결과 |")
    w("|---|---|")
    w("| A. 실제 netFound 파이프라인을 그대로 돌리면 무엇이 남는가 | **원본 실행**(`netFound` 행) |")
    w(f"| B. netFound 설계(IP 필터, flow 앞부분 제한)가 공격을 볼 수 있는가 | **분할 보정**(`{NF_FIX}` 행). ②의 PcapSplitter 결함만 뺀 것이고, ①③④는 원본이다 |")
    w("")
    w("### 1.1 질문 A: 원본 실행\n")
    w(K.md(wide(c, "V2", [(NF, "1 filter"), (NF, "2 split"), (NF, "4 tokenize/default"), (NF, "4 tokenize/larger")])))
    w("")
    w("### 1.2 질문 B: 설계상 커버리지 (netFound 분할 보정, 다른 FM)\n")
    w("- YaTC·NetMamba의 '원본' 행은 질문 A에 해당한다(IPv6에서 실행 중단 또는 0 슬롯). 'IPv6 처리 가정 상한'은 그 한계를 뺀 설계상 상한이다.\n")
    key = [(NF_FIX, "1 filter"), (NF_FIX, "2 split"), (NF_FIX, "4 tokenize/default"), (NF_FIX, "4 tokenize/larger"),
           ("YaTC", "원본: + 앞 5패킷"), ("YaTC", "IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷"),
           ("NetMamba", "원본: 앞 5패킷 중 0 아닌 슬롯(IPv4)"), ("NetMamba", "IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷"),
           ("ET-BERT", "packet-level: cleaned packets"), ("ET-BERT", "flow-level: + 앞 5패킷")]
    w(K.md(wide(c, "V2", key)))
    w("")
    w("### 1.3 PcapSplitter 결함으로 인한 손실 (원본 실행 − 분할 보정)\n")
    w("- 같은 ①의 출력에서 ②만 다르다. 차이는 모두 PcapSplitter 결함(4.3) 때문이다.\n")
    rows = []
    for g in SETS:
        for cls in (("benign", "malicious") if not g.startswith("(a)(b)") else ("malicious",)):
            r = {"set": g, "cls": cls}
            for st in ("2 split", "4 tokenize/default", "4 tokenize/larger"):
                q = c[(c.view == "V2") & (c.group == g) & (c.cls == cls) & (c.rule == st)].set_index("model")
                tot = int(q.loc[NF, "total"])
                lost = int(q.loc[NF_FIX, "kept"]) - int(q.loc[NF, "kept"])
                r[f"{st} 손실"] = pct(lost, tot)
            rows.append(r)
    w(K.md(pd.DataFrame(rows)))
    w("")

    # ---------------- 2. inputs / checks ----------------
    w("## 2. 입력, 사전 점검, 매핑 검증\n")
    w("### 2.1 입력 (`01_write_inputs.py`)\n")
    w("- V2·V1: trace마다 view의 관측만 pcapng 파일 순서대로 classic pcap(linktype 1, µs)에 썼다. timestamp는 C0 `ts_ns`(off-timeline DoIP 보정값)다.")
    w("  pcapng comment(라벨·인터페이스·방향)는 쓰지 않아 어떤 도구도 볼 수 없다.")
    w("- V0: C0 pcapng를 하드 링크로 그대로 넣었다(netFound `1_filter`와 PcapSplitter는 pcapng를 읽고 pcapng를 쓴다).")
    w("- 쓴 레코드마다 바이트 hash·caplen·wirelen·원래 timestamp가 C0 parquet과 같은지 확인했다.\n")
    w(K.md(inp.groupby("view").agg(traces=("stem", "size"), records=("records", "sum"),
                                     est_connection_files=("est_connection_files_all", "sum"),
                                     max_connection_files_one_trace=("est_connection_files_all", "max")).reset_index()))
    w("")
    w("### 2.2 사전 점검 (실행 전, `01_preflight.json`)\n")
    w(f"- PcapSplitter `-m connection`은 연결마다 파일을 하나 열어 둔다. trace당 연결 파일 추정 최대 {pre['max_connection_files_one_trace']:,}개, "
      f"`ulimit -n` {pre['ulimit_n_soft']:,}.")
    w(f"- 전체 파일 추정 {pre['est_total_files']:,}개, 디스크 추정 상한 {pre['est_bytes_upper'] / 1e9:.1f} GB. "
      "판정 기준: 추정 파일 수 × 3 < 여유 inode, 추정 디스크 × 2 < 여유 디스크.")
    w("- 여유 inode·디스크는 실행마다 바뀌므로 결과 파일에 넣지 않고 `data/derived/c1_cards_coverage/01_preflight_runtime.json`에 둔다(재현성 비교 제외).")
    w(f"- 판정: {'통과' if pre['ok'] else '실패'}. 대안이 필요하지 않았다.\n")
    w("### 2.3 매핑 검증\n")
    w("- 키: (timestamp ns, caplen, wirelen, blake2b-128(바이트)). 같은 키(같은 µs의 같은 프레임)는 입력 순서대로 FIFO로 맞추고, 출력 파일 안에서 입력 순서가 유지되는지 확인한다.")
    w("- ③ 추출 레코드는 flow 파일 패킷의 **앞부분(prefix)**과 timestamp가 같아야 하고, 주소 앞 32비트와 포트가 프레임 바이트와 같아야 한다.")
    w("- ④는 원본 `Tokenize.get_bursts_from_flow_file()`로 남는 패킷을 다시 구하고, 행마다 counts·bytes·directions·iats·flow_duration이 arrow 결과와 같아야 통과한다.\n")
    s = ch.groupby(["run", "view", "stage", "check"]).agg(ok=("ok", "sum"), n=("ok", "size")).reset_index()
    s["ok"] = s.ok.astype(str) + "/" + s.n.astype(str)
    w(K.md(s.drop(columns="n")))
    w("")
    w(K.md(fch.groupby(["view", "check"]).agg(ok=("ok", "sum"), n=("ok", "size")).reset_index()))
    w("")

    # ---------------- 3. code evidence ----------------
    w("## 3. 모델별 IPv6, ICMPv6, VLAN 처리 (코드 근거)\n")
    w("| 모델 | IPv6 | ICMPv6 | VLAN | 그 밖에 |")
    w("|---|---|---|---|---|")
    w("| netFound | 필터 통과. 추출에서 **주소를 앞 32비트로 자름**(`3_field_extraction.cpp:180-196`), IP_hl 40 고정, Flags 0 | `1_filter.cpp:81`이 ICMP(v4)만 남겨 **제거** | PcapPlusPlus가 정상 파싱 | 확장 헤더가 있으면 IPv6 `nextHeader`(L91)를 프로토콜로 써서 flow가 잘리거나 버려짐(L102-118, L346-348), 반환값 무시(L392). Tokenize는 IP가 2개를 넘는 flow를 버림(`Tokenize.py:275-278`). 방향은 internalIPs(IPv4 CIDR)로 정하고 없으면 첫 패킷 출발지(L280-292) |")
    w("| YaTC | `packet['IP']`(`data_process.py:20`, try 밖) → scapy에서 IPv6는 `IP` 계층이 없어 IndexError, `MFR_generator`에 try가 없어 **전체 실행 중단** | 같음 | IP 계층 탐색이라 정렬 정상 | 분할기 없음(사용자가 flow pcap 준비). 앞 5패킷, 80 B 헤더 + 240 B payload |")
    w("| NetMamba | `packet[\"IP\"]` 예외를 bare except가 잡아(`dataset_common.py:42-47`) **0으로 채운 슬롯** | 같음 | 정상 | ShieldGPT splitter(소스 없음). 앞 5패킷, IP 주소 0.0.0.0 |")
    w("| ET-BERT | flowcontainer의 IPv6 지원 **미확인**(가정: 지원) | tshark `-Y` 정리 필터에서 **제거**(`open_dataset_deal.py:43`) | 고정 오프셋 `[76:]`(`dataset_generation.py:147,199,205`)이 4 B 어긋나 **포트가 남음**. IPv6에서는 **목적지 주소도 남음** | 80 B 이하 프레임 제거, 패킷 3개 미만 flow 제거, 앞 5패킷 |")
    w("")
    w("- scapy 2.7.0에서 VLAN+IPv6 패킷의 `p['IP']`가 IndexError인 것을 확인했다. 실제 실행 결과는 6절.\n")

    # ---------------- 4. netFound funnel ----------------
    w("## 4. netFound 단계별 생존\n")
    for view in ("V2", "V1"):
        w(f"### 4.{1 if view == 'V2' else 2} {view}{' (주)' if view == 'V2' else ' (민감도)'}\n")
        rules = rules_of(c[c.view == view], NF) + (rules_of(c[c.view == view], NF_FIX) if view == "V2" else [])
        w(K.md(wide(c, view, rules, sets=SETS)))
        w("")
        tb = []
        for g in ("train", "val"):
            r = {"set": g}
            for model, rule in rules:
                q = c[(c.view == view) & (c.group == g) & (c.cls == "benign") & (c.model == model) & (c.rule == rule)]
                r[f"{'보정 ' if model == NF_FIX else ''}{rule}"] = pct(int(q.kept.iloc[0]), int(q.total.iloc[0]))
            tb.append(r)
        w(f"train/val benign ({view}):\n")
        w(K.md(pd.DataFrame(tb)))
        w("")
    w("### 4.3 PcapSplitter 중단 (② 분할)\n")
    w("- 원인은 **PcapSplitter(PcapPlusPlus 24.09) 자체의 한계**다. 실행 환경의 제한 때문이 아니다.")
    w("  1. PcapSplitter는 열린 flow 파일을 250개까지만 유지하고, 넘으면 오래된 파일을 닫는다. CarDS 실측 최대 fd는 254개였고 `ulimit -n`은 1,048,576이다. `-p 1000`을 줘도 결과가 같다.")
    w("  2. 닫힌 flow에 패킷이 다시 오면 그 패킷의 방향으로 파일 이름을 만들어 append 모드로 연다. 처음 파일을 만든 패킷과 방향이 반대면 그 이름의 파일이 없어서 `Cannot open ... for reading and writing`이 난다.")
    w("  3. 그 뒤로는 그 입력의 패킷을 하나도 쓰지 않고 종료 코드 0으로 끝난다. `2_pcap_splitting.sh`도 오류 없이 끝난다.")
    w("- 합성 재현(`05b_pcapsplitter_repro.py`): UDP flow N개 뒤에 flow 0의 패킷 하나와 무관한 패킷 하나를 넣는다.\n")
    rp = pd.read_csv(O / "05b_pcapsplitter_repro.csv").fillna("")
    w(K.md(rp[["N", "direction", "p_option", "exit_code", "cannot_open", "files", "packets_in", "packets_written"]]))
    w("")
    w("- netFound의 `2_pcap_splitting.sh`는 PcapSplitter를 이 설정 그대로 부르므로, '원본 실행' 행이 netFound의 실제 동작이다. 다만 손실 위치는 이 결함이 처음 일어난 시점에 따라 정해진다.")
    f1b = pd.read_csv(K.PROJECT_ROOT / "results/01b_netfound_funnel/02_flows.csv").groupby("dump").size()
    m1b = pd.read_csv(K.PROJECT_ROOT / "results/01b_netfound_funnel/02_mapping_checks.csv")
    ok1b = bool(m1b[m1b.stage == "2 split"].ok.all())
    w(f"- TOW-IDS 1b는 이 결함의 영향을 받지 않았다. flow 파일 수가 dump당 {', '.join(f'{k} {v}' for k, v in f1b.items())}개로 250개 이하라서 파일이 닫히지 않는다. "
      f"1b의 ② 1:1 매핑 검사(각 ① 패킷이 정확히 한 flow 파일에 있음)도 {'모두 통과했다' if ok1b else '통과하지 못했다'}(`results/01b_netfound_funnel/02_mapping_checks.csv`).\n")
    sp = lbt[(lbt.run == "nf") & (lbt.split_not_written > 0)].merge(tr[["stem", "name"]], on="stem")
    sp = sp.merge(inp[["view", "stem", "records"]], on=["view", "stem"])
    w(K.md(sp[["view", "stem", "role", "attack", "name", "records", "split_not_written", "split_not_written_malicious"]]
           .sort_values(["view", "stem"])))
    w("")
    w(f"- 진단 실행(`02b_netfound_fixsplit.py`, **원본 동작 아님**): V2에서 ②만 같은 의미의 5-tuple 분할기(`cc_common.split_connections`, 파일을 닫았다 다시 열지 않음)로 바꾸고 ③④는 원본을 실행했다. 표의 `{NF_FIX}` 행이다.\n")

    # ---------------- 5. info loss ----------------
    w("## 5. netFound 정보 손실 (생존율과 별개)\n")
    w("- 대상은 ③까지 남은 패킷과 flow다. `run=nf`는 원본, `nf_fixsplit`은 분할 보정 진단이다.")
    w("- **방향 구분 불가 flow**: 실제 IPv6 주소는 2개인데 앞 32비트가 같아 1개가 된 flow다. Tokenize는 IP 집합 크기 1에서 첫 패킷 출발지를 내부로 두므로 모든 패킷이 같은 방향이 된다(`Tokenize.py:280-292`). TCP flow는 상대 seq/ack 기준(`3_field_extraction.cpp:250-265`)도 깨진다.")
    w("- **확장 헤더**: 첫 패킷의 IPv6 next header가 6/17/1이 아니면 프로토콜 바이트만 있는 파일이 생기고 flow 전체가 버려진다(`exthdr_dropped`). 중간에 나오면 거기서 잘린다(`cut`).")
    w("- `gt2ip_flows_dropped_at_tokenize`: IP가 2개를 넘어 Tokenize가 버린 flow(대부분 misc 파일).\n")
    cols = ["view", "run", "set", "ipv6_addresses", "ipv6_after_32bit_truncation", "flows_extracted", "dir_lost_flows",
            "dir_lost_tcp_flows", "dir_lost_packets", "dir_lost_malicious", "dir_lost_malicious_tokenized",
            "exthdr_dropped_flows", "exthdr_dropped_packets", "cut_flows", "cut_packets", "gt2ip_flows_dropped_at_tokenize",
            "icmpv6_dropped_at_filter", "icmpv6_dropped_at_filter_malicious", "split_not_written", "split_not_written_malicious"]
    w(K.md(loss[cols]))
    w("")

    # ---------------- 6. other FMs ----------------
    w("## 6. 다른 FM (ET-BERT, YaTC, NetMamba)\n")
    w("- flow 분할: `cc_common.split_connections`(양방향 5-tuple, TCP/UDP; 나머지는 misc 파일 하나). **근사**다. 원래 도구는 SplitCap(ET-BERT), ShieldGPT splitter(NetMamba)이고 YaTC는 분할기가 없다.")
    w("  1c는 PcapSplitter를 썼지만 CarDS에서는 4.3의 중단 때문에 쓰지 않았다.")
    w("- YaTC·NetMamba는 flow 파일마다 원본 함수를 실행했다(앞 5패킷 pcap, 그리고 6–2000패킷 flow는 전체 파일로도 실행해 결과가 같은지 확인).\n")
    x = xc.groupby("view").agg(flows=("flows", "sum"), yatc_ok=("yatc_ok", "sum"),
                               yatc_first5_only_false=("yatc_first5_only_false", "sum"), netmamba_ok=("netmamba_ok", "sum"),
                               netmamba_first5_only_false=("netmamba_first5_only_false", "sum"),
                               netmamba_zero_slot_rule_mismatch=("netmamba_zero_slot_rule_mismatch", "sum"),
                               full_run_flows=("full_run_flows", "sum")).reset_index()
    w(K.md(x))
    w("")
    exc = {}
    for s_ in xc.yatc_exceptions:
        for k, v in json.loads(s_).items():
            exc[k] = exc.get(k, 0) + v
    w(f"- YaTC 예외(V2+V1): {json.dumps(exc, ensure_ascii=False)}. 원본 `MFR_generator`는 첫 예외에서 멈추므로 **원본 그대로 실행하면 CarDS에서 이미지가 하나도 만들어지지 않는다.** 아래 '원본' 행은 예외가 난 flow만 건너뛰었을 때의 값이다.")
    w("- NetMamba: 0 슬롯 수가 규칙(앞 5패킷 중 IPv4가 아닌 패킷)과 다른 flow 수는 위 표의 `netmamba_zero_slot_rule_mismatch`다.\n")
    for view in ("V2", "V1"):
        w(f"### 6.{1 if view == 'V2' else 2} {view}\n")
        rules = rules_of(c, "YaTC") + rules_of(c, "NetMamba") + rules_of(c, "ET-BERT")
        w(K.md(wide(c, view, rules)))
        w("")
    w("ET-BERT 정리 필터 제거 사유 (패킷 수, 중복 포함):\n")
    w(K.md(rs))
    w("")
    w("- ET-BERT 헤더 오프셋: `[76:]`은 VLAN 없는 IPv4 Ethernet 기준(14 + 20 + 포트 4 B)이다. CarDS에서 남는 패킷은 거의 모두 VLAN 태그가 있거나 IPv6라서 포트(그리고 IPv6 목적지 주소)가 남는다. 이것은 C2 지름길 검증에서 따로 다룬다.\n")

    # ---------------- 7. front-N ----------------
    w("## 7. flow 앞부분 제한의 영향 (V2, connection flow 앞 N패킷)\n")
    w("- 6절의 5-tuple flow에서 각 flow의 앞 N패킷만 남길 때 생존 비율이다. netFound의 실제 제한은 burst 단위(default 12 burst × 6, larger 64 × 8)라서 4절이 실제 값이다.\n")
    w(K.md(wide(c, "V2", rules_of(c, "front"))))
    w("")
    w("### 7.1 malicious가 있는 flow (test, V2)\n")
    a = af[(af.view == "V2") & (af.role == "test")]
    a = a.astype({c_: "float" for c_ in ("mal_nf_fix_default", "mal_nf_fix_larger")})
    g = a.groupby(["attack", "flow_type"]).agg(flows=("flow", "size"), malicious=("malicious", "sum"), packets=("packets", "sum"),
                                               mal_pos_min=("mal_pos_min", "min"), mal_pos_max=("mal_pos_max", "max"),
                                               mal_t_offset_s_max=("mal_t_offset_s", "max"), first5=("mal_first5", "sum"),
                                               nf_default=("mal_nf_default", "sum"), nf_larger=("mal_nf_larger", "sum"),
                                               nf_fix_default=("mal_nf_fix_default", "sum"), nf_fix_larger=("mal_nf_fix_larger", "sum"),
                                               etbert_flow5=("mal_etbert", "sum")).reset_index()
    for col in g.columns:
        if col != "mal_t_offset_s_max" and g[col].dtype.kind == "f":
            g[col] = g[col].astype("Int64")
    w(K.md(g, fmt="{:.3f}"))
    w("")
    big = a[a.flow_type != "공격만 있는 flow(새 5-tuple)"].sort_values("malicious", ascending=False).head(10)
    w("benign과 섞인 flow (malicious 많은 순, 최대 10개):\n")
    w(K.md(big[["attack", "file", "packets", "malicious", "mal_pos_min", "mal_pos_max", "mal_t_offset_s", "mal_first5",
                "mal_nf_default", "mal_nf_larger", "mal_nf_fix_default", "mal_nf_fix_larger"]], fmt="{:.3f}"))
    w("")

    # ---------------- 8. TOW-IDS comparison ----------------
    w("## 8. TOW-IDS 1b(C_D, C_R)와 CarDS(Nmap, ReplaceRTP) 비교 (netFound)\n")
    w("- TOW-IDS: `results/01b_netfound_funnel`의 test split. C_D는 새 flow(공격만 있는 5-tuple), C_R은 기존 Normal flow에 섞인다.")
    w("- CarDS: V2 test(eval (b)의 공격 trace). `flow_type`은 malicious 패킷이 속한 connection flow 종류별 수다.")
    w("  Nmap의 'benign과 섞인 flow'는 대부분 탐색 패킷 1개(malicious)와 대상의 응답 1개(benign 라벨)로 된 2패킷 flow다(7.1). TOW-IDS C_R처럼 긴 정상 flow에 섞인 경우는 ReplaceRTP다.\n")
    w(K.md(cmp_))
    w("")

    # ---------------- 9. V0 ----------------
    w("## 9. V0 진단: 원본 pcapng를 그대로 netFound에 넣을 때 (default, (a)(b))\n")
    w("- Rx/Tx 쌍의 benign 프레임이 flow 안에 두 번 들어가고, DoIP 패킷은 보정 전 timestamp(2026-03-12)를 갖는다.\n")
    rows = []
    for view in ("V2", "V0"):
        for g in SETS:
            for cls in (("benign", "malicious") if g[:3] in ("(a)", "(b)") and not g.startswith("(a)(b)") else ("malicious",)):
                r = {"view": view, "set": g, "cls": cls}
                for st in ("0 input", "1 filter", "2 split", "3 extract", "4 tokenize/default"):
                    q = c[(c.view == view) & (c.group == g) & (c.cls == cls) & (c.model == NF) & (c.rule == st)]
                    r[st] = pct(int(q.kept.iloc[0]), int(q.total.iloc[0])) if len(q) else "–"
                rows.append(r)
    w(K.md(pd.DataFrame(rows)))
    w("")

    # ---------------- 10. notes ----------------
    w("## 10. 근사와 남은 점\n")
    it = imp.groupby("view")[["imputed", "imputed_tokenized_default"]].sum().reset_index()
    w("- 근사: ET-BERT는 규칙 재현(tshark·SplitCap·flowcontainer 미설치, 시스템 패키지 설치 안 함). flowcontainer의 IPv6 지원은 가정이다. 다른 FM의 flow 분할은 5-tuple 분할기로 대신했다.")
    w("- 'IPv6 처리 가정 상한', 'augment', 'netFound 분할 보정' 행은 **원본 동작이 아니다**.")
    w(f"- 보정 timestamp(DoIP) 패킷: {', '.join(f'{r.view} {r.imputed:,}개 중 netFound default에 남은 것 {r.imputed_tokenized_default:,}개' for r in it.itertuples())}. 모두 benign이다.")
    w("- PcapSplitter는 소스 없이 바이너리만 있다. 열린 파일 상한(250개)과 역방향 재열기 실패는 실측과 합성 pcap 재현으로 확인한 동작이다(4.3). 소스 코드와 최신 PcapPlusPlus 버전에서는 확인하지 않았다.")
    (O / "CARDS_COVERAGE.md").write_text("\n".join(L) + "\n")

    code = {p.name: K.CC.sha256(p) for p in sorted(K.HERE.glob("*.py")) + [K.HERE / "run_all.sh", K.HERE / "README.md"] if p.exists()}
    ext = {n: subprocess.run(["git", "-C", str(p), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
           for n, p in K.REPOS.items()}
    K.write_json(O / "manifest.json", dict(
        code_sha256=code, external_repo_commits=ext,
        split_function_sha256=K.CC.sha256(K.PROJECT_ROOT / "repro/c0_cards_dataset/splits.py"),
        netfound_files_sha256={p: K.CC.sha256(K.PROJECT_ROOT / p) for p in (
            "pre_process_src/1_filter", "pre_process_src/2_pcap_splitting.sh", "pre_process_src/3_extract_fields.sh",
            "pre_process_src/3_field_extraction", "pre_process_src/Tokenize.py", "configs/DefaultConfigNoTCPOptions.json")},
        pcapsplitter_sha256=K.CC.sha256(K.PCAPPP_BIN / "PcapSplitter"),
        inputs=inp[["view", "stem", "records", "sha256"]].to_dict("records"),
        variants=K.VARIANTS))
    print("[done] report", flush=True)


if __name__ == "__main__":
    main()
