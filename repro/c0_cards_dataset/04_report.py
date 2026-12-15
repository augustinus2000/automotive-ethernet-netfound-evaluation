"""C0-4: results/c0_cards_dataset/CARDS_DATASET.md + manifest.json (deterministic: no run time, no git head)."""
import json
import platform
import sys

import numpy as np
import pandas as pd

import cards_common as C
import splits as S

O = C.OUT_DIR


def md(df, floatfmt="{:,.1f}"):
    def f(v):
        if isinstance(v, (bool, np.bool_)):
            return "예" if v else ""
        if isinstance(v, (int, np.integer)):
            return f"{v:,}"
        if isinstance(v, (float, np.floating)):
            return "" if np.isnan(v) else floatfmt.format(v)
        return str(v)
    head = "| " + " | ".join(map(str, df.columns)) + " |\n|" + "---|" * len(df.columns) + "\n"
    return head + "".join("| " + " | ".join(f(v) for v in r) + " |\n" for r in df.itertuples(index=False))


def short(name):
    return (name.replace("Benign-", "").replace("Ethernet-", "").replace("Standstill-", "SS-")
            .replace("University-", "Uni-").replace("DrivingSchool-", "DS-"))


def main():
    inp = pd.read_csv(O / "01_inputs.csv")
    ext = pd.read_csv(O / "01_extract.csv")
    tr = pd.read_csv(O / "03_traces.csv")
    pr = pd.read_csv(O / "03_pairing.csv")
    im = pd.read_csv(O / "03_imputed.csv")
    pg = pd.read_csv(O / "03_protocols.csv")
    ad = pd.read_csv(O / "03_addresses.csv")
    ap = pd.read_csv(O / "03_address_presence.csv")
    sp = pd.read_csv(O / "03_splits.csv")
    te = pd.read_csv(O / "04_tests.csv")
    m = tr.merge(pr, on="trace").merge(ad, on="trace")
    m["group"] = m.curated_split + "/" + np.where(m.category.isin(["benign", "ethernet"]), m.category, "CAN 분류")
    is_att = m.category == "ethernet"
    L = []
    w = L.append

    w("# CARDS_DATASET — CarDS Ethernet 데이터 검증과 분할 정의 (C0)\n")
    w("- 재현: `bash repro/c0_cards_dataset/run_all.sh` (약 3분, 16 프로세스). 이 문서와 `results/c0_cards_dataset/`의 CSV는 모두 이 스크립트가 만든다.")
    w("- 입력: CarDS curated(TU Darmstadt tudatalib, handle 5080), `nested_zips/{train,test}_Ethernet.zip`. 읽기 전용.")
    w("- 라이선스: CC-BY-SA-4.0. 인용: Hellemans et al., ACSAC 2025. 가공 데이터를 공개 배포하면 CC-BY-SA 4.0을 적용한다. 파생 데이터(`data/derived/c0_cards_dataset/`, 약 11 GB)는 git에 넣지 않는다.")
    w("- MAC·IP 주소, ICMP, 메타데이터 헤더는 데이터 제공자가 가명 처리했다.")
    w("- 범위: Ethernet 트래픽. 76개 trace를 모두 파싱하고, benign과 ethernet 분류 28개 trace는 pcapng로 풀어 둔다(C1용).\n")

    w("## 1. 입력과 압축 해제\n")
    w(md(inp[["file", "size", "sha256", "crc32", "same_as_curated_member"]].rename(columns={"same_as_curated_member": "curated.zip 내부와 같음"})))
    w(f"\n- 풀어 둔 trace: {len(ext)}개, {ext.file_size.sum() / 1e9:.2f} GB. 위치는 `data/derived/c0_cards_dataset/pcapng/<curated split>/<분류>/<이름>.pcapng`. "
      f"zip 항목과 CRC32가 같다: {int(ext.crc_match.sum())}/{len(ext)} (`01_extract.csv`).")
    w("- 패킷 표: 76개 trace 각각에 대해 `data/derived/c0_cards_dataset/packets/<...>.parquet`(관측 1행)과 `.stats.json`. 열 정의는 `repro/c0_cards_dataset/02_packets.py` 머리말에 있다.\n")

    w("## 2. pcapng 형식과 파서 검증\n")
    w("- 모든 trace의 블록은 SHB 1개, IDB 1개(linktype 1 = Ethernet, µs, offset 없음), EPB(패킷)뿐이다.")
    w("- 모든 EPB에 comment가 있고, 필드는 `Interface, Direction, Port, Propagation, Origin, Label` 6개로 고정이다. `Label`은 `benign` 또는 `malicious`다.")
    w("- 0단계 파서(`repro/00_dataset/common.py`)는 고치지 않았다. C0 전용 스트리밍 리더 `pcapng.py`를 새로 만들었다(IPv6 주소·포트 포함).")
    w("  - 여러 section, big-endian, 2진 `if_tsresol`, `if_tsoffset`도 구현했다. 다만 CarDS에는 이런 경우가 없어서 검증하지 않았다.")
    w("- 교차 검증(`04_tests.csv`, 11절):")
    w("  - scapy `PcapNgReader`와 모든 패킷의 바이트·timestamp·comment가 같다(가장 작은 trace).")
    w("  - capinfos와 패킷 수, 첫·마지막 timestamp가 같다(28개 trace).")
    w("  - probe 수치(`results/cards_probe`)를 재현한다.\n")

    w("## 3. 라벨: 분류별 malicious 패킷\n")
    cat_sum = m.groupby(["curated_split", "category"]).agg(traces=("trace", "size"), observations=("n_obs", "sum"),
                                                          malicious=("malicious_obs", "sum"),
                                                          traces_with_malicious=("malicious_obs", lambda x: int((x > 0).sum()))).reset_index()
    w(md(cat_sum))
    w("\n- **ethernet 외 분류(CAN 대상 공격 7종)의 Ethernet trace에는 malicious 패킷이 0개다.** 이 분류들의 Ethernet 트래픽은 라벨상 전부 benign이다.")
    w("- 공격 유형은 파일 이름에만 있다. ethernet 분류 trace 11개는 모두 malicious를 포함한다.\n")

    w("## 4. Rx/Tx 중복 관측과 view 정의\n")
    w("### 4.1 관측 구조\n")
    w("- 링크마다 인라인 장치가 있다. 프레임을 한 포트에서 받고(`Direction: Rx`, `(received)`) 다른 포트로 내보낸다(`Tx`, `(relayed)`). 그래서 같은 프레임이 두 번 기록된다.")
    w(f"- 쌍 판정 기준(`02_packets.pair`):")
    w(f"  - 바이트가 같고, 같은 링크이며, 같은 전파 방향이다.")
    w(f"  - Tx가 Rx보다 {C.PAIR_WIN_NS // 10**6} ms 이내에 뒤에 온다(FIFO).")
    w(f"  - 공격 trace에서는 공격 장치가 한 링크를 두 인터페이스로 나눈다. 그래서 `{C.LINK_OF_IFACE}`를 같은 링크로 본다.")
    tot = pr[["pairs", "pairs_win50ms", "pair_label_mismatch", "negative_delay_pairs"]].sum()
    w(f"- 쌍 {int(tot.pairs):,}개를 찾았다. 창을 50 ms로 넓혀도 {int(tot.pairs_win50ms):,}개로 같다.")
    w(f"- **쌍 안에서 라벨이 다른 경우는 {int(tot.pair_label_mismatch)}건이다.** Tx가 Rx보다 앞선 경우도 {int(tot.negative_delay_pairs)}건이다.\n")
    g = m.groupby("group")[["n_obs", "pairs", "rx_only", "rx_only_gptp", "tx_only", "tx_only_benign", "tx_only_malicious", "malicious_obs", "malicious_paired", "malicious_rx"]].sum().reset_index()
    w(md(g))
    w("\n- **malicious 관측은 전부 짝이 없는 Tx다.** Rx인 malicious는 "
      f"{int(m.malicious_rx.sum())}개이고, 짝이 있는 malicious는 {int(m.malicious_paired.sum())}개다. 공격 장치가 Tx 쪽에서 주입하기 때문이다.")
    w(f"- 짝 없는 Rx {int(m.rx_only.sum()):,}개 중 {int(m.rx_only_gptp.sum()):,}개가 gPTP다(link-local이라 중계되지 않는다). gPTP가 아닌 짝 없는 Rx가 100개 이상인 trace의 인터페이스별 내역은 아래와 같다.\n")
    big = m[m.rx_only - m.rx_only_gptp >= 100][["group", "name", "rx_only_non_gptp_by_iface"]].copy()
    big["name"] = big.name.map(short)
    big["top"] = big.rx_only_non_gptp_by_iface.map(lambda s: ", ".join(f"{k}: {v:,}" for k, v in list(json.loads(s).items())[:2]))
    w(md(big[["group", "name", "top"]]))
    w("\n  - ReplaceRTP에서는 `Eth 8 ECU --> GWE (received)`에 몰려 있다. 카메라가 보낸 원본을 공격 장치가 중계하지 않고 malicious 프레임으로 바꾼 것으로 해석한다.")
    w("  - 다른 benign/CAN trace에서는 trace마다 수천 개 수준이다. 원인은 확인하지 않았다(12절).\n")
    tob = m[m.tx_only_benign >= 100][["group", "name", "tx_only_benign", "tx_only_benign_by_iface"]].copy()
    tob["name"] = tob.name.map(short)
    tob["by_iface"] = tob.tx_only_benign_by_iface.map(lambda s: ", ".join(f"{k}: {v:,}" for k, v in json.loads(s).items()))
    small = m[(m.tx_only_benign > 0) & (m.tx_only_benign < 100)]
    w(f"- 짝 없는 benign Tx는 아래 {len(tob)}개 trace에 100개 이상 있다. 그 밖에 {len(small)}개 trace에 1–{int(small.tx_only_benign.max()) if len(small) else 0}개씩 있다.\n")
    w(md(tob[["group", "name", "tx_only_benign", "by_iface"]]))
    w("\n  - ReplaceRTP_3을 빼면 모두 `Eth 6 ECU --> GWE (relayed)`다. 같은 방향의 Rx 기록이 빠진 것으로 보인다.\n")
    w("### 4.2 view (결정)\n")
    w("| view | 정의 | 용도 |\n|---|---|---|")
    w("| V0 | 모든 관측(`parquet` 전체) | 진단 전용 |")
    w("| **V2 병합** | `v2 == True`: 쌍은 1행(**Tx 관측 = Tx 시각**), 짝 없는 관측은 그대로 | **주 기준** |")
    w("| V1 Tx만 | `v1 == True`: Tx 관측 | 민감도 분석 |")
    w("| (V3 Rx만) | — | malicious가 0%만 남으므로 쓰지 않는다 |")
    w("\n- V2에서 쌍의 시각은 항상 Tx 시각이다. malicious는 모두 Tx 관측이다. 따라서 benign 쌍에 Rx 시각을 쓰면 '시각의 출처'가 라벨과 엮인다.")
    w(f"- 남는 차이: V2에서 짝 없는 Rx(benign만 있음, 예: gPTP)는 Rx 시각을 갖는다. 이런 행은 V2 행 중 {int(m.rx_only.sum()):,}/{int(m.n_v2.sum()):,}개다. V1에는 이런 행이 없다.\n")

    w("## 5. 이상 timestamp (off-timeline)\n")
    imp = im.groupby(["proto", "dport", "wirelen", "label"]).n.sum().reset_index()
    w(f"- trace 중앙값에서 1일 넘게 떨어진 패킷: {int(tr.n_imputed.sum()):,}개, {int((tr.n_imputed > 0).sum())}/{len(tr)} trace.\n")
    w(md(imp))
    w("\n- **모두 DoIP(UDP 13400), 106 B, benign 패킷이고, 이 종류의 패킷은 전부 off-timeline이다.** 날짜는 2026-03-12다.")
    w("  - 가명 처리할 때 DoIP 메타데이터를 다시 쓰면서 timestamp가 다시 찍힌 것으로 추정한다. 원인은 데이터 저자 확인이 필요하다.")
    w("  - 파일 안의 위치는 주 timeline과 맞는다.")
    w("- 처리(결정, T2):")
    w("  - `ts_ns`는 파일 순서상 바로 앞 on-timeline 패킷의 시각으로 둔다. `ts_imputed = True`로 표시하고, 원래 값은 `ts_ns_raw`에 남긴다.")
    w("  - Rx/Tx 쌍 판정은 `ts_ns_raw`로 한다.")
    w("  - 시간 기반 지표는 보정 패킷을 뺀 민감도 분석도 함께 보고한다.")
    gap = tr.loc[tr.max_gap_s.idxmax()]
    w(f"- 따로 있는 실제 공백: `{gap['name']}`의 {gap.max_gap_s:,.0f} s(전체 {gap.duration_s:,.0f} s). 그대로 둔다.\n")

    w("## 6. 가명 주소의 일관성\n")
    mac = ap[ap.kind == "src_mac"]
    ip6 = ap[ap.kind == "src_ip6"]
    w(f"- 송신 MAC(benign 관측, 76개 trace 전체): {len(mac)}개. 그중 P1 train에 있는 것은 {int(mac.in_p1_train.sum())}개다. "
      f"이 {int(mac.in_p1_train.sum())}개가 나오는 trace 수는 {int(mac[mac.in_p1_train].n_traces.min())}–{int(mac[mac.in_p1_train].n_traces.max())}개다.")
    w(f"- 송신 IPv6(benign): {len(ip6)}개. 그중 P1 train에 있는 것은 {int(ip6.in_p1_train.sum())}개다. 76개 trace 전부에 나오는 것은 {int((ip6.n_traces == len(tr)).sum())}개다.")
    w("- **같은 장치는 trace가 달라도 같은 가명을 갖는다.** 2025-02~04 캡처와 2025-09 캡처 사이에서도 같다. 따라서 '처음 보는 주소' 규칙은 가명 처리 때문에 무효가 되지는 않는다.")
    w(f"- 가명 MAC은 I/G(그룹) 비트를 보존하지 않는다. benign 송신 MAC {len(mac)}개 중 {sum((int(x, 16) >> 40) & 1 for x in mac.addr)}개가 그룹 비트를 켜고 있다. 그래서 그룹 비트는 이상 신호로 쓰지 않는다.\n")
    a = m[is_att][["curated_split", "name", "benign_src_mac_new", "benign_src_ip6_new", "malicious_src_mac", "malicious_src_mac_new",
                   "malicious_src_ip6", "malicious_src_ip6_new"]].copy()
    a["name"] = a.name.map(short)
    w("P1 train benign trace(10개)에 없는 주소를 '새 주소'로 센다.\n")
    w(md(a))
    att = m[is_att]
    w(f"\n- malicious 패킷 중에 새 송신 MAC이 있는 공격 trace: {int((att.malicious_src_mac_new > 0).sum())}/{len(att)}.")
    w(f"- malicious 송신 IPv6가 전부 이미 알려진 주소인 trace(IP 스푸핑): {int((att.malicious_src_ip6_new == 0).sum())}/{len(att)}. 이런 trace에서는 IP 기준 새 주소 규칙이 공격을 놓친다.")
    nb = att[(att.benign_src_mac_new > 0) | (att.benign_src_ip6_new > 0)]
    w(f"- benign 패킷에도 새 주소가 나오는 공격 trace: {len(nb)}개({', '.join(short(n) for n in nb.name)}). 이것은 오탐 원인이 된다.")
    other = m[~is_att]
    w(f"- 공격 trace가 아닌 65개 trace에서 P1 train에 없는 송신 주소: MAC {int(other.benign_src_mac_new.sum())}개, IPv6 {int(other.benign_src_ip6_new.sum())}개(trace별 합).\n")

    w("## 7. trace별 요약\n")
    w("`curated split / 분류` 순서다. 패킷 수는 V2 기준이다. CAN 분류는 7절 끝에 묶어서 적는다.\n")
    t7 = m[m.category.isin(["benign", "ethernet"])][["curated_split", "category", "name", "activity", "p1_role", "capture_date",
                                                    "duration_s", "n_obs", "n_v2", "benign_v2", "malicious_v2", "n_v1", "n_imputed"]].copy()
    t7["name"] = t7.name.map(short)
    w(md(t7))
    cs = m[~m.category.isin(["benign", "ethernet"])].groupby(["curated_split", "category"]).agg(
        traces=("trace", "size"), duration_s=("duration_s", "sum"), n_obs=("n_obs", "sum"), n_v2=("n_v2", "sum"),
        malicious=("malicious_obs", "sum"), date_from=("capture_date", "min"), date_to=("capture_date", "max")).reset_index()
    w("\nCAN 분류(Ethernet은 benign만 있음):\n")
    w(md(cs))
    w("\n프로토콜 구성(V2, 그룹 내 비율 %):\n")
    p2 = pg[pg.view == "V2_merged"].groupby(["group", "proto"]).n.sum().unstack(0).fillna(0)
    p2 = (100 * p2 / p2.sum()).round(2).reset_index()
    w(md(p2, "{:.2f}"))
    w("\n- 트래픽은 거의 전부 IPv6다. IPv4와 AVTP는 사실상 없다. C1에서 FM 전처리가 IPv6를 지원하는지가 핵심이다.\n")

    w("## 8. 분할 (`splits.assign_split_cards`)\n")
    w("- **X-SPUR 목록 미공개로 curated 분할 사용.**")
    w("  - X-SPUR Table III의 trace 수(Train-Huge 38, Train 27, Validation 6, Test benign 5)는 curated benign 분류(train 12, test 5)로는 맞출 수 없다.")
    w("  - CAN 분류 trace를 넣으면 수는 맞출 수 있지만, trace 목록이 없으므로 같은 분할로 재현할 수 없다.")
    w("- trace 단위로 나눈다. 학습과 검증에는 benign trace만 쓰고, 검증 trace는 학습 trace와 다르다. 패킷 단위로 제외하는 구간은 없다.")
    w(f"- val 규칙: curated train benign 12개 중 `sha256(파일 이름)` 순으로 앞의 {S.N_VAL}개. 결과를 보기 전에 정했다.\n")
    w(md(sp.drop(columns=["v1_benign", "v1_malicious"])))
    w("\n### 8.1 val 시나리오 구성\n")
    sc = m[m.category == "benign"][["curated_split", "name", "driving", "activity", "p1_role", "duration_s", "benign_v2", "tx_only_benign"]].copy()
    sc["name"] = sc.name.map(short)
    w(md(sc.sort_values(["p1_role", "name"])))
    val = m[m.p1_role == "val"]
    w(f"\n- val {len(val)}개: {', '.join(f'{short(n)}({a})' for n, a in zip(val.name, val.activity))}.")
    if len(val) > 1 and (val.activity.nunique() == 1 or val.driving.nunique() == 1):
        w("- **val이 한 시나리오로 치우쳤다.** 조정안: 주행(`driving != Standstill`) 1개와 정차 1개를 각각 sha256 순 첫 번째로 고른다.")
    else:
        w("- 주행 상태와 활동이 서로 달라서 **한 시나리오로 치우치지 않았다.** 규칙을 조정하지 않는다.")
    bt = m[(m.category == "benign")]
    acts = lambda r: json.dumps(bt[bt.p1_role == r].activity.value_counts().sort_index().to_dict())
    w("- 남는 점:")
    w(f"  - 역할별 benign 활동 구성: train {acts('train')}, val {acts('val')}, test {acts('test')}. test에 없는 활동이 train/val에는 있다.")
    lv = val[val.tx_only_benign > 0]
    if len(lv):
        w(f"  - val의 {', '.join(short(n) for n in lv.name)}에는 짝 없는 benign Tx가 있다(4.1). 그래서 V1과 V2의 val 표본 수가 다르다.")
    w("- P1+는 민감도 분석 전용이다. train에 curated train CAN 분류 30개를 더하고, val과 test는 P1과 같다.\n")
    w("### 8.2 평가 집합\n")
    w("| 플래그 | 내용 |\n|---|---|")
    w("| `eval_a_xspur` | (a) X-SPUR 방식: test benign 5개 + test 공격 5개의 모든 패킷 |")
    w("| `eval_b_session` | (b) 같은 세션: test 공격 trace 5개 안의 benign과 malicious |")
    w("| `eval_other_fp` | 다른 세션 정상 트래픽의 오탐: curated test CAN 분류 18개(P1·P1+ 모두 학습에 안 씀) |")
    w("| `eval_attack_extra` | curated train 공격 trace 6개(학습에 안 씀). 보조 결과로 따로 보고 |")
    w("\n- 패킷 마스크는 `splits.eval_masks(pk, trace_row)`로 얻는다. 양성은 `malicious`다.")
    w("- Nmap FIN scan과 REST API crash는 curated test에만 있다. 이상 탐지는 공격을 학습하지 않으므로 이것은 문제가 되지 않는다.\n")

    w("## 9. 세션 교란 요인\n")
    w("공격 trace와 나머지 trace는 캡처 세션이 다르다. 아래 차이는 라벨과 거의 완전히 겹친다.\n")
    s9 = m.groupby("group").agg(traces=("trace", "size"), date_from=("capture_date", "min"), date_to=("capture_date", "max"),
                               interfaces=("interfaces", lambda x: " / ".join(sorted(set(x)))),
                               delay_p50_us=("delay_us_p50", "median"), delay_p99_us_min=("delay_us_p99", "min"),
                               delay_p99_us_max=("delay_us_p99", "max"), pairs_across_interfaces=("pairs_across_interfaces", "sum")).reset_index()
    w(md(s9))
    att, oth = m[is_att], m[~is_att]
    only = sorted(set(",".join(att.interfaces).split(",")) - set(",".join(oth.interfaces).split(",")), key=lambda s: int(s.split()[1]))
    tot_b = int(m.n_obs.sum() - m.malicious_obs.sum())
    w(f"\n1. **캡처 시기**: 공격 trace {len(att)}개는 {att.capture_date.min()}~{att.capture_date.max()}에 캡처됐다. "
      f"나머지 {len(oth)}개는 {oth.capture_date.min()}~{oth.capture_date.max()}에 캡처됐다. 두 기간은 겹치지 않는다.")
    w(f"2. **공격 trace에만 있는 인터페이스**: {', '.join(only)}. 공격 장치가 링크를 둘로 나눈 것이다(링크 사이 쌍 `pairs_across_interfaces`는 공격 trace에만 있다: "
      f"{int(att.pairs_across_interfaces.sum()):,} vs {int(oth.pairs_across_interfaces.sum()):,}).")
    w(f"3. **Rx→Tx 지연(99분위)**: 공격 trace {att.delay_us_p99.min():,.0f}–{att.delay_us_p99.max():,.0f} µs, 나머지 {oth.delay_us_p99.min():,.0f}–{oth.delay_us_p99.max():,.0f} µs. "
      "공격 장치를 거친 링크에서 지연이 생긴다.")
    w(f"4. **짝 없는 Tx**: malicious {int(m.malicious_obs.sum()):,}개는 모두 짝 없는 Tx다. benign 중 짝 없는 Tx는 {int(m.tx_only_benign.sum()):,}/{tot_b:,}개다(4.1).")
    w("\n- 따라서 C2·C3에서는 (a) X-SPUR 방식(`eval_a_xspur`)과 (b) 같은 세션(`eval_b_session`)을 모두 보고한다.")
    w("- (b)에서는 benign과 malicious가 같은 캡처 세션에서 나온다. 그래서 1–3번 요인이 trace 단위 차이로 지표에 섞이지 않는다.")
    w("- 패킷 단위 차이(인터페이스, 짝 여부, Rx→Tx 지연)는 (b)에도 남는다. 이것은 10절의 제외 목록으로 막는다.")
    w("- `eval_other_fp`는 다른 세션(2025-02~04) 정상 트래픽에서의 오탐을 잰다.\n")

    w("## 10. 탐지 특징에서 반드시 뺄 항목\n")
    w("- pcapng comment 필드 전체: `Interface`, `Direction`, `Port`, `Propagation`, `Origin`, `Label`(parquet 열 `interface, direction, port, propagation, origin, label, malicious`)")
    w("- 인터페이스 번호와 링크: `iface`, `link`, `iid`")
    w("- 쌍 정보: `paired`, `partner_idx`, `frame_id`, `v1`, `v2`(view 선택에만 쓴다)")
    w("- Rx→Tx 지연: `rxtx_delay_ns`")
    w("- timestamp 보정 표시: `ts_imputed`, `ts_ns_raw`")
    w("- 캡처 날짜·세션: 절대 시각(`ts_ns`의 날짜), trace 이름, curated split, 분류, 시나리오 열")
    w("\n시간 기반 특징은 trace 안의 상대 시각이나 간격으로만 만들고, 보정 패킷을 뺀 민감도 분석을 함께 보고한다.\n")

    w("## 11. 테스트 (`04_tests.csv`)\n")
    w(f"{int(te.ok.sum())}/{len(te)} 통과.\n")
    w(md(te[["check", "expected", "got", "ok"]]))

    w("\n## 12. 미해결 사항\n")
    w("- DoIP 패킷 timestamp가 다시 찍힌 원인(데이터 저자 확인 필요).")
    w("- 일부 trace에서 `Eth 6 ECU --> GWE` Rx 기록이 빠진 원인, 그리고 benign/CAN trace에서 gPTP가 아닌 짝 없는 Rx가 생기는 원인.")
    w("- X-SPUR Table III의 trace 목록(미공개).")
    w("- Origin 필드의 생성 방식. malicious는 모두 `unknown`이다. 특징에서 뺐으므로 결과에는 영향이 없다.")
    (O / "CARDS_DATASET.md").write_text("\n".join(L) + "\n")

    code = sorted(p for p in (C.REPO / "repro/c0_cards_dataset").glob("*") if p.suffix in (".py", ".sh"))
    man = dict(inputs=inp[["file", "size", "sha256"]].to_dict("records"),
               split_function_sha256=C.sha256(C.REPO / "repro/c0_cards_dataset/splits.py"),
               code_sha256={p.name: C.sha256(p) for p in code},
               settings=dict(OFF_TIMELINE_NS=C.OFF_TIMELINE_NS, PAIR_WIN_NS=C.PAIR_WIN_NS, PAIR_WIN_DIAG_NS=C.PAIR_WIN_DIAG_NS,
                             LINK_OF_IFACE={str(k): v for k, v in C.LINK_OF_IFACE.items()}, N_VAL=S.N_VAL),
               val_traces=sorted(val.trace), extracted_traces=len(ext), packet_tables=len(tr),
               python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__)
    (O / "manifest.json").write_text(json.dumps(man, indent=2, ensure_ascii=False) + "\n")
    print("report:", O / "CARDS_DATASET.md")
    if not te.ok.all():
        sys.exit("tests failed")


if __name__ == "__main__":
    main()
