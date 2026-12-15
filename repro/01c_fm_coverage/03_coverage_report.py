"""Coverage of ET-BERT / YaTC / NetMamba preprocessing on TOW-IDS, per dump x split x class, and FM_COVERAGE.md.

Rules (from the public code, see FM_COVERAGE.md for file:line). APPROX = differs from the original tool chain.
  YaTC      : TCP/UDP connection flows (PcapSplitter, APPROX); read_MFR_bytes uses packet['IP'] (IPv4 only, other
              packets raise -> flow dropped); first 5 packets of each flow.
  NetMamba  : five-tuple flows (PcapSplitter instead of ShieldGPT splitter, APPROX); read_5hp_list: first 5 packets,
              non-IPv4 packets become all-zero slots (counted as "zero slot", not as covered); IPs set to 0.0.0.0.
  NetMamba augment (NOT the default setting): every packet of a flow enters a sliding 5-packet window.
  ET-BERT   : cleaning filter (open_dataset_deal.py:43, tshark -Y) reproduced as a rule (APPROX: port/EtherType based,
              Wireshark heuristics not reproduced; mDNS counted as dns);
              packet level = every cleaned packet (SplitCap -s packets 1); flow level = cleaned TCP/UDP flows with >= 3
              packets (flowcontainer, APPROX), first 5 packets; pre-training corpus = TCP only (vocab_process/main.py:168).
"""
import json

import numpy as np
import pandas as pd

import fm_common as F

O = F.OUT_DIR


def etbert_clean(df, sport, dport):
    """sport/dport: per packet, taken from the PcapSplitter flow name (covers IPv6, which the step-0 parser skips)."""
    it, pr = df.inner_type.to_numpy(), df.ip_proto.to_numpy()
    v4, v6 = it == 0x0800, it == 0x86DD
    udp_tcp = (v4 | v6) & np.isin(pr, [6, 17])
    ports = lambda ps: udp_tcp & (np.isin(sport, ps) | np.isin(dport, ps))
    drop = (it == 0x0806) | (v4 & (pr == 1)) | (v6 & (pr == 58)) | (v4 & (pr == 2)) \
        | ports([53, 5353]) | ports([3478]) | ports([546, 547]) | ports([67, 68]) | ports([5355]) | ports([137]) | ports([123])
    return ~drop & (df.wirelen.to_numpy() > 80), dict(
        arp=int((it == 0x0806).sum()), icmp=int((v4 & (pr == 1)).sum()), icmpv6=int((v6 & (pr == 58)).sum()),
        dns_mdns=int(ports([53, 5353]).sum()), dhcp=int(ports([67, 68]).sum()),
        frame_len_le_80=int((df.wirelen.to_numpy() <= 80).sum()))


def first_n_in_flow(flow_id, mask, n):
    """Among packets with mask, keep the first n per flow (file order = time order)."""
    keep = np.zeros(len(mask), bool)
    seen = {}
    for i in np.where(mask)[0]:
        f = flow_id[i]
        c = seen.get(f, 0)
        if c < n:
            keep[i] = True
        seen[f] = c + 1
    return keep, seen


def masks_for_dump(dump, flows, xchk):
    df = F.C.load_dump(dump)
    sp = F.SP.assign_split(df, dump)
    fm = np.load(F.DERIVED_DIR / dump / "flow_map.npz")
    flow_id, pos = fm["flow_id"][1:], fm["pos"][1:]
    fl = flows[flows.dump == dump].set_index("flow")
    misc = fl.misc.to_numpy()[flow_id]
    v4 = (df.inner_type.to_numpy() == 0x0800) & (df.ip_ver.to_numpy() == 4)
    xc = xchk[xchk.dump == dump].set_index("file")
    yatc_ok = np.array([xc.loc[f, "yatc_status"] == "ok" for f in fl.file])[flow_id]
    in_flow = ~misc
    m = {}
    m["YaTC: TCP/UDP flow (approx)"] = in_flow
    m["YaTC: + IPv4 flow (read_MFR_bytes ok)"] = in_flow & yatc_ok
    m["YaTC: + first 5 packets"] = in_flow & yatc_ok & (pos < F.FIRST_N)
    m["NetMamba: five-tuple flow (approx)"] = in_flow
    m["NetMamba: + first 5 packets (IPv4 = covered)"] = in_flow & (pos < F.FIRST_N) & v4
    zero_slots = in_flow & (pos < F.FIRST_N) & ~v4
    m["NetMamba augment [기본 설정 아님]: all packets (IPv4)"] = in_flow & v4
    pp = fl.file.str.extract(r"-connection-\w+_.+_(\d+)-.+_(\d+)\.pcap$").astype(float).fillna(-1).astype(int).to_numpy()
    sport, dport = pp[flow_id, 0], pp[flow_id, 1]
    clean, clean_cnt = etbert_clean(df, sport, dport)
    m["ET-BERT: cleaning filter (approx)"] = clean
    m["ET-BERT packet-level: cleaned packets"] = clean
    tcpudp = clean & np.isin(df.ip_proto.to_numpy(), [6, 17]) & np.isin(df.inner_type.to_numpy(), [0x0800, 0x86DD]) & in_flow
    cnt = pd.Series(flow_id[tcpudp]).value_counts()
    ge3 = tcpudp & np.isin(flow_id, cnt[cnt >= 3].index.to_numpy())
    m["ET-BERT flow-level: + TCP/UDP flow (approx)"] = tcpudp
    m["ET-BERT flow-level: + flow >= 3 packets"] = ge3
    m["ET-BERT flow-level: + first 5 packets"] = first_n_in_flow(flow_id, ge3, F.FIRST_N)[0]
    m["ET-BERT pre-training corpus: TCP only"] = clean & (df.ip_proto.to_numpy() == 6) & in_flow
    return sp, m, dict(zero_slots_netmamba=int(zero_slots.sum()), etbert_cleaning_drop_reasons=clean_cnt)


def coverage(sp, m, dump):
    rows = []
    split, cls = sp.split.astype(str).to_numpy(), sp.attack_type.to_numpy()
    for name, mask in m.items():
        for s in ("train", "val", "test", "excluded", "all"):
            ms = np.ones(len(sp), bool) if s == "all" else split == s
            for c in F.CLASSES + ("ALL",):
                mc = ms if c == "ALL" else ms & (cls == c)
                tot = int(mc.sum())
                rows.append(dict(variant=name, dump=dump, split=s, cls=c, total=tot, kept=int((mc & mask).sum()),
                                 keep_ratio=(mc & mask).sum() / tot if tot else np.nan))
    return rows


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join("" if (isinstance(v, float) and pd.isna(v)) else (fmt.format(v) if isinstance(v, (float, np.floating)) else str(v)) for v in r) + " |")
    return "\n".join(out)


def main():
    flows = pd.read_csv(O / "01_flows.csv")
    xchk = pd.read_csv(O / "02_code_crosscheck.csv")
    rows, extra = [], {}
    order = None
    for dump in F.DUMPS:
        sp, m, ex = masks_for_dump(dump, flows, xchk)
        order = list(m)
        rows += coverage(sp, m, dump)
        extra[dump] = ex
    cov = pd.DataFrame(rows)
    cov.to_csv(O / "03_coverage.csv", index=False)
    F.write_json(O / "03_extra.json", extra)

    # netFound reference rows (read-only from steps 1 / 1b)
    nf = pd.read_csv(F.PROJECT_ROOT / "results/01_coverage/02_coverage.csv")
    nf = nf[(nf.method == "netfound_filter")].assign(variant="netFound: 1_filter (step 1)")[["variant", "dump", "split", "cls", "total", "kept", "keep_ratio"]]
    fu = pd.read_csv(F.PROJECT_ROOT / "results/01b_netfound_funnel/02_funnel.csv")
    fu = fu[fu.stage == "4 tokenize/default"].assign(variant="netFound: + Tokenize default (step 1b)")[["variant", "dump", "split", "cls", "total", "kept", "keep_ratio"]]
    allc = pd.concat([nf, fu, cov], ignore_index=True)
    vorder = ["netFound: 1_filter (step 1)", "netFound: + Tokenize default (step 1b)"] + order

    t = allc[allc.split == "test"].copy()
    t["v"] = t.apply(lambda r: f"{r.kept:,} ({r.keep_ratio:.2%})" if r.total else "-", axis=1)
    test_tab = t.pivot_table(index=["variant", "dump"], columns="cls", values="v", aggfunc="first").reset_index()
    test_tab = test_tab[["variant", "dump"] + [c for c in F.CLASSES + ("ALL",)]]
    test_tab["variant"] = pd.Categorical(test_tab["variant"], vorder)
    test_tab = test_tab.sort_values(["variant", "dump"])
    tot = allc[(allc.split == "test")].groupby(["dump", "cls"]).total.first().unstack()[list(F.CLASSES) + ["ALL"]].reset_index()

    commits = {k: F.repo_commit(k) for k in F.REPOS}
    lines = [
        "# FM_COVERAGE — 다른 foundation model 전처리의 TOW-IDS 커버리지 (1c단계)",
        "",
        "이 파일은 `repro/01c_fm_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.",
        "",
        "## 범위와 방법",
        "",
        "- 모델 다운로드·실행 없음. 공개 전처리 코드만 읽음(코드만 clone, 읽기 전용): "
        + ", ".join(f"`{k}` {v[:7]}" for k, v in commits.items()) + " (`~/external/`).",
        "- 분할: `repro/00_dataset/splits.assign_split`. 비율 = 남은 패킷 / 원래 패킷. 모든 패킷은 원본 packet_idx로 매핑(1:1 확인).",
        "- **근사(원본과 다른 부분)**",
        "  - flow 분할: 세 모델의 원래 도구(ET-BERT `SplitCap.exe -s session`, NetMamba ShieldGPT `splitter -f five_tuple`, YaTC는 flow pcap 입력을 전제) 대신 "
        "`PcapSplitter -m connection`. TCP/UDP 연결별 파일 + 나머지 패킷 전부를 담은 파일(misc) 1개를 만든다. **misc 파일은 어느 모델에서도 flow로 쓰지 않는 것으로 계산**(YaTC는 예외로 중단, ET-BERT flowcontainer는 TCP/UDP만, NetMamba 논문은 non-IP 제외).",
        "  - ET-BERT 정리 필터(`data_process/open_dataset_deal.py:43`, tshark `-Y`): `not arp and not dns and not stun and not dhcpv6 and not icmpv6 and not icmp and not dhcp and not llmnr and not nbns and not ntp and not igmp and frame.len > 80` "
        "을 EtherType·IP protocol·포트·wire length 규칙으로 재현. Wireshark의 heuristic dissector는 재현하지 않음, mDNS(5353)는 dns로 셈.",
        "  - ET-BERT flow 특징(`flowcontainer`, tshark 필요)은 'TCP/UDP flow, 3패킷 이상, 앞 5패킷' 규칙으로 재현. tshark·SplitCap이 없어 ET-BERT 코드는 실행하지 않음.",
        "- **실제 코드로 교차 확인**: YaTC `data_process.read_MFR_bytes`, NetMamba `dataset/dataset_common.read_5hp_list`를 각 flow pcap에 실행(4절).",
        "- NetMamba augment 모드는 **기본 설정 아님**(`dataset_all.py`에서 CrossPlatform·ISCXTor2016에만 사용).",
        "- 모델별 입력에서의 바이트 범위(커버리지 계산에는 쓰지 않음): ET-BERT는 프레임 앞 38바이트(Ethernet 14 + IPv4 20 + 포트 4)를 고정 길이로 자름(`dataset_generation.py:144,199,205` `[76:]` 16진 문자 기준); "
        "YaTC·NetMamba는 `packet['IP']`부터 header 80 B + payload 240 B.",
        "",
        "## 1. test split에서 남는 패킷 수(비율)",
        "",
        "test 원래 패킷 수",
        "",
        md(tot, "{:,.0f}"),
        "",
        md(test_tab),
        "",
        "## 2. 단계별 남는 비율 (split = all)",
        "",
    ]
    a = allc[allc.split == "all"].pivot_table(index=["variant", "dump"], columns="cls", values="keep_ratio").reset_index()
    a = a[["variant", "dump"] + list(F.CLASSES) + ["ALL"]]
    a["variant"] = pd.Categorical(a["variant"], vorder)
    lines += [md(a.sort_values(["variant", "dump"])), "",
              "## 3. 기타",
              "",
              f"- NetMamba 기본 설정에서 입력 슬롯을 차지하지만 정보가 없는(0으로 채워지는) 비-IPv4 패킷 수: "
              + ", ".join(f"{d} {v['zero_slots_netmamba']}" for d, v in extra.items()) + " (IPv6 mDNS flow).",
              "- ET-BERT 정리 필터에서 걸리는 패킷 수(겹침 있음): " + "; ".join(f"{d} {v['etbert_cleaning_drop_reasons']}" for d, v in extra.items()),
              "",
              "## 4. 실제 전처리 코드 교차 확인",
              "",
              "flow pcap마다 원본 함수를 실행. `first5_only` = 전체 flow와 앞 5패킷만 담은 pcap의 출력이 같음. `zero_packet_slots` = 0으로만 채워진 패킷 자리 수. "
              f"augment 창 수는 패킷 수 ≤ 3000인 flow만 실행(그보다 큰 flow는 메모리 때문에 건너뛰고 규칙으로 계산).",
              "",
              md(xchk.drop(columns=["file"]).assign(file=xchk.file.str.replace(r".*-connection-", "", regex=True)), "{:.0f}"),
              "",
              "## 5. flow 파일",
              "",
              md(flows, "{:.0f}"),
              ]
    (O / "FM_COVERAGE.md").write_text("\n".join(lines) + "\n")
    F.write_json(O / "manifest.json", dict(
        generated_at=pd.Timestamp.now().isoformat(timespec="seconds"), repos={k: dict(path=str(F.REPOS[k]), commit=v) for k, v in commits.items()},
        splitter=str(F.PCAPSPLITTER), split_function_sha256=F.C.sha256(F.PROJECT_ROOT / "repro/00_dataset/splits.py"),
        inputs={str(F.K1.pcap_path(d)): F.C.sha256(F.K1.pcap_path(d)) for d in F.DUMPS}))
    print("[done]", O / "FM_COVERAGE.md")


if __name__ == "__main__":
    main()
