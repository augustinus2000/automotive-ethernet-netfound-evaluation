"""Coverage tables for step C1 (all counts are packets of the view unless stated otherwise).

Groups (trace flags from splits.assign_split_cards, packet masks from splits.eval_masks; positive = malicious):
  train / val benign, (a) eval_a_xspur benign|malicious, (b) eval_b_session benign|malicious, per attack type
  (test traces), eval_attack_extra benign|malicious and per attack type (supplementary).
Rules for the models not run end to end (APPROX = differs from the original tool chain):
  YaTC     : connection flows (PcapSplitter, APPROX) -> read_MFR_bytes on the first 5 packets (run, 04).
             The original MFR_generator has no try around read_MFR_bytes: one exception aborts the whole run.
  NetMamba : connection flows (APPROX) -> first 5 packets; non-IPv4 packets become all-zero slots (checked
             against the run in 04). Only non-zero slots count as covered.
  "IPv6 처리 가정 상한" rows: first 5 packets of each connection flow regardless of IP version. NOT the original behaviour.
  ET-BERT  : rules as in step 1c (tshark -Y cleaning filter, frame.len > 80, flowcontainer TCP/UDP flows with >= 3
             packets, first 5 packets; pre-training corpus TCP only). IPv6 ICMPv6 behind extension headers counts as
             icmpv6 (tshark dissects through the chain). flowcontainer IPv6 support is ASSUMED (not verified).
"""
import ipaddress
import json

import numpy as np
import pandas as pd

import cc_common as K

O = K.OUT_DIR
NF = "netFound"
NF_FIX = "netFound 분할 보정 [원본 동작 아님]"
NF_STAGES = ("0 input", "1 filter", "2 split", "3 extract", "4 tokenize/default", "4 tokenize/larger")
PCOLS = ["obs_idx", "malicious", "wirelen", "ip_ver", "ip_proto", "inner_type", "n_vlan", "sport", "dport", "ts_ns",
         "ts_imputed", "ip_src", "ip_dst"]


def groups_of(row):
    """(group, class) cells a trace contributes to."""
    if row.role == "train":
        return [("train", "benign")]
    if row.role == "val":
        return [("val", "benign")]
    if row.role == "test":
        g = [("(a) eval_a_xspur", c) for c in ("benign", "malicious")]
        if row.eval_b_session:
            g += [("(b) eval_b_session", c) for c in ("benign", "malicious")] + [(f"(a)(b) {row.attack}", "malicious")]
        return g
    return [("eval_attack_extra", c) for c in ("benign", "malicious")] + [(f"extra {row.attack}", "malicious")]


def etbert_clean(pk, final_l4):
    it, pr = pk.inner_type.to_numpy(), pk.ip_proto.to_numpy()
    v4, v6 = it == 0x0800, it == 0x86DD
    l4 = np.where(v6, final_l4, pr)
    tu = (v4 | v6) & np.isin(l4, [6, 17])
    sp, dp = pk.sport.to_numpy(), pk.dport.to_numpy()
    ports = lambda ps: tu & (np.isin(sp, ps) | np.isin(dp, ps))
    reasons = dict(arp=it == 0x0806, icmp=v4 & (l4 == 1), icmpv6=v6 & (l4 == 58), igmp=v4 & (l4 == 2),
                   dns_mdns=ports([53, 5353]), stun=ports([3478]), dhcpv6=ports([546, 547]), dhcp=ports([67, 68]),
                   llmnr=ports([5355]), nbns=ports([137]), ntp=ports([123]))
    drop = np.zeros(len(pk), bool)
    for m in reasons.values():
        drop |= m
    reasons["frame_len_le_80"] = pk.wirelen.to_numpy() <= 80
    return ~drop & ~reasons["frame_len_le_80"], reasons, tu


def first_n(flow, mask, n):
    keep = np.zeros(len(mask), bool)
    idx = np.where(mask)[0]
    if len(idx):
        f = flow[idx]
        order = np.argsort(f, kind="stable")
        fs = f[order]
        start = np.r_[0, np.flatnonzero(np.diff(fs)) + 1]
        rank = np.arange(len(fs)) - np.repeat(start, np.diff(np.r_[start, len(fs)]))
        keep[idx[order[rank < n]]] = True
    return keep


def masks_for(row, view, pk, ex):
    """All stage / rule masks for one trace x view (over the view's input records)."""
    m = {}
    for model, sub in ((NF, view), (NF_FIX, f"{view}_nf_fixsplit")):
        p = K.DERIVED_DIR / "nfmap" / sub / f"{row.stem}.npz"
        if model == NF_FIX and view != "V2":
            continue
        nz = np.load(p)
        m[f"{model} | 0 input"] = np.ones(len(pk), bool)
        m[f"{model} | 1 filter"] = nz["s1"]
        m[f"{model} | 2 split"] = nz["flow"] >= 0
        m[f"{model} | 3 extract"] = nz["s3"]
        for v in ("default", "larger"):
            if f"s4_{v}" in nz:
                m[f"{model} | 4 tokenize/{v}"] = nz[f"s4_{v}"]
    if view == "V0":
        return m, None
    fz = np.load(K.DERIVED_DIR / view / "fm" / "map" / f"{row.stem}.npz")
    flow, pos = fz["flow"], fz["pos"]
    fl = pd.read_parquet(K.DERIVED_DIR / view / "fm" / "map" / f"{row.stem}_flows.parquet")
    misc = fl.misc.to_numpy()[flow]
    in_flow = ~misc
    v4 = pk.ip_ver.to_numpy() == 4
    yok = (fl.yatc_status == "ok").to_numpy()[flow]
    m["YaTC | TCP/UDP connection flow (approx)"] = in_flow
    m["YaTC | 원본: read_MFR_bytes 예외 없는 flow"] = in_flow & yok
    m["YaTC | 원본: + 앞 5패킷"] = in_flow & yok & (pos < K.FIRST_N)
    m["YaTC | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷"] = in_flow & (pos < K.FIRST_N)
    m["NetMamba | five-tuple flow (approx)"] = in_flow
    m["NetMamba | 원본: 앞 5패킷 중 0 아닌 슬롯(IPv4)"] = in_flow & (pos < K.FIRST_N) & v4
    m["NetMamba | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷"] = in_flow & (pos < K.FIRST_N)
    m["NetMamba | augment [기본 설정 아님]: 모든 IPv4 패킷"] = in_flow & v4
    clean, reasons, tu = etbert_clean(pk, ex["final_l4"][pk.obs_idx.to_numpy()])
    m["ET-BERT | cleaning filter (approx)"] = clean
    m["ET-BERT | packet-level: cleaned packets"] = clean
    tcpudp = clean & tu & in_flow
    cnt = pd.Series(flow[tcpudp]).value_counts()
    ge3 = tcpudp & np.isin(flow, cnt[cnt >= 3].index.to_numpy())
    m["ET-BERT | flow-level: + TCP/UDP flow (approx)"] = tcpudp
    m["ET-BERT | flow-level: + flow >= 3 packets"] = ge3
    m["ET-BERT | flow-level: + 앞 5패킷"] = first_n(flow, ge3, K.FIRST_N)
    l4 = np.where(pk.inner_type.to_numpy() == 0x86DD, ex["final_l4"][pk.obs_idx.to_numpy()], pk.ip_proto.to_numpy())
    m["ET-BERT | pre-training corpus: TCP only"] = clean & (l4 == 6) & in_flow
    for n in K.FRONT_N:
        m[f"front | connection flow 앞 {n}패킷"] = in_flow & (pos < n)
    m["front | connection flow 전체"] = in_flow
    aux = dict(flow=flow, pos=pos, fl=fl, reasons=reasons, etbert_flow5=m["ET-BERT | flow-level: + 앞 5패킷"])
    return m, aux


def count_cells(row, pk, masks):
    out = []
    mal = S_eval(pk, row)
    for g, c in groups_of(row):
        sel = mal if c == "malicious" else ~mal
        for name, mk in masks.items():
            model, rule = name.split(" | ", 1)
            out.append(dict(group=g, cls=c, model=model, rule=rule, total=int(sel.sum()), kept=int((sel & mk).sum())))
    return out


def S_eval(pk, row):
    em = K.S.eval_masks(pk, pd.Series(dict(eval_a_xspur=row.eval_a_xspur, eval_b_session=row.eval_b_session,
                                           eval_other_fp=False, eval_attack_extra=row.eval_attack_extra)))
    return em["positive"]


def attack_flow_rows(row, view, pk, masks, aux):
    """1b-style flow table: connection flows (FM split) that contain malicious packets."""
    mal = pk.malicious.to_numpy()
    flow, pos, fl = aux["flow"], aux["pos"], aux["fl"]
    t = pk.ts_ns.to_numpy()
    df = pd.DataFrame(dict(flow=flow, pos=pos, mal=mal, t=t,
                           nf_def=masks[f"{NF} | 4 tokenize/default"], nf_lg=masks[f"{NF} | 4 tokenize/larger"],
                           fx_def=masks.get(f"{NF_FIX} | 4 tokenize/default", np.zeros(len(pk), bool)),
                           fx_lg=masks.get(f"{NF_FIX} | 4 tokenize/larger", np.zeros(len(pk), bool)),
                           et5=aux["etbert_flow5"]))
    g = df.groupby("flow")
    agg = g.agg(packets=("mal", "size"), malicious=("mal", "sum"), t0=("t", "min"))
    agg = agg[agg.malicious > 0].join(fl.set_index("flow")[["file", "misc"]])
    md_ = df[df.mal].groupby("flow").agg(mal_pos_min=("pos", "min"), mal_pos_max=("pos", "max"), mal_t_first=("t", "min"),
                                          mal_nf_default=("nf_def", "sum"), mal_nf_larger=("nf_lg", "sum"),
                                          mal_nf_fix_default=("fx_def", "sum"), mal_nf_fix_larger=("fx_lg", "sum"),
                                          mal_first5=("pos", lambda p: int((p < K.FIRST_N).sum())),
                                          mal_etbert=("et5", "sum"))
    agg = agg.join(md_)
    fix_cols = ["mal_nf_fix_default", "mal_nf_fix_larger"]
    agg[fix_cols] = agg[fix_cols].astype("Int64")
    if f"{NF_FIX} | 4 tokenize/default" not in masks:      # the diagnostic run exists for V2 only
        agg[fix_cols] = pd.NA
    agg["mal_t_offset_s"] = (agg.mal_t_first - agg.t0) / 1e9
    agg["flow_type"] = np.where(agg.misc, "misc 파일(TCP/UDP 아님)",
                                np.where(agg.malicious == agg.packets, "공격만 있는 flow(새 5-tuple)", "benign과 섞인 flow"))
    agg["view"], agg["stem"], agg["role"], agg["attack"] = view, row.stem, row.role, row.attack
    return agg.reset_index().drop(columns=["t0", "mal_t_first"])


def info_loss(row, view, run, pk, masks):
    """netFound information loss (stage 3 = extracted flows). run: "nf" (original) or "nf_fixsplit" (diagnostic)."""
    sub = view if run == "nf" else f"{view}_{run}"
    model = NF if run == "nf" else NF_FIX
    fl = pd.read_parquet(K.DERIVED_DIR / "nfmap" / sub / f"{row.stem}_flows.parquet")
    nz = np.load(K.DERIVED_DIR / "nfmap" / sub / f"{row.stem}.npz")
    mal = pk.malicious.to_numpy()
    s3 = nz["s3"]
    flow = nz["flow"]
    ext_ok = fl.ext_proto.isin([1, 6, 17])
    dir_lost = (fl.n_ip == 2) & (fl.n_ip32 == 1) & (fl.records > 0)
    dl_flows = fl.flow[dir_lost].to_numpy()
    in_dl = np.isin(flow, dl_flows) & s3
    s4 = masks[f"{model} | 4 tokenize/default"]
    st = f"status_default" if "status_default" in fl else None
    no_rows = fl[(fl.records > 0) & fl[st].fillna("").str.startswith("no bursts (ValueError")] if st else fl.iloc[:0]
    ipv6_s3 = pk.ip_ver.to_numpy()[s3] == 6
    addrs = set(pk.ip_src.to_numpy()[s3][ipv6_s3]) | set(pk.ip_dst.to_numpy()[s3][ipv6_s3])
    return dict(view=view, run=run, stem=row.stem, role=row.role, attack=row.attack,
                eval_a=bool(row.eval_a_xspur), eval_b=bool(row.eval_b_session),
                ipv6_addrs=sorted(addrs),
                flows_extracted=int((fl.records > 0).sum()),
                dir_lost_flows=int(dir_lost.sum()), dir_lost_packets=int(in_dl.sum()),
                dir_lost_malicious=int((in_dl & mal).sum()), dir_lost_malicious_tokenized=int((in_dl & mal & s4).sum()),
                dir_lost_tcp_flows=int((dir_lost & (fl.ext_proto == 6)).sum()),
                exthdr_dropped_flows=int((~ext_ok & ~fl.misc & (fl.packets > 0)).sum()),
                exthdr_dropped_packets=int(fl.packets[~ext_ok & ~fl.misc].sum()),
                cut_flows=int((ext_ok & (fl.records < fl.packets)).sum()),
                cut_packets=int((fl.packets - fl.records)[ext_ok].sum()),
                split_not_written=int((nz["s1"] & (flow < 0)).sum()),
                split_not_written_malicious=int((nz["s1"] & (flow < 0) & mal).sum()),
                lost_at_extract_malicious=int((masks[f"{model} | 2 split"] & ~s3 & mal).sum()),
                gt2ip_flows_dropped_at_tokenize=len(no_rows),
                icmpv6_dropped_at_filter=int(((pk.ip_proto.to_numpy() == 58) & ~nz["s1"]).sum()),
                icmpv6_dropped_at_filter_malicious=int(((pk.ip_proto.to_numpy() == 58) & ~nz["s1"] & mal).sum()))


def main():
    tr = K.traces()
    cells, aflows, loss, xc, reasons, imputed = [], [], [], [], [], []
    for row in tr.itertuples():
        ex = np.load(K.DERIVED_DIR / "obs_extra" / f"{row.stem}.npz")
        full = K.load_packets(row.trace, PCOLS + ["v1", "v2"])
        for view in K.views_of(row):
            obs = np.load(K.map_path(view, row.stem))["obs_idx"]
            pk = full.iloc[obs].reset_index(drop=True)
            masks, aux = masks_for(row, view, pk, ex)
            for c in count_cells(row, pk, masks):
                c["view"] = view
                cells.append(c)
            for run in (("nf", "nf_fixsplit") if view == "V2" else ("nf",)):
                loss.append(info_loss(row, view, run, pk, masks))
            imputed.append(dict(view=view, stem=row.stem, imputed=int(pk.ts_imputed.sum()),
                                imputed_tokenized_default=int((pk.ts_imputed.to_numpy() & masks["netFound | 4 tokenize/default"]).sum())))
            if aux is None:
                continue
            aflows.append(attack_flow_rows(row, view, pk, masks, aux)) if row.attack else None
            fl = aux["fl"]
            # cross-check: NetMamba zero slots predicted (non-IPv4 among first 5) vs observed
            v4 = pk.ip_ver.to_numpy() == 4
            f5 = aux["pos"] < K.FIRST_N
            pred = pd.Series(~v4[f5]).groupby(aux["flow"][f5]).sum()
            obs_z = fl.set_index("flow").netmamba_zero_slots
            nm_ok = fl.netmamba_status == "ok"
            xc.append(dict(view=view, stem=row.stem, flows=len(fl),
                           yatc_ok=int((fl.yatc_status == "ok").sum()),
                           yatc_exceptions=json.dumps(fl.yatc_status[fl.yatc_status != "ok"].value_counts().to_dict()),
                           yatc_first5_only_false=int((fl.get("yatc_first5_only") == False).sum()),
                           netmamba_ok=int(nm_ok.sum()),
                           netmamba_exceptions=json.dumps(fl.netmamba_status[~nm_ok].value_counts().to_dict()),
                           netmamba_first5_only_false=int((fl.get("netmamba_first5_only") == False).sum()),
                           netmamba_zero_slot_rule_mismatch=int((pred.reindex(fl.flow[nm_ok]).fillna(0).to_numpy()
                                                                 != obs_z[nm_ok.to_numpy()].to_numpy()).sum()),
                           full_run_flows=int(fl.get("yatc_first5_only").notna().sum())))
            mal = pk.malicious.to_numpy()
            for k, r in aux["reasons"].items():
                reasons.append(dict(view=view, stem=row.stem, reason=k, benign=int((r & ~mal).sum()), malicious=int((r & mal).sum())))
        print("[analyze]", row.stem, flush=True)

    c = pd.DataFrame(cells).groupby(["view", "group", "cls", "model", "rule"], sort=False)[["total", "kept"]].sum().reset_index()
    c["keep_ratio"] = c.kept / c.total.replace(0, np.nan)
    c.to_csv(O / "05_coverage.csv", index=False)
    af = pd.concat([x for x in aflows if len(x)], ignore_index=True)
    af.to_parquet(K.DERIVED_DIR / "05_attack_flows.parquet", index=False)      # ~10^6 rows: derived only
    af.groupby(["view", "role", "attack", "flow_type"]).agg(
        flows=("flow", "size"), malicious=("malicious", "sum"), packets=("packets", "sum"),
        mal_first5=("mal_first5", "sum"), mal_nf_default=("mal_nf_default", "sum"), mal_nf_larger=("mal_nf_larger", "sum"),
        mal_nf_fix_default=("mal_nf_fix_default", "sum"), mal_nf_fix_larger=("mal_nf_fix_larger", "sum"),
        mal_etbert=("mal_etbert", "sum")).reset_index().to_csv(O / "05_attack_flows_summary.csv", index=False)
    af[(af.flow_type != "공격만 있는 flow(새 5-tuple)") & (af.packets > 2)].to_csv(O / "05_attack_flows_mixed.csv", index=False)
    xcd = pd.DataFrame(xc)
    xcd.to_csv(O / "05_fm_crosscheck.csv", index=False)
    pd.DataFrame(reasons).groupby(["view", "reason"])[["benign", "malicious"]].sum().reset_index().to_csv(O / "05_etbert_drop_reasons.csv", index=False)
    pd.DataFrame(imputed).to_csv(O / "05_imputed_ts.csv", index=False)

    # info loss summary per view x set
    L = pd.DataFrame(loss)
    rows = []
    sets = {"(a) eval_a_xspur": L.eval_a, "(b) eval_b_session": L.eval_b, "train": L.role == "train", "val": L.role == "val",
            "eval_attack_extra": L.role == "attack_extra"}
    for a in K.ATTACKS:
        sets[f"(a)(b) {a}"] = L.eval_b & (L.attack == a)
    for (view, run) in L[["view", "run"]].drop_duplicates().itertuples(index=False):
        for sname, sm in sets.items():
            d = L[(L.view == view) & (L.run == run) & sm]
            if not len(d):
                continue
            addrs = set().union(*d.ipv6_addrs)
            t32 = {ipaddress.ip_address(a).packed[:4] for a in addrs}
            r = dict(view=view, run=run, set=sname, ipv6_addresses=len(addrs), ipv6_after_32bit_truncation=len(t32))
            for col in L.columns[8:]:
                r[col] = int(d[col].sum())
            rows.append(r)
    pd.DataFrame(rows).to_csv(O / "05_netfound_info_loss.csv", index=False)
    L.drop(columns=["ipv6_addrs"]).to_csv(O / "05_netfound_info_loss_by_trace.csv", index=False)

    # TOW-IDS 1b vs CarDS (test split / eval (b), V2)
    fun = pd.read_csv(K.PROJECT_ROOT / "results/01b_netfound_funnel/02_funnel.csv")
    att = pd.read_csv(K.PROJECT_ROOT / "results/01b_netfound_funnel/02_attack_flows.csv")
    cmp_rows = []
    for dump in ("dump1", "dump2"):
        for a in ("C_D", "C_R"):
            f = fun[(fun.dump == dump) & (fun.split == "test") & (fun.cls == a)].set_index("stage")
            g = att[(att.dump == dump) & (att.attack == a)].groupby("flow_type").attack_packets.agg(["size", "sum"])
            ft = {k: f"{r['size']} flows / {r['sum']:,} pkts" for k, r in g.iterrows()}
            cmp_rows.append(dict(dataset=f"TOW-IDS {dump} test", attack=a, flow_type=json.dumps(ft, ensure_ascii=False),
                                 malicious=int(f.loc["0 raw", "total"]), filter=int(f.loc["1 filter", "kept"]),
                                 split=int(f.loc["2 split", "kept"]),
                                 tokenize_default=int(f.loc["4 tokenize/default", "kept"]),
                                 tokenize_larger=int(f.loc["4 tokenize/larger", "kept"])))
    for a in K.ATTACKS:
        g = f"(a)(b) {a}"
        q = c[(c.view == "V2") & (c.group == g) & (c.cls == "malicious")].set_index(["model", "rule"]).kept
        fa = af[(af.view == "V2") & (af.role == "test") & (af.attack == a)]
        cmp_rows.append(dict(dataset="CarDS test (V2)", attack=a,
                             flow_type=json.dumps({k: f"{r['size']} flows / {r['sum']:,} pkts" for k, r in
                                                   fa.groupby("flow_type").malicious.agg(["size", "sum"]).iterrows()}, ensure_ascii=False),
                             malicious=int(q[("netFound", "0 input")]), filter=int(q[("netFound", "1 filter")]),
                             tokenize_default=int(q[("netFound", "4 tokenize/default")]),
                             tokenize_larger=int(q[("netFound", "4 tokenize/larger")]),
                             split=int(q[("netFound", "2 split")]),
                             fixsplit_tokenize_default=int(q[(NF_FIX, "4 tokenize/default")]),
                             fixsplit_tokenize_larger=int(q[(NF_FIX, "4 tokenize/larger")]),
                             first5_connection=int(q[("front", "connection flow 앞 5패킷")])))
    cmp_df = pd.DataFrame(cmp_rows)
    for col in ("fixsplit_tokenize_default", "fixsplit_tokenize_larger", "first5_connection"):
        cmp_df[col] = cmp_df[col].astype("Int64")
    cmp_df.to_csv(O / "05_compare_towids_1b.csv", index=False)
    print("[done] analyze", flush=True)


if __name__ == "__main__":
    main()
