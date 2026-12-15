"""Coverage of each preprocessing method, cross-check of the netFound filter rule, E4 comparison."""
import json

import numpy as np
import pandas as pd

import cov_common as K

PROJECT = K.PROJECT_ROOT
E4_DIR = PROJECT / "outputs/tow_full_attack_analysis"     # read-only, old results
E4_REF = json.loads((K.HERE / "e4_reference.json").read_text())


def netfound_rule(df):
    """1_filter.cpp:67-84 restated on step-0 metadata.

    (a) IPv4Layer (after VLAN tags) or IPv6Layer present, and
    (b) packet is TCP, UDP or ICMP (pcpp::ICMP = ICMPv4).
    A fragmented IPv4 packet (MF set or offset > 0) is treated as having no L4 layer.
    """
    it = df.inner_type.to_numpy()
    proto = df.ip_proto.to_numpy()
    v4 = (it == 0x0800) & (df.ip_ver.to_numpy() == 4)
    frag = (df.ip_mf.to_numpy() == 1) | (df.ip_frag.to_numpy() > 0)
    v4_l4 = v4 & ~frag & np.isin(proto, [6, 17, 1])
    v6_l4 = (it == 0x86DD) & np.isin(proto, [6, 17])     # next header only (no extension headers here)
    return v4_l4 | v6_l4


def protocol_counts(df, dump):
    it, proto = df.inner_type.to_numpy(), df.ip_proto.to_numpy()
    v4 = it == 0x0800
    return dict(
        dump=dump, packets=len(df),
        ipv4=int(v4.sum()),
        ipv4_fragments=int((v4 & ((df.ip_mf.to_numpy() == 1) | (df.ip_frag.to_numpy() > 0))).sum()),
        ipv4_tcp=int((v4 & (proto == 6)).sum()), ipv4_udp=int((v4 & (proto == 17)).sum()),
        ipv4_icmp=int((v4 & (proto == 1)).sum()), ipv4_other_proto=int((v4 & ~np.isin(proto, [1, 6, 17])).sum()),
        ipv4_other_proto_values=str(sorted(set(proto[v4 & ~np.isin(proto, [1, 6, 17])].tolist()))),
        ipv6=int((it == 0x86DD).sum()),
        ipv6_next_header=str(dict(zip(*[x.tolist() for x in np.unique(proto[it == 0x86DD], return_counts=True)]))),
        vlan_tagged=int((df.n_vlan.to_numpy() > 0).sum()),
        ipv4_inside_vlan=int((v4 & (df.n_vlan.to_numpy() > 0)).sum()),
    )


def coverage(sp, dump):
    rows = []
    for m in K.METHODS:
        col = f"m_{m}"
        for split in ("train", "val", "test", "excluded", "all"):
            s = sp if split == "all" else sp[sp.split == split]
            for cls in K.CLASSES + ("ALL",):
                c = s if cls == "ALL" else s[s.attack_type == cls]
                tot, kept = len(c), int(c[col].sum())
                rows.append(dict(method=m, dump=dump, split=split, cls=cls, total=tot, kept=kept,
                                 dropped=tot - kept, keep_ratio=kept / tot if tot else np.nan))
    return rows


def lost_groups(sp, dump):
    rows = []
    for m in K.METHODS[1:]:
        for scope, s in (("all", sp), ("test", sp[sp.split == "test"])):
            lost = s[~s[f"m_{m}"]]
            g = lost.groupby(["protocol_group", "attack_type"]).size().reset_index(name="dropped")
            g.insert(0, "scope", scope)
            g.insert(0, "dump", dump)
            g.insert(0, "method", m)
            rows.append(g)
    return rows


def method_diff(df, sp, dump, a="netfound_filter", b="header_protocol"):
    d = sp.assign(ip_proto=df.ip_proto.to_numpy(), dport=df.dport.to_numpy())
    rows = []
    for which, m in ((f"{a}_only", d[f"m_{a}"] & ~d[f"m_{b}"]), (f"{b}_only", ~d[f"m_{a}"] & d[f"m_{b}"])):
        x = d[m]
        g = x.groupby(["protocol_group", "ip_proto", "dport", "wirelen", "attack_type", "split"], observed=True).size().reset_index(name="packets")
        g.insert(0, "kept_by", which)
        g.insert(0, "dump", dump)
        rows.append(g)
    return rows


def e4_compare(cov):
    rows = []
    for dump, split_name in (("dump1", "train"), ("dump2", "test")):
        old = pd.read_csv(E4_DIR / f"{split_name}_attack_protocol_filter_summary.csv")
        for _, o in old.iterrows():
            new = cov[(cov.method == "netfound_filter") & (cov.dump == dump) & (cov.split == "all") & (cov.cls == o.attack_type)].iloc[0]
            rows.append(dict(source=f"outputs/tow_full_attack_analysis/{split_name}_attack_protocol_filter_summary.csv",
                             dump=dump, cls=o.attack_type, e4_total=int(o.total), new_total=int(new.total),
                             e4_kept=int(o.netfound_keep), new_kept=int(new.kept), e4_keep_ratio=float(o.keep_ratio),
                             new_keep_ratio=float(new.keep_ratio),
                             match=int(o.total) == int(new.total) and int(o.netfound_keep) == int(new.kept)))
        tot = cov[(cov.method == "netfound_filter") & (cov.dump == dump) & (cov.split == "all") & (cov.cls == "ALL")].iloc[0]
        ref = E4_REF[dump]
        rows.append(dict(source="PROJECT_AUDIT.md §2.2 E4 / Table 1 (e4_reference.json)", dump=dump, cls="ALL",
                         e4_total=ref["raw_packets"], new_total=int(tot.total), e4_kept=ref["ip_centric_kept"], new_kept=int(tot.kept),
                         e4_keep_ratio=np.nan, new_keep_ratio=float(tot.keep_ratio),
                         match=ref["raw_packets"] == int(tot.total) and ref["ip_centric_kept"] == int(tot.kept)))
        nrm = cov[(cov.method == "netfound_filter") & (cov.dump == dump) & (cov.split == "all") & (cov.cls == "Normal")].iloc[0]
        rows.append(dict(source="PROJECT_AUDIT.md §2.2 E4 (e4_reference.json, 4 decimals)", dump=dump, cls="Normal",
                         e4_total=np.nan, new_total=int(nrm.total), e4_kept=np.nan, new_kept=int(nrm.kept),
                         e4_keep_ratio=ref["normal_keep_ratio_4dp"], new_keep_ratio=float(nrm.keep_ratio),
                         match=round(float(nrm.keep_ratio), 4) == ref["normal_keep_ratio_4dp"]))
    return pd.DataFrame(rows)


def main():
    K.OUT_DIR.mkdir(parents=True, exist_ok=True)
    cross, pcounts, cov, lost, diff = [], [], [], [], []
    for dump in K.DUMPS:
        print(f"[load] {dump}", flush=True)
        df, sp = K.load_split_with_methods(dump)
        rule = netfound_rule(df)
        actual = sp.m_netfound_filter.to_numpy()
        cross.append(dict(dump=dump, rule_keep_actual_keep=int((rule & actual).sum()), rule_keep_actual_drop=int((rule & ~actual).sum()),
                          rule_drop_actual_keep=int((~rule & actual).sum()), rule_drop_actual_drop=int((~rule & ~actual).sum()),
                          mismatches=int((rule ^ actual).sum())))
        if (rule ^ actual).any():
            sp.loc[rule ^ actual, ["dump", "packet_idx", "protocol_group", "wirelen", "attack_type"]].to_csv(
                K.OUT_DIR / f"02_crosscheck_mismatches_{dump}.csv", index=False)
        pcounts.append(protocol_counts(df, dump))
        cov += coverage(sp, dump)
        lost += lost_groups(sp, dump)
        diff += method_diff(df, sp, dump)
    covdf = pd.DataFrame(cov)
    covdf.to_csv(K.OUT_DIR / "02_coverage.csv", index=False)
    pd.DataFrame(cross).to_csv(K.OUT_DIR / "02_netfound_rule_crosscheck.csv", index=False)
    pd.DataFrame(pcounts).to_csv(K.OUT_DIR / "02_protocol_counts.csv", index=False)
    pd.concat(lost).to_csv(K.OUT_DIR / "02_dropped_by_protocol_group.csv", index=False)
    pd.concat(diff).to_csv(K.OUT_DIR / "02_netfound_vs_header_protocol.csv", index=False)
    if E4_DIR.exists():
        e4_compare(covdf).to_csv(K.OUT_DIR / "02_e4_comparison.csv", index=False)
    else:  # public release: comparison with legacy results is skipped
        pd.DataFrame([dict(status="skipped: legacy artifacts from earlier runs are not distributed with the public release")]).to_csv(K.OUT_DIR / "02_e4_comparison.csv", index=False)
    print("[done] analysis CSVs written", flush=True)


if __name__ == "__main__":
    main()
