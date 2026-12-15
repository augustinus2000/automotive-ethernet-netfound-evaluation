"""C0-3: dataset checks from the packets parquet files -> results/c0_cards_dataset/03_*.csv

03_traces.csv     per trace: scenario, split roles, eval flags, capture date, duration, counts per view
03_pairing.csv    per trace: Rx/Tx pairing statistics, unpaired observations, Rx->Tx delay
03_imputed.csv    off-timeline (imputed) packets by trace / protocol / port / length / label
03_protocols.csv  protocol composition per group and view
03_addresses.csv  per trace: source MAC (all, incl. group-bit) / IPv6 inventory vs P1 train benign traces (pseudonym consistency)
03_splits.csv     traces, packets and duration per split role / evaluation set
"""
import json
from multiprocessing import Pool

import numpy as np
import pandas as pd

import cards_common as C
import pcapng as P
import splits as S

COLS = ["obs_idx", "ts_ns", "ts_ns_raw", "ts_imputed", "wirelen", "iface", "link", "direction", "propagation", "label",
        "malicious", "paired", "partner_idx", "rxtx_delay_ns", "v1", "v2", "inner_type", "ip_proto", "dport", "src_mac", "ip_src", "ip_ver"]


def pct(x, q):
    return float(np.percentile(x, q)) if len(x) else float("nan")


def by_if(d):
    """JSON {"Eth N propagation": count}, largest first."""
    g = d.groupby(["iface", "propagation"], observed=True).size().sort_values(ascending=False, kind="stable")
    return json.dumps({f"Eth {i} {p}": int(v) for (i, p), v in g.items()})


def one(row):
    pk = pd.read_parquet(C.packets_path(row["trace"]), columns=COLS)
    st = json.loads(C.packets_path(row["trace"]).with_suffix(".stats.json").read_text())
    groups = {(a, b): P.proto_group(a, b) for a, b in pk[["inner_type", "ip_proto"]].drop_duplicates().itertuples(index=False)}
    pk["proto"] = [groups[k] for k in zip(pk.inner_type, pk.ip_proto)]
    on = pk[~pk.ts_imputed]
    t = np.sort(on.ts_ns.to_numpy())
    rx, tx = pk.direction == "Rx", pk.direction == "Tx"
    v1, v2 = pk[pk.v1], pk[pk.v2]
    tr = dict(trace=row["trace"],
              capture_date=str(pd.to_datetime(t[0], utc=True).date()),
              start_utc=str(pd.to_datetime(t[0], utc=True)), duration_s=round((t[-1] - t[0]) / 1e9, 3),
              max_gap_s=round(float(np.diff(t).max()) / 1e9, 3),
              interfaces=",".join(f"Eth {i}" for i in sorted(pk.iface.unique())),
              n_obs=len(pk), n_rx=int(rx.sum()), n_tx=int(tx.sum()), n_v2=len(v2), n_v1=len(v1),
              malicious_obs=int(pk.malicious.sum()), malicious_v2=int(v2.malicious.sum()), malicious_v1=int(v1.malicious.sum()),
              benign_v2=int((~v2.malicious).sum()), benign_v1=int((~v1.malicious).sum()),
              n_imputed=int(pk.ts_imputed.sum()), n_imputed_v2=int(v2.ts_imputed.sum()))
    pr = pk[tx & pk.paired]
    d_us = pr.rxtx_delay_ns.to_numpy() / 1e3
    rxo, txo = pk[rx & ~pk.paired], pk[tx & ~pk.paired]
    assert (pk.obs_idx.to_numpy() == np.arange(len(pk))).all()
    rx_if_of_pair = pk.iface.to_numpy()[pr.partner_idx.to_numpy()]
    pair = dict(trace=row["trace"], comment_variants=st["comment_variants"],
                comment_fields_ok=st["comment_field_sets"] == [",".join(sorted(C.COMMENT_FIELDS))],
                block_types=json.dumps(st["block_types"], sort_keys=True), idbs=json.dumps(st["idbs"]),
                pairs=st["pairs"], pairs_win50ms=st["pairs_win50ms"], negative_delay_pairs=st["negative_delay_pairs"],
                pair_label_mismatch=st["pair_label_mismatch"],
                pairs_across_interfaces=int((rx_if_of_pair != pr.iface.to_numpy()).sum()),
                rx_only=len(rxo), rx_only_gptp=int((rxo.proto == "gPTP").sum()), rx_only_malicious=int(rxo.malicious.sum()),
                tx_only=len(txo), tx_only_benign=int((~txo.malicious).sum()), tx_only_malicious=int(txo.malicious.sum()),
                malicious_paired=int((pk.malicious & pk.paired).sum()), malicious_rx=int((pk.malicious & rx).sum()),
                tx_only_benign_by_iface=by_if(txo[~txo.malicious]), rx_only_non_gptp_by_iface=by_if(rxo[rxo.proto != "gPTP"]),
                delay_us_p50=round(pct(d_us, 50), 1), delay_us_p99=round(pct(d_us, 99), 1), delay_us_max=round(pct(d_us, 100), 1))
    imp = pk[pk.ts_imputed].groupby(["proto", "dport", "wirelen", "label", "direction"], observed=True).size().rename("n").reset_index()
    imp.insert(0, "trace", row["trace"])
    proto = []
    for view, d in (("V0_all", pk), ("V1_tx", v1), ("V2_merged", v2)):
        g = d.groupby(["proto", "malicious"]).size().rename("n").reset_index()
        g.insert(0, "view", view); g.insert(0, "trace", row["trace"])
        proto.append(g)
    b, m = pk[~pk.malicious], pk[pk.malicious]           # all source MACs (a spoofed source may carry the group bit)
    v6b, v6m = pk[(pk.ip_ver == 6) & ~pk.malicious], pk[(pk.ip_ver == 6) & pk.malicious]
    addr = dict(trace=row["trace"], benign_mac=set(b.src_mac), malicious_mac=set(m.src_mac),
                benign_ip6=set(v6b.ip_src), malicious_ip6=set(v6m.ip_src))
    return tr, pair, imp, pd.concat(proto), addr


def main():
    cat = S.assign_split_cards(C.catalog())
    with Pool(C.N_PROC) as pool:
        res = pool.map(one, cat.to_dict("records"))
    keep = ["trace", "curated_split", "category", "name", "driving", "location", "target", "variant", "activity",
            "p1_role", "p1plus_role", "eval_a_xspur", "eval_b_session", "eval_other_fp", "eval_attack_extra"]
    tr = cat[keep].merge(pd.DataFrame([r[0] for r in res]), on="trace")
    tr.to_csv(C.OUT_DIR / "03_traces.csv", index=False)
    pd.DataFrame([r[1] for r in res]).to_csv(C.OUT_DIR / "03_pairing.csv", index=False)
    pd.concat([r[2] for r in res]).to_csv(C.OUT_DIR / "03_imputed.csv", index=False)

    proto = pd.concat([r[3] for r in res]).merge(tr[["trace", "curated_split", "category"]], on="trace")
    proto["group"] = proto.curated_split + "/" + np.where(proto.category.isin(["benign", "ethernet"]), proto.category, "can_categories")
    pg = proto.groupby(["group", "view", "proto", "malicious"]).n.sum().reset_index()
    pg["share_of_group_view"] = (pg.n / pg.groupby(["group", "view"]).n.transform("sum")).round(6)
    pg.to_csv(C.OUT_DIR / "03_protocols.csv", index=False)

    # address inventory vs P1 train benign traces
    addr = {r[4]["trace"]: r[4] for r in res}
    ref_tr = tr[tr.p1_role == "train"].trace
    ref_mac = set().union(*[addr[t]["benign_mac"] for t in ref_tr])
    ref_ip6 = set().union(*[addr[t]["benign_ip6"] for t in ref_tr])
    rows = []
    for t in tr.trace:
        a = addr[t]
        grp = lambda xs: sum((x >> 40) & 1 for x in xs)
        rows.append(dict(trace=t, benign_src_mac=len(a["benign_mac"]), benign_src_mac_new=len(a["benign_mac"] - ref_mac),
                         benign_src_mac_groupbit=grp(a["benign_mac"]), malicious_src_mac_groupbit=grp(a["malicious_mac"]),
                         benign_src_ip6=len(a["benign_ip6"]), benign_src_ip6_new=len(a["benign_ip6"] - ref_ip6),
                         malicious_src_mac=len(a["malicious_mac"]), malicious_src_mac_new=len(a["malicious_mac"] - ref_mac),
                         malicious_src_ip6=len(a["malicious_ip6"]), malicious_src_ip6_new=len(a["malicious_ip6"] - ref_ip6)))
    ad = pd.DataFrame(rows)
    allb = [addr[t]["benign_mac"] for t in tr.trace]
    allip = [addr[t]["benign_ip6"] for t in tr.trace]
    ad.to_csv(C.OUT_DIR / "03_addresses.csv", index=False)
    pres = pd.DataFrame(
        [dict(kind="src_mac", addr=f"{x:012x}", n_traces=sum(x in s for s in allb), in_p1_train=x in ref_mac) for x in sorted(set().union(*allb))] +
        [dict(kind="src_ip6", addr=x, n_traces=sum(x in s for s in allip), in_p1_train=x in ref_ip6) for x in sorted(set().union(*allip))])
    pres.to_csv(C.OUT_DIR / "03_address_presence.csv", index=False)

    # split / evaluation-set summary (V2 counts)
    rows = []
    sets = [("P1", r, tr.p1_role == r) for r in ("train", "val", "test")] + \
           [("P1+", r, tr.p1plus_role == r) for r in ("train", "val", "test")] + \
           [("eval", f, tr[f]) for f in ("eval_a_xspur", "eval_b_session", "eval_other_fp", "eval_attack_extra")]
    for scheme, name, msk in sets:
        d = tr[msk]
        rows.append(dict(scheme=scheme, set=name, traces=len(d), benign_traces=int((d.category == "benign").sum()),
                         attack_traces=int((d.category == "ethernet").sum()), can_category_traces=int((~d.category.isin(["benign", "ethernet"])).sum()),
                         v2_benign=int(d.benign_v2.sum()), v2_malicious=int(d.malicious_v2.sum()),
                         v1_benign=int(d.benign_v1.sum()), v1_malicious=int(d.malicious_v1.sum()),
                         duration_s=round(d.duration_s.sum(), 1),
                         activities=json.dumps(d.activity.value_counts().sort_index().to_dict())))
    pd.DataFrame(rows).to_csv(C.OUT_DIR / "03_splits.csv", index=False)
    print("checks written:", sorted(p.name for p in C.OUT_DIR.glob("03_*.csv")))


if __name__ == "__main__":
    main()
