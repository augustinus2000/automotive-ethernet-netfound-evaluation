"""C0 regression / cross-check tests -> results/c0_cards_dataset/04_tests.csv. Exits non-zero on any failure.

1. pcapng.py vs scapy PcapNgReader on the smallest extracted trace (bytes, timestamp, comment of every packet)
2. pcapng.py vs capinfos on every extracted trace (packet count, earliest / latest timestamp)
3. probe values (results/cards_probe) are reproduced
4. data premises used by the split and the views (pair labels, malicious only as unpaired Tx, CAN categories
   carry no malicious label, every off-timeline packet is a 106 B DoIP UDP/13400 benign packet)
5. split invariants (assign_split_cards)
"""
import json
import subprocess
import sys
import zipfile
from multiprocessing import Pool

import pandas as pd

import cards_common as C
import pcapng as P
import splits as S

ROWS = []


def check(name, expected, got):
    ok = bool(expected == got)
    ROWS.append(dict(check=name, expected=str(expected), got=str(got), ok=ok))


def scapy_check(path):
    from scapy.utils import PcapNgReader
    ours = []
    with open(path, "rb") as f:
        for ts, _, wl, fr, com in P.iter_packets(f):
            ours.append((ts, fr, com))
    n = bad_b = bad_t = bad_c = 0
    with PcapNgReader(str(path)) as rd:
        for i, pkt in enumerate(rd):
            ts, fr, com = ours[i]
            bad_b += bytes(pkt) != fr
            bad_t += int(pkt.time * 10**9) != ts
            sc = getattr(pkt, "comments", None) or []
            bad_c += "\n".join(c.decode() if isinstance(c, bytes) else c for c in sc) != com
            n += 1
    return n, len(ours), bad_b, bad_t, bad_c


def capinfos(trace):
    p = C.pcapng_path(trace)
    out = subprocess.run(["capinfos", "-T", "-r", "-c", "-a", "-e", "-S", str(p)], capture_output=True, text=True, check=True).stdout
    cols = out.strip().split("\t")
    pk = pd.read_parquet(C.packets_path(trace), columns=["ts_ns_raw"])
    first, last = round(float(cols[2]) * 1e6), round(float(cols[3]) * 1e6)
    return trace, int(cols[1]), len(pk), first, int(pk.ts_ns_raw.min()) // 1000, last, int(pk.ts_ns_raw.max()) // 1000


def main():
    cat = S.assign_split_cards(C.catalog())
    ext = cat[cat.category.isin(C.EXTRACT_CATS)]

    # 1. scapy
    small = ext.sort_values("file_size").iloc[0].trace
    n_sc, n_our, bb, bt, bc = scapy_check(C.pcapng_path(small))
    check(f"scapy {small}: packet count", n_sc, n_our)
    check("scapy: packets with different bytes / timestamp / comment", (0, 0, 0), (bb, bt, bc))

    # 2. capinfos
    with Pool(min(C.N_PROC, 8)) as pool:
        ci = pool.map(capinfos, ext.trace)
    check("capinfos: traces with different packet count", 0, sum(a != b for _, a, b, *_ in ci))
    check("capinfos: traces with different earliest/latest timestamp (us)", 0, sum((f != g) or (l != m) for *_, f, g, l, m in ci))

    # 3. probe values
    tr = pd.read_csv(C.OUT_DIR / "03_traces.csv").set_index("name")
    r = tr.loc["Ethernet-ReverseDriving-University-RearCamera-ReplaceRTP_3"]
    check("probe ReplaceRTP_3 benign / malicious / Rx / Tx / off-timeline",
          (831258, 21621, 434549, 418330, 8), tuple(int(x) for x in (r.n_obs - r.malicious_obs, r.malicious_obs, r.n_rx, r.n_tx, r.n_imputed)))
    r = tr.loc["Benign-SlowDriving-University-NA-NA_2"]
    check("probe Benign-SlowDriving_2 benign / malicious / Rx / Tx / off-timeline",
          (256163, 0, 132265, 123898, 12), tuple(int(x) for x in (r.n_obs - r.malicious_obs, r.malicious_obs, r.n_rx, r.n_tx, r.n_imputed)))

    # 4. premises
    pr = pd.read_csv(C.OUT_DIR / "03_pairing.csv").set_index("trace")
    tt = tr.reset_index().set_index("trace")
    check("all traces: comment has exactly the 6 fields", True, bool(pr.comment_fields_ok.all()))
    bt = [json.loads(b) for b in pr.block_types]
    check("all traces: blocks = 1 SHB + 1 IDB (linktype 1, us, no offset) + EPBs", (True, {"[[1, 1000000, 0]]"}),
          (all(set(b) == {"SHB", "1", "6"} and b["SHB"] == 1 and b["1"] == 1 for b in bt), set(pr.idbs)))
    check("pairs with different labels", 0, int(pr.pair_label_mismatch.sum()))
    check("pairs with Tx before Rx", 0, int(pr.negative_delay_pairs.sum()))
    check("malicious observations that are Rx or paired", (0, 0), (int(pr.malicious_rx.sum()), int(pr.malicious_paired.sum())))
    check("V2 rows = observations - pairs", True, bool((tt.n_v2 == tt.n_obs - pr.pairs.reindex(tt.index)).all()))
    check("malicious count equal in V0 / V1 / V2", True, bool(((tt.malicious_obs == tt.malicious_v1) & (tt.malicious_obs == tt.malicious_v2)).all()))
    can = tt[~tt.category.isin(["benign", "ethernet"])]
    check("CAN-category traces: malicious observations", 0, int(can.malicious_obs.sum()))
    check("benign-category traces: malicious observations", 0, int(tt[tt.category == "benign"].malicious_obs.sum()))
    check("ethernet-category traces with malicious observations", 11, int((tt[tt.category == "ethernet"].malicious_obs > 0).sum()))
    im = pd.read_csv(C.OUT_DIR / "03_imputed.csv")
    check("off-timeline packets: (proto, dport, wirelen, label) values", {("IPv6/UDP", 13400, 106, "benign")},
          set(map(tuple, im[["proto", "dport", "wirelen", "label"]].drop_duplicates().itertuples(index=False))))
    check("off-timeline packets total = sum per trace", int(tt.n_imputed.sum()), int(im.n.sum()))

    # 5. split invariants
    again = S.assign_split_cards(C.catalog())
    check("assign_split_cards deterministic", True, bool(again.equals(cat)))
    val = cat[cat.p1_role == "val"]
    check("P1 val: curated train benign traces", (2, {"train"}, {"benign"}), (len(val), set(val.curated_split), set(val.category)))
    check("P1 train: curated train benign traces", (10, {"train"}, {"benign"}),
          (int((cat.p1_role == "train").sum()), set(cat[cat.p1_role == "train"].curated_split), set(cat[cat.p1_role == "train"].category)))
    check("P1 test: 5 benign + 5 attack, curated test", (5, 5, {"test"}),
          (int(((cat.p1_role == "test") & (cat.category == "benign")).sum()), int(((cat.p1_role == "test") & (cat.category == "ethernet")).sum()),
           set(cat[cat.p1_role == "test"].curated_split)))
    check("P1+ train = P1 train + 30 curated train CAN-category traces; val/test unchanged",
          (40, True, True), (int((cat.p1plus_role == "train").sum()),
                             bool((cat[cat.p1_role.isin(["val", "test"])].p1plus_role == cat[cat.p1_role.isin(["val", "test"])].p1_role).all()),
                             bool((cat[cat.p1plus_role == "train"].category != "ethernet").all())))
    check("eval sets: a / b / other_fp / attack_extra traces", (10, 5, 18, 6),
          tuple(int(cat[f].sum()) for f in ("eval_a_xspur", "eval_b_session", "eval_other_fp", "eval_attack_extra")))
    check("no attack trace in any train/val role", 0, int(cat[(cat.category == "ethernet") & (cat.p1_role.isin(["train", "val"]) | cat.p1plus_role.isin(["train", "val"]))].shape[0]))

    df = pd.DataFrame(ROWS)
    df.to_csv(C.OUT_DIR / "04_tests.csv", index=False)
    print(df.to_string(index=False))
    if not df.ok.all():
        sys.exit(f"{(~df.ok).sum()} check(s) failed")


if __name__ == "__main__":
    main()
