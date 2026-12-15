"""Map every subflow to original packet_idx, rebuild labels from packet labels, assign splits.

pktcap : packet sets are re-derived by calling the original module's get_bursts_from_flow_file() and
         re-applying its window logic (Tokenize_subflow_meta_pktcap.py:66-226). Every arrow row must match the
         re-derived (counts, bytes, iats, directions, start/end time, start/end burst, flow_duration) exactly.
fixed12: packet timestamps were recorded when the rows were built (01); checked against the rows here.
Label  : attack if >= 1 attack packet; attack types, majority attack type and attack ratio are recorded.
Split  : a subflow gets split X only if all its packets are in X (splits.assign_split); otherwise "boundary".
"""
import json
import re
from collections import Counter

import numpy as np
import pandas as pd
import pyarrow as pa

import sc_common as S
from importlib import import_module

B = import_module("01_build_subflows")
FLOW_NAME = re.compile(r".*-connection-(\w+)_(.+)_(\d+)-(.+)_(\d+)\.pcap\.\d+$")


def read_combined(dump, method):
    with pa.OSFile(str(S.arrow_dir(dump, method) / "combined.arrow"), "rb") as f:
        return pa.ipc.open_stream(f).read_all().to_pylist()


def pktcap_windows(m, ext_file):
    """Re-derive subflows of one flow file: {subflow_index: (fields, abs_rts list)}."""
    bursts, flow_dur = m.get_bursts_from_flow_file(str(ext_file))
    out = {}
    if bursts is None or bursts.empty:
        return out
    for sb in range(0, int(bursts["burstID"].max()) + 1, 12):
        base = bursts[(bursts["burstID"] >= sb) & (bursts["burstID"] < sb + 12)].copy()
        if base.empty:
            continue
        wins = []
        if len(base) > 72:
            base = base.sort_values("abs_rts").reset_index(drop=True)
            o_s, o_e = int(base["burstID"].min()), int(base["burstID"].max())
            for ps in range(0, len(base), 72):
                ch = base.iloc[ps:ps + 72].copy().reset_index(drop=True)
                ch["burstID"] = (ch.index // 6).astype(int)
                wins.append((ch, int(sb // 12) * 100000 + ps // 72, o_s, o_e))
        else:
            base["burstID"] = base["burstID"] - sb
            base = base.groupby("burstID").head(6).reset_index(drop=True)
            wins.append((base, int(sb // 12), int(sb), int(sb + int(base["burstID"].max()))))
        for w, idx, s_b, e_b in wins:
            g = w.groupby("burstID")
            st = g.agg({"IP_tl": "sum", "IAT": lambda x: int(round(x.iloc[0] / 1000)), "direction": "first"}).sort_index()
            out[idx] = (dict(counts=g.size().sort_index().tolist(), bytes=st["IP_tl"].tolist(), iats=st["IAT"].tolist(),
                             directions=[bool(x) for x in st["direction"]], start_time=int(w["abs_rts"].min()),
                             end_time=int(w["abs_rts"].max()), start_burst=s_b, end_burst=e_b,
                             flow_duration=int((w["abs_rts"].max() - w["abs_rts"].min()) / 1000)),
                        w["abs_rts"].astype(np.int64).tolist())
    return out


def subflow_rows(dump, method, rows, packet_ts, ts2idx, sp):
    att = sp.attack_type.to_numpy()
    split = sp.split.astype(str).to_numpy()
    flat, offs, recs = [], [0], []
    for i, (r, ts) in enumerate(zip(rows, packet_ts)):
        idx = np.array([ts2idx[t] for t in ts], dtype=np.int64)
        flat.append(idx)
        offs.append(offs[-1] + len(idx))
        a = att[idx - 1]
        sps = set(split[idx - 1])
        attacks = Counter(x for x in a if x != "Normal")
        iats = np.array(r["iats"][1:], dtype=float) if len(r["iats"]) > 1 else np.array([0.0])
        m5 = FLOW_NAME.match(r["source_file"])
        recs.append(dict(dump=dump, method=method, row=i, source_file=r["source_file"], subflow_index=r["subflow_index"],
                         dport=int(m5.group(5)), sport=int(m5.group(3)), n_packets=int(sum(r["counts"])),
                         n_packets_mapped=len(idx), n_bursts=len(r["counts"]),
                         duration_s=(r["end_time"] - r["start_time"]) / 1e9, bytes_sum=int(sum(r["bytes"])),
                         bytes_per_packet=sum(r["bytes"]) / max(sum(r["counts"]), 1),
                         iat_mean=float(iats.mean()), iat_std=float(iats.std()), iat_max=float(iats.max()),
                         fwd_burst_ratio=float(np.mean(r["directions"])),
                         n_attack=int(sum(attacks.values())), attack_ratio=sum(attacks.values()) / len(idx),
                         label="Abnormal" if attacks else "Normal",
                         attack_type=attacks.most_common(1)[0][0] if attacks else "Normal",
                         attack_types=",".join(sorted(attacks)) if attacks else "",
                         split=sps.pop() if len(sps) == 1 else "boundary",
                         first_t=float(sp.t_rel.to_numpy()[idx.min() - 1]), last_t=float(sp.t_rel.to_numpy()[idx.max() - 1])))
    return pd.DataFrame(recs), np.concatenate(flat), np.array(offs, dtype=np.int64)


def main():
    m = B.load_pktcap_module()
    tables, checks, cover, old_cmp = [], [], [], []
    for dump in S.DUMPS:
        df = S.C.load_dump(dump)
        sp = S.SP.assign_split(df, dump)
        kept1 = np.load(S.K1.kept_idx_path(dump))
        ts_k = df.ts_ns.to_numpy()[kept1 - 1]
        ts2idx = dict(zip(ts_k.tolist(), kept1.tolist()))
        for method in S.METHODS:
            rows = read_combined(dump, method)
            if method == "pktcap":
                der = {}
                for ext in sorted(S.extracted_dir(dump).iterdir()):
                    der[ext.name] = pktcap_windows(m, ext)
                bad, pts = 0, []
                for r in rows:
                    f, ts = der[r["source_file"]][r["subflow_index"]]
                    bad += int(any(r[k] != v for k, v in f.items()))
                    pts.append(ts)
                n_der = sum(len(v) for v in der.values())
                checks.append(dict(dump=dump, method=method, check="re-derived windows equal every arrow row",
                                   ok=bool(bad == 0 and n_der == len(rows)), detail=f"rows {len(rows):,}, re-derived {n_der:,}, mismatched {bad}"))
            else:
                pts = list(np.load(S.arrow_dir(dump, method) / "packet_ts.npy"))
                bad = sum(1 for r, ts in zip(rows, pts) if sum(r["counts"]) != len(ts) or r["start_time"] != min(ts) or r["end_time"] != max(ts) or len(ts) != S.FIXED_N)
                checks.append(dict(dump=dump, method=method, check=f"every row has exactly {S.FIXED_N} recorded packets matching counts/start/end",
                                   ok=bool(bad == 0), detail=f"rows {len(rows):,}, mismatched {bad}"))
            t, flat, offs = subflow_rows(dump, method, rows, pts, ts2idx, sp)
            np.savez(S.d(dump, "subflows", method, "packet_idx.npz"), flat=flat, offsets=offs)
            dup = len(flat) - len(np.unique(flat))
            checks.append(dict(dump=dump, method=method, check="each packet in at most one subflow; n_packets == mapped packets",
                               ok=bool(dup == 0 and (t.n_packets == t.n_packets_mapped).all()), detail=f"duplicated packets {dup}"))
            covered = np.zeros(len(df) + 1, bool)
            covered[flat] = True
            for cls in ("Normal", "C_D", "C_R"):
                mk = np.zeros(len(df) + 1, bool)
                mk[kept1] = True
                mk[1:] &= sp.attack_type.to_numpy() == cls
                cover.append(dict(dump=dump, method=method, cls=cls, stage1_packets=int(mk.sum()),
                                  in_subflows=int((mk & covered).sum()), dropped=int((mk & ~covered).sum())))
            tables.append(t)
            if method == "pktcap" and S.OLD["aligned_labels"][dump].exists():  # legacy comparison (skipped if absent)
                old = pd.read_csv(S.OLD["aligned_labels"][dump])
                j = t.merge(old, on=["source_file", "subflow_index"], how="outer", indicator=True)
                both = j[j._merge == "both"]
                old_cmp.append(dict(dump=dump, new_rows=len(t), old_rows=len(old), matched_keys=len(both),
                                    binary_label_equal=int((both.label == both.subflow_binary_label).sum()),
                                    attack_type_equal=int((both.attack_type == both.subflow_attack_type).sum()),
                                    attack_count_equal=int((both.n_attack == both.subflow_attack_count).sum()),
                                    packet_count_equal=int((both.n_packets == both.subflow_packet_count).sum())))
    allt = pd.concat(tables, ignore_index=True)
    allt.to_parquet(S.d("subflows.parquet"), index=False)
    pd.DataFrame(checks).to_csv(S.OUT_DIR / "02_mapping_checks.csv", index=False)
    pd.DataFrame(cover).to_csv(S.OUT_DIR / "02_packet_coverage.csv", index=False)
    pd.DataFrame(old_cmp or [dict(status="skipped: legacy artifacts from earlier runs are not distributed with the public release")]).to_csv(S.OUT_DIR / "02_old_label_comparison.csv", index=False)
    summ = allt.groupby(["method", "dump", "split", "label", "attack_type"]).size().reset_index(name="subflows")
    summ.to_csv(S.OUT_DIR / "02_subflow_counts.csv", index=False)
    print(pd.DataFrame(checks).to_string(index=False))
    print(pd.DataFrame(old_cmp).to_string(index=False))
    if not pd.DataFrame(checks).ok.all():
        raise SystemExit("mapping checks failed")


if __name__ == "__main__":
    main()
