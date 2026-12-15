"""Regression test for the official split: AERO Table II must be reproduced exactly.

Run:  python test_splits.py      (also works with pytest)
Writes results/00_dataset/07_split_test.csv.
"""
import numpy as np
import pandas as pd

import common as C
import splits as S


def check_dump(dump):
    df = C.load_dump(dump)
    sp = S.assign_split(df, dump)
    rows, problems = [], []

    # invariants that make "time base = first packet" and "test end = last packet - 5 s"
    # equivalent to the AERO original (which computes both after length filtering)
    if not sp.keep_length.iloc[0]:
        problems.append("first packet is not length-kept (time base would differ from AERO)")
    if not sp.keep_length.iloc[-1]:
        problems.append("last packet is not length-kept (test end would differ from AERO)")
    # AERO original shifts the 2nd..nth packet of each duplicate timestamp by +1 ms (on the full pcap,
    # before filtering) and re-sorts. That must not move a length-kept packet into another split.
    t = sp.t_rel.to_numpy()
    shifted = np.where(df.ts_ns.duplicated(keep="first").to_numpy() & sp.keep_length.to_numpy())[0]
    for k in shifted:
        moved = S.assign_split(df.assign(t_rel=np.where(np.arange(len(df)) == k, t + 0.001, t)), dump).split.iloc[k]
        if moved != sp.split.iloc[k]:
            problems.append(f"duplicate-timestamp shift moves packet {k + 1} from {sp.split.iloc[k]} to {moved}")
    rows_dup = [dict(dump=dump, packet_idx=int(k + 1), t_rel=float(t[k]), split=str(sp.split.iloc[k])) for k in shifted]
    bounds = [v for r in S.SPLIT_RANGES[dump].values() for v in r if v is not None] + [sp.attrs["test_end"]]
    if any(np.isclose(t, b, rtol=0, atol=1e-9).any() for b in bounds):
        problems.append("a packet lies exactly on a split boundary (closure would matter)")
    if len(sp) != len(df) or not np.array_equal(sp.packet_idx.to_numpy(), np.arange(1, len(df) + 1)):
        problems.append("split output does not cover every packet in original order")

    got = S.table2_counts(sp, "keep_length")
    for r in C.REF["aero_table2"]:
        if r["dump"] != dump:
            continue
        b, i = int(got.loc[r["split"], "benign"]), int(got.loc[r["split"], "intrusion"])
        rows.append(dict(dump=dump, split=r["split"], benign=b, intrusion=i, paper_benign=r["benign"],
                         paper_intrusion=r["intrusion"], ok=(b == r["benign"] and i == r["intrusion"])))
        if not rows[-1]["ok"]:
            problems.append(f"{r['split']}: benign {b} vs {r['benign']}, intrusion {i} vs {r['intrusion']}")
    split_sizes = sp.split.value_counts().reindex(list(S.SPLIT_NAMES)).to_dict()
    return rows, problems, split_sizes, sp.attrs["test_end"], rows_dup


def run():
    all_rows, all_problems, info = [], [], {}
    for dump in ("dump1", "dump2"):
        rows, problems, sizes, test_end, dups = check_dump(dump)
        all_rows += rows
        all_problems += [f"{dump}: {p}" for p in problems]
        info[dump] = dict(split_sizes_all_packets=sizes, test_end=round(test_end, 6), aero_dup_shifted_kept_packets=dups)
    out = pd.DataFrame(all_rows)
    C.OUT_DIR.mkdir(parents=True, exist_ok=True)
    out.to_csv(C.OUT_DIR / "07_split_test.csv", index=False)
    return out, all_problems, info


def test_table2_reproduced_with_keep_length():
    out, problems, _ = run()
    assert not problems, problems
    assert len(out) == 6 and out.ok.all()


if __name__ == "__main__":
    out, problems, info = run()
    print(out.to_string(index=False))
    print(info)
    if problems:
        raise SystemExit("FAILED:\n  " + "\n  ".join(problems))
    print("OK: AERO Table II reproduced (12/12 cells) with keep_length")
