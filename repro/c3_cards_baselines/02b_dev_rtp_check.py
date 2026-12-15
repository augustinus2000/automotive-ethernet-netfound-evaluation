"""C3-2b: development check behind the R9 definition, on traces that no P1 role and no evaluation set uses
(curated train / CAN-category traces with the rear-camera RTP stream: p1_role 'none', p1plus_role 'train').

Per trace: SSRCs of the RTP rows (V2) on the UDP destination port(s) of the RTP streams learned from P1 train benign,
sequence-step counts and the RTP timestamp-step range. Shows that the SSRC changes between captures (RFC 3550: random
per session), so R9 compares SSRCs within a trace instead of against train.
Output: results/c3_cards_baselines/02b_dev_rtp_check.csv
"""
import collections
import importlib
import json
import zipfile

import numpy as np
import pandas as pd

import c3_common as S
import pcapng as PP

F = importlib.import_module("01_fields")


def main():
    learned = json.loads((S.OUT_DIR / "02_learned_V2.json").read_text())
    ports = sorted({int(k.split("|")[-1]) for k in learned["rtp_streams"]})
    cat = S.SP.assign_split_cards(S.C.catalog())
    dev = cat[(cat.p1_role == "none") & (cat.p1plus_role == "train")]
    rows = []
    ref = cat[cat.p1_role == "train"]
    for _, r in pd.concat([ref, dev]).iterrows():
        pk = pd.read_parquet(S.C.packets_path(r["trace"]), columns=["v2", "dport", "ip_proto"])
        sel = (pk.v2 & (pk.ip_proto == 17) & pk.dport.isin(ports)).to_numpy()
        if not sel.any():
            continue
        ssrc, steps, ts = collections.Counter(), collections.Counter(), []
        prev = None
        with zipfile.ZipFile(S.C.CARDS_DIR / r["zip"]) as z, z.open(r["member"]) as f:
            for i, (_, _, _, fr, _) in enumerate(PP.iter_packets(f, {})):
                if not sel[i]:
                    continue
                rtp = F.parse(fr)[4]
                if rtp is None:
                    continue
                ssrc[rtp[3]] += 1
                if prev is not None:
                    steps[(rtp[1] - prev[1]) % 65536] += 1
                    d = (rtp[2] - prev[2]) % (1 << 32)
                    ts.append(d - (1 << 32) if d >= (1 << 31) else d)
                prev = rtp
        ts = np.array(ts)
        rows.append(dict(trace=r["trace"], role="P1 train" if r["p1_role"] == "train" else "dev (unused)",
                         rtp_rows=sum(ssrc.values()), ssrcs=" ".join(str(k) for k, _ in ssrc.most_common()),
                         seq_steps=" ".join(f"{k}:{v}" for k, v in sorted(steps.items())),
                         ts_step_min=int(ts.min()) if len(ts) else None, ts_step_max=int(ts.max()) if len(ts) else None))
    pd.DataFrame(rows).to_csv(S.OUT_DIR / "02b_dev_rtp_check.csv", index=False)
    print(pd.DataFrame(rows).to_string())


if __name__ == "__main__":
    main()
