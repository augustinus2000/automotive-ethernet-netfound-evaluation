"""C3-1: header fields the C0 parquet does not have, re-parsed from the frame bytes (streamed from the curated zips).

data/derived/c3_cards_baselines/fields/<curated_split>/<category>/<name>.parquet   one row per pcapng EPB (file order)
  obs_idx      0-based position in the pcapng file (= C0 parquet obs_idx; alignment verified by h_frame)
  tcp_flags    TCP flag byte (header byte 13), -1 if not TCP
  tcp_window   TCP window field, -1 if not TCP
  tcp_opts     TCP option kinds in order, '-'-joined (e.g. "2-4-8-1-3"), "" if none / not TCP
  pl_hash      blake2b-64 of the L4 payload (IP length field bounds it, so Ethernet padding is excluded);
               for non-IP frames the bytes after the Ethernet/VLAN header; 0 if empty
  rtp_v2       UDP payload >= 12 B whose first two bits are version 2 and payload type not 72-76 (RTCP)
  rtp_pt, rtp_seq, rtp_ts, rtp_ssrc   RTP header fields when rtp_v2, else -1
results/c3_cards_baselines/01_fields.csv   per trace: observations, alignment check, TCP / RTP-candidate counts
"""
import struct
import zipfile
from multiprocessing import Pool

import numpy as np
import pandas as pd

import c3_common as S
import pcapng as PP

C = S.C
ETH_IPV4, ETH_IPV6 = 0x0800, 0x86DD
VLAN_TPIDS = (0x8100, 0x88A8)


def parse(fr):
    """Return (tcp_flags, tcp_window, tcp_opts, pl_hash, rtp tuple or None)."""
    flags = win = -1
    opts = ""
    rtp = None
    if len(fr) < 14:
        return flags, win, opts, 0, rtp
    et = struct.unpack_from(">H", fr, 12)[0]
    p = 14
    while et in VLAN_TPIDS and len(fr) >= p + 4:
        et = struct.unpack_from(">H", fr, p + 2)[0]
        p += 4
    q = ip_end = None
    proto = -1
    if et == ETH_IPV4 and len(fr) >= p + 20:
        proto = fr[p + 9]
        ip_end = min(p + struct.unpack_from(">H", fr, p + 2)[0], len(fr))
        if struct.unpack_from(">H", fr, p + 6)[0] & 0x1FFF == 0:
            q = p + (fr[p] & 0x0F) * 4
    elif et == ETH_IPV6 and len(fr) >= p + 40:
        proto = fr[p + 6]
        ip_end = min(p + 40 + struct.unpack_from(">H", fr, p + 4)[0], len(fr))
        q = p + 40                      # extension headers are not followed (same as C0 decode)
    if q is None:
        pl = fr[p:] if ip_end is None else fr[p:ip_end]
        return flags, win, opts, S.h64(pl) if pl else 0, rtp
    if proto == 6 and len(fr) >= q + 20:
        doff = (fr[q + 12] >> 4) * 4
        flags = fr[q + 13]
        win = struct.unpack_from(">H", fr, q + 14)[0]
        kinds, i, end = [], q + 20, min(q + doff, len(fr))
        while i < end:
            k = fr[i]
            kinds.append(str(k))
            if k == 0:
                break
            if k == 1:
                i += 1
                continue
            if i + 1 >= end or fr[i + 1] < 2:
                kinds.append("bad")
                break
            i += fr[i + 1]
        opts = "-".join(kinds)
        pl = fr[q + doff:ip_end]
    elif proto == 17 and len(fr) >= q + 8:
        pl = fr[q + 8:ip_end]
        # RTP candidate: version 2; payload types 72-76 are RTCP (RFC 5761 demultiplexing rule)
        if len(pl) >= 12 and pl[0] >> 6 == 2 and not 72 <= (pl[1] & 0x7F) <= 76:
            rtp = (pl[1] & 0x7F, struct.unpack_from(">H", pl, 2)[0], struct.unpack_from(">I", pl, 4)[0],
                   struct.unpack_from(">I", pl, 8)[0])
    else:
        pl = fr[q:ip_end]
    return flags, win, opts, S.h64(pl) if pl else 0, rtp


def build(row):

    hf = pd.read_parquet(C.packets_path(row["trace"]), columns=["h_frame"]).h_frame.to_numpy()
    cols = {k: [] for k in ("tcp_flags", "tcp_window", "tcp_opts", "pl_hash", "rtp_v2", "rtp_pt", "rtp_seq", "rtp_ts", "rtp_ssrc")}
    mism = 0
    n = 0
    with zipfile.ZipFile(C.CARDS_DIR / row["zip"]) as z, z.open(row["member"]) as f:
        for _, _, _, fr, _ in PP.iter_packets(f, {}):
            if n >= len(hf) or S.h64(fr) != hf[n]:
                mism += 1
            fl, wi, op, ph, rtp = parse(fr)
            cols["tcp_flags"].append(fl); cols["tcp_window"].append(wi); cols["tcp_opts"].append(op); cols["pl_hash"].append(ph)
            cols["rtp_v2"].append(rtp is not None)
            for k, v in zip(("rtp_pt", "rtp_seq", "rtp_ts", "rtp_ssrc"), rtp or (-1, -1, -1, -1)):
                cols[k].append(v)
            n += 1
    df = pd.DataFrame({k: (np.asarray(v, dtype=np.int64) if k not in ("tcp_opts", "rtp_v2") else
                           np.asarray(v, dtype=bool) if k == "rtp_v2" else v) for k, v in cols.items()})
    df.insert(0, "obs_idx", np.arange(n, dtype=np.int64))
    out = S.fields_path(row["trace"])
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    return dict(trace=row["trace"], observations=n, c0_observations=len(hf), h_frame_mismatch=mism,
                tcp=int((df.tcp_flags >= 0).sum()), rtp_v2_candidates=int(df.rtp_v2.sum()))


def main():
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    cat = S.catalog()
    rows = sorted(cat.to_dict("records"), key=lambda r: -r["file_size"])
    out = []
    with Pool(S.N_PROC) as pool:
        for r in pool.imap_unordered(build, rows):
            print(r, flush=True)
            out.append(r)
    df = pd.DataFrame(out).sort_values("trace").reset_index(drop=True)
    df.to_csv(S.OUT_DIR / "01_fields.csv", index=False)
    bad = df[(df.observations != df.c0_observations) | (df.h_frame_mismatch > 0)]
    if len(bad):
        raise SystemExit(f"field table not aligned with C0 parquet:\n{bad}")


if __name__ == "__main__":
    main()
