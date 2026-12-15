"""Write the per-trace tool inputs, record the input -> obs_idx map, and run the pre-flight resource check.

V2 / V1 : classic pcap (linktype 1, us) holding the view's observations in pcapng file order. The timestamp is the
          C0 `ts_ns` (off-timeline DoIP packets imputed). pcapng comments (labels, interface, direction) are not
          written, so no tool can see them.
V0      : hard link to the C0 pcapng itself (diagnostic "as-is" input, eval sets (a)/(b) traces only).
Checks  : every written record equals the C0 observation (blake2b-64 = parquet h_frame, caplen, wirelen, ts).
Pre-flight: PcapSplitter -m connection keeps one open file per connection. The number of connection files per trace
          is estimated from the parquet 5-tuples and compared with `ulimit -n`, free inodes and free disk
          (free inodes / bytes vary per run: written to DERIVED_DIR/01_preflight_runtime.json, not to results/).
Also saved per observation: IPv6 first next-header and final upper-layer protocol (extension-header chain walk).
"""
import os
import resource
import shutil
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd

import cc_common as K

INODE_FACTOR = 6          # files per connection over all runs: nf split+extract (V2, V1), fm split (V2, V1), V0 split+extract


def est_connections(pk):
    """PcapSplitter -m connection: one file per TCP/UDP 5-tuple (both directions), one misc file for the rest."""
    tu = pk.ip_proto.isin([6, 17]) & pk.ip_ver.isin([4, 6])
    a = pk.ip_src.fillna("") + "|" + pk.sport.astype(str)
    b = pk.ip_dst.fillna("") + "|" + pk.dport.astype(str)
    key = np.where(a < b, a + ">" + b, b + ">" + a) + "|" + pk.ip_proto.astype(str)
    return int(pd.Series(key[tu.to_numpy()]).nunique()) + int((~tu).any())


def one(args):
    row, views = args
    row = K.pd.Series(row)
    pk = K.load_packets(row.trace, ["obs_idx", "ts_ns", "ts_ns_raw", "wirelen", "caplen", "h_frame", "v1", "v2",
                                    "ip_ver", "ip_proto", "ip_src", "ip_dst", "sport", "dport"])
    n = len(pk)
    first_nh = np.full(n, -1, np.int16)
    final_l4 = np.full(n, -1, np.int16)
    out = {}
    for v in views:
        K.vdir(v, "input").mkdir(parents=True, exist_ok=True)
        K.vdir(v, "map").mkdir(parents=True, exist_ok=True)
    sel = {v: pk[K.VIEW_COL[v]].to_numpy() for v in views if v != "V0"}
    recs = {v: [] for v in sel}
    ts, ts_raw, h, cl, wl = (pk[c].to_numpy() for c in ("ts_ns", "ts_ns_raw", "h_frame", "caplen", "wirelen"))
    bad = 0
    with open(K.CC.pcapng_path(row.trace), "rb") as f:
        for i, (t, _, w, fr, _) in enumerate(K.PN.iter_packets(f)):
            hb = int.from_bytes(K.hashlib.blake2b(fr, digest_size=8).digest(), "little", signed=True)
            bad += int(hb != h[i] or len(fr) != cl[i] or w != wl[i] or t != ts_raw[i])
            first_nh[i], final_l4[i] = K.ipv6_final_l4(fr)
            for v in sel:
                if sel[v][i]:
                    recs[v].append((int(ts[i]), fr, w))
    if bad or i + 1 != n:
        raise RuntimeError(f"{row.trace}: {bad} records differ from the C0 parquet (or count {i + 1} != {n})")
    np.savez(K.DERIVED_DIR / "obs_extra" / f"{row.stem}.npz", first_nh=first_nh, final_l4=final_l4)
    for v in views:
        p = K.input_path(v, row.stem)
        if v == "V0":
            os.link(K.CC.pcapng_path(row.trace), p)       # hard link: `find -type f` in the .sh scripts must see it
            obs = np.arange(n, dtype=np.int64)
        else:
            K.write_pcap(p, recs[v])
            obs = np.where(sel[v])[0].astype(np.int64)
        np.savez(K.map_path(v, row.stem), obs_idx=obs)
        m = pk if v == "V0" else pk[sel[v]]
        nf = m[m.ip_ver.isin([4, 6]) & m.ip_proto.isin([6, 17])]
        out[v] = dict(trace=row.trace, stem=row.stem, role=row.role, attack=row.attack, view=v, records=len(obs),
                      bytes=p.stat().st_size, sha256=K.CC.sha256(p),
                      est_connection_files_all=est_connections(m), est_connection_files_tcpudp=est_connections(nf))
    return list(out.values())


def main():
    tr = K.traces()
    if K.DERIVED_DIR.exists():
        shutil.rmtree(K.DERIVED_DIR)                          # this step's own derived outputs only
    (K.DERIVED_DIR / "obs_extra").mkdir(parents=True)
    K.OUT_DIR.mkdir(parents=True, exist_ok=True)
    jobs = [(r._asdict(), K.views_of(r)) for r in tr.itertuples()]
    with Pool(min(8, len(jobs))) as p:
        rows = [x for res in p.map(one, jobs) for x in res]
    df = pd.DataFrame(rows).sort_values(["view", "stem"]).reset_index(drop=True)
    df.to_csv(K.OUT_DIR / "01_inputs.csv", index=False)
    tr[["stem", "trace", "name", "role", "attack", "p1_role", "eval_a_xspur", "eval_b_session", "eval_attack_extra"]] \
        .to_csv(K.OUT_DIR / "01_traces.csv", index=False)

    # ---- pre-flight ----
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    st = os.statvfs(K.DERIVED_DIR)
    max_conn = int(df.est_connection_files_all.max())
    total_files = int(df.est_connection_files_all.sum()) * INODE_FACTOR // 2   # rows already cover V2+V1(+V0)
    disk_need = int(df.bytes.sum()) * 4                                         # filtered + split + extracted (upper)
    free = dict(free_inodes=st.f_favail, free_bytes=st.f_bavail * st.f_frsize)
    pre = dict(ulimit_n_soft=soft, ulimit_n_hard=hard, max_connection_files_one_trace=max_conn,
               concurrent_open_files_upper=int(df[df.view == "V2"].est_connection_files_all.sum()),
               est_total_files=total_files, est_bytes_upper=disk_need,
               ok=bool(max_conn + 64 < soft and total_files * 3 < free["free_inodes"] and disk_need * 2 < free["free_bytes"]))
    K.write_json(K.OUT_DIR / "01_preflight.json", pre)
    # free inodes / bytes change on every run: kept out of results/ (not compared), next to the intermediate files
    K.write_json(K.DERIVED_DIR / "01_preflight_runtime.json", free)
    print(df.groupby("view")[["records", "est_connection_files_all", "est_connection_files_tcpudp"]].sum().to_string())
    print(pre, flush=True)
    if not pre["ok"]:
        sys.exit("pre-flight resource check failed: see 01_preflight.json")


if __name__ == "__main__":
    main()
