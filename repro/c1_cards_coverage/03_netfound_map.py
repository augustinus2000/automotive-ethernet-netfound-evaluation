"""Map every netFound stage back to the input records (and so to C0 obs_idx) and verify.

Stage 1 (filter)   : key (ts_ns, caplen, wirelen, blake2b-128) FIFO match (cc_common.KeyIndex); 1:1, order kept.
Stage 2 (split)    : same key against the stage-1 output; every stage-1 packet in exactly one flow file.
Stage 3 (extract)  : 3_field_extraction writes one record per packet in flow-file order and stops at the first
                     packet it cannot handle. Records must equal a PREFIX of the flow file: timestamp, first 32 bits
                     of src/dst address (cpp:180-196) and TCP/UDP ports are compared with the frame bytes.
Stage 4 (tokenize) : arrow rows carry the extracted file path in `labels`. The kept packets are re-derived by calling
                     the ORIGINAL Tokenize.get_bursts_from_flow_file() (with a record index column added inside
                     split_bursts_on_dir, which does not change any computed column) and applying the same limits.
                     Accepted only if for every row counts, bytes, directions, iats and flow_duration equal the arrow
                     row, and flows without a row are exactly those for which the original function yields nothing.
Outputs: data/derived/c1_cards_coverage/nfmap/<view>/<stem>.npz (per input record: s1, flow, pos, s3, s4_<variant>)
         and <stem>_flows.parquet; results/c1_cards_coverage/03_netfound_checks.csv.
"""
import importlib.util
import ipaddress
import json
import logging
import struct
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pyarrow as pa

import cc_common as K

REC_BASE = struct.Struct("<QBBHBBII")      # epoch ns, ip_hl, tos, total_len, flags, ttl, src32, dst32 (22 B)
L4_LEN = {17: 6, 1: 2, 6: 17}             # UDP sport,dport,len / ICMP type,code / TCP sport,dport,flags,wsize,seq,ack,urp
PAYLOAD = 12
CHUNK = 3000


# (view, run): "nf" = original pipeline (02); "nf_fixsplit" = stage 2 replaced, V2 only (02b, diagnostic)
RUNS = (("V2", "nf"), ("V1", "nf"), ("V0", "nf"), ("V2", "nf_fixsplit"))


def nf(view, run, *parts):
    return K.vdir(view, run, *parts)


def variants(view):
    return ("default",) if view == "V0" else tuple(K.VARIANTS)


def out_dir(view, run):
    return K.DERIVED_DIR / "nfmap" / (view if run == "nf" else f"{view}_{run}")


def read_extracted(path):
    """-> (proto byte, list of (ts, src32, dst32, sport, dport), truncated_tail_bytes)."""
    b = path.read_bytes()
    if not b:
        return None, [], 0
    proto = b[0]
    if proto not in L4_LEN:
        return proto, [], len(b) - 1
    rec = REC_BASE.size + L4_LEN[proto] + PAYLOAD
    out = []
    for off in range(1, len(b) - rec + 1, rec):
        ts, hl, tos, tl, fl, ttl, src, dst = REC_BASE.unpack_from(b, off)
        sp = dp = -1
        if proto in (6, 17):
            sp, dp = struct.unpack_from("<HH", b, off + REC_BASE.size)
        out.append((ts, src, dst, sp, dp))
    return proto, out, (len(b) - 1) % rec


def expected_fields(fr):
    """(src32, dst32, sport, dport) as 3_field_extraction writes them: the first 4 address bytes as a big-endian
    integer, stored little-endian (cpp:175-206; IPv4 byte-swapped from toInt(), IPv6 built from bytes 0-3)."""
    o, et = K.l2_l3(fr)
    if et == 0x0800:
        s, d = fr[o + 12:o + 16], fr[o + 16:o + 20]
        l4, proto = o + (fr[o] & 0x0F) * 4, fr[o + 9]
    else:
        s, d = fr[o + 8:o + 12], fr[o + 24:o + 28]
        l4, proto = o + 40, fr[o + 6]
    sp = dp = -1
    if proto in (6, 17):
        sp, dp = struct.unpack(">HH", fr[l4:l4 + 4])
    return int.from_bytes(s, "big"), int.from_bytes(d, "big"), sp, dp


def trunc32(addr):
    try:
        return ipaddress.ip_address(addr).packed[:4]
    except ValueError:
        return None


# ---------------- stages 1-3 (one task per view x trace) ----------------
def stages123(args):
    view, run, row = args
    stem = row["stem"]
    inp = K.input_path(view, stem)
    ext = inp.suffix
    obs = np.load(K.map_path(view, stem))["obs_idx"]
    n = len(obs)
    pk = K.load_packets(row["trace"], ["ip_src", "ip_dst", "malicious"]).iloc[obs].reset_index(drop=True)
    ki = K.KeyIndex(inp)
    s1 = ki.take(nf(view, "nf", "filtered", inp.name))
    if ki.n != n:
        raise RuntimeError(f"{view}/{stem}: input has {ki.n} records, map has {n}")
    in1 = np.zeros(n, bool)
    in1[s1] = True
    kf = K.KeyIndex(nf(view, "nf", "filtered", inp.name))
    flow = np.full(n, -1, np.int64)
    pos = np.full(n, -1, np.int64)
    in3 = np.zeros(n, bool)
    files = sorted(nf(view, run, "split", stem).glob(f"*{ext}"))
    flows, rec2in, field_bad, prefix_bad = [], [], 0, 0
    # index the extracted directory once (a glob per flow file is O(flows^2) on 10^5-file directories).
    # 3_field_extraction writes <flow file name>.<protocol number>: at most one extracted file per flow file.
    ext_by = {}
    for p in nf(view, run, "extracted", stem).iterdir():
        ext_by.setdefault(p.name.rsplit(".", 1)[0], []).append(p)
    names = {fp.name for fp in files}
    multi = sum(len(v) > 1 for v in ext_by.values())
    orphan = sum(1 for k in ext_by if k not in names)
    if multi or orphan:
        raise RuntimeError(f"{view}/{run}/{stem}: {multi} flow files with >1 extracted file, {orphan} extracted files without flow file")
    for fi, fp in enumerate(files):
        idx = s1[kf.take(fp)]
        if (flow[idx] != -1).any():
            raise RuntimeError(f"{fp}: packet already in another flow file")
        flow[idx], pos[idx] = fi, np.arange(len(idx))
        frames = list(K.iter_pcap(fp))
        cands = ext_by.get(fp.name, [])
        proto, recs, tail = (None, [], 0) if not cands else read_extracted(cands[0])
        prefix_bad += int(tail != 0 or len(recs) > len(idx))
        for j, r in enumerate(recs[:len(idx)]):
            ts, cl, wl, fr = frames[j]
            if r[0] != ts:
                prefix_bad += 1
                break
            if (r[1], r[2], r[3], r[4]) != expected_fields(fr)[:2] + ((r[3], r[4]) if proto == 1 else expected_fields(fr)[2:]):
                field_bad += 1
        k = len(recs[:len(idx)])
        in3[idx[:k]] = True
        true_ips = set(pk.ip_src.iloc[idx[:k]]) | set(pk.ip_dst.iloc[idx[:k]]) if k else set()
        t32 = {trunc32(a) for a in true_ips}
        flows.append(dict(flow=fi, file=fp.name, misc="-connection-" not in fp.name, packets=len(idx),
                          extracted_file=cands[0].name if cands else "", ext_proto=-1 if proto is None else int(proto),
                          records=k, n_ip=len(true_ips), n_ip32=len(t32),
                          malicious=int(pk.malicious.iloc[idx].sum()), malicious_extracted=int(pk.malicious.iloc[idx[:k]].sum())))
        rec2in.append((fi, str(cands[0]) if cands and k else None, idx[:k]))
    # PcapSplitter may stop writing (re-open failure, see 02b); unwritten stage-1 packets are counted, not an error,
    # for the original run. Every written packet must still map 1:1 to a stage-1 packet.
    not_written = int((in1 & (flow < 0)).sum())
    if kf.unused() != not_written or ((flow >= 0) & ~in1).any() or (run != "nf" and not_written):
        raise RuntimeError(f"{view}/{run}/{stem}: flow files do not map 1:1 to stage-1 packets")
    od = out_dir(view, run)
    pd.DataFrame(flows).to_parquet(od / f"{stem}_flows.parquet", index=False)
    pd.to_pickle(rec2in, od / f"{stem}_rec2in.pkl")
    np.savez(od / f"{stem}_s123.npz", s1=in1, flow=flow, pos=pos, s3=in3)
    return [dict(view=view, run=run, stem=stem, stage="1 filter", check="1:1, order kept, byte-identical (key FIFO)", ok=True,
                 detail=f"input {n:,}, kept {int(in1.sum()):,}, duplicate keys in input {ki.dup_keys}"),
            dict(view=view, run=run, stem=stem, stage="2 split", check="flow-file packets map 1:1 to stage-1 packets", ok=True,
                 detail=f"flow files {len(files):,}, duplicate keys {kf.dup_keys}, stage-1 packets not written {not_written:,}"),
            dict(view=view, run=run, stem=stem, stage="3 extract", check="records = prefix of flow file (ts), addr32/ports equal frame bytes",
                 ok=bool(field_bad == 0 and prefix_bad == 0),
                 detail=f"records {int(in3.sum()):,}, field mismatches {field_bad}, prefix/format errors {prefix_bad}"),
            dict(view=view, run=run, stem=stem, stage="3 extract", check="at most one extracted file per flow file, none without a flow file",
                 ok=True, detail=f"extracted files {sum(len(v) for v in ext_by.values()):,}")]


# ---------------- stage 4 (chunks of flows) ----------------
TOK = {}
CUR = {}


def load_tokenize(variant):
    spec = importlib.util.spec_from_file_location(f"Tokenize_{variant}", K.PRE / "Tokenize.py")
    tok = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tok)
    lim = K.VARIANTS[variant]
    conf = json.loads(K.CONF.read_text())
    tok.FLOW_SIZE_LIMIT, tok.BURST_SIZE_LIMIT = lim["flow_size_limit"], lim["burst_size_limit"]
    tok.BURST_SPLIT_BORDER = lim["burst_split_border"]
    tok.STRICT_IP_CHECK = False
    tok.INTERNAL_IPS = conf["internalIPs"]
    tok.config = conf
    tok.logger = logging.getLogger("tokenize_repro")
    orig = tok.split_bursts_on_dir

    def with_rec(df, inputfile):
        df = df.copy()
        df["_rec"] = CUR["perm"]          # df is sorted by rts (stable) at this point
        return orig(df, inputfile)
    tok.split_bursts_on_dir = with_rec
    return tok


def stage4(args):
    view, run, stem, variant, items, rows = args
    if variant not in TOK:
        TOK[variant] = load_tokenize(variant)
    tok = TOK[variant]
    lim = K.VARIANTS[variant]
    sel, info, bad = [], [], 0
    import io, contextlib
    for fi, ep, idx in items:
        row = rows.get(ep)
        if ep is None:
            bad += int(row is not None)
            continue
        _, recs, _ = read_extracted(K.Path(ep))
        ts = np.array([r[0] for r in recs], dtype=np.int64)
        CUR["perm"] = np.argsort(ts, kind="stable")
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                bursts, dur = tok.get_bursts_from_flow_file(ep)
        except Exception as e:
            bursts, err = None, type(e).__name__
        else:
            err = ""
        if bursts is None:
            bad += int(row is not None)
            info.append(dict(flow=fi, status=f"no bursts ({err})" if err else "no bursts", arrow_row=row is not None))
            continue
        b = bursts[bursts["burstID"] < lim["flow_size_limit"]]
        b = b.groupby("burstID").head(lim["burst_size_limit"]).reset_index(drop=True)
        g = b.groupby("burstID")
        ok = row is not None and (
            list(g.size()) == list(row["counts"]) and list(g["IP_tl"].sum()) == list(row["bytes"]) and
            [bool(x) for x in g["direction"].first()] == list(row["directions"]) and
            [int(round(x / 1000)) for x in g["IAT"].first()] == list(row["iats"]) and int(dur) == int(row["flow_duration"]))
        bad += int(not ok)
        sel.append(idx[b["_rec"].to_numpy()])
        info.append(dict(flow=fi, status="ok" if ok else "MISMATCH", arrow_row=row is not None,
                         bursts_total=int(bursts["burstID"].nunique()), packets_kept=len(b),
                         directions_total=int(bursts["direction"].nunique())))
    return view, run, stem, variant, (np.concatenate(sel) if sel else np.zeros(0, np.int64)), info, bad


def read_rows(shard_dir, with_tokens=False):
    rows = []
    for p in sorted(shard_dir.glob("shard.*.arrow")):
        with pa.OSFile(str(p), "rb") as f:
            try:
                t = pa.ipc.open_stream(f).read_all()
            except pa.ArrowInvalid:
                continue
        if not with_tokens:
            t = t.drop(["burst_tokens"])
        rows += t.to_pylist()
    return rows


def canon(r):
    return json.dumps([r[k] for k in ("flow_duration", "burst_tokens", "directions", "bytes", "iats", "counts", "protocol")])


def main():
    tr = K.traces()
    jobs = []
    for view, run in RUNS:
        out_dir(view, run).mkdir(parents=True, exist_ok=True)
        jobs += [(view, run, r._asdict()) for r in tr.itertuples() if view in K.views_of(r)]
    checks = []
    with Pool(K.NPROC) as p:
        for res in p.imap_unordered(stages123, jobs):
            checks += res
            print("[1-3]", res[0]["view"], res[0]["run"], res[0]["stem"], [c["ok"] for c in res], flush=True)
    tasks, sel = [], {}
    for view, run, row in jobs:
        stem = row["stem"]
        rec2in = pd.read_pickle(out_dir(view, run) / f"{stem}_rec2in.pkl")
        for variant in variants(view):
            rows = {r["labels"]: r for r in read_rows(nf(view, run, "shards", f"{variant}_label", stem))}
            for i in range(0, len(rec2in), CHUNK):
                part = rec2in[i:i + CHUNK]
                tasks.append((view, run, stem, variant, part, {ep: rows[ep] for _, ep, _ in part if ep in rows}))
            got = {ep for _, ep, _ in rec2in if ep}
            checks.append(dict(view=view, run=run, stem=stem, stage=f"4 tokenize/{variant}",
                               check="every arrow row belongs to an extracted flow file",
                               ok=bool(set(rows) <= got), detail=f"arrow rows {len(rows):,}"))
            if (view, run, variant) == ("V2", "nf", "default"):
                a = sorted(canon(r) for r in read_rows(nf(view, run, "shards", "default_label", stem), True))
                b = sorted(canon(r) for r in read_rows(nf(view, run, "shards", "default_nolabel", stem), True))
                checks.append(dict(view=view, run=run, stem=stem, stage="4 tokenize/default",
                                   check="--label RESERVED_FILENAME changes only `labels`",
                                   ok=bool(a == b), detail=f"rows {len(a):,} / {len(b):,}"))
    infos, bad = {}, {}
    with Pool(K.NPROC) as p:
        for view, run, stem, variant, s, info, nb in p.imap_unordered(stage4, tasks, chunksize=1):
            k = (view, run, stem, variant)
            sel.setdefault(k, []).append(s)
            infos.setdefault(k, []).extend(info)
            bad[k] = bad.get(k, 0) + nb
    for view, run, row in jobs:
        stem = row["stem"]
        z = dict(np.load(out_dir(view, run) / f"{stem}_s123.npz"))
        fl = pd.read_parquet(out_dir(view, run) / f"{stem}_flows.parquet")
        for variant in variants(view):
            k = (view, run, stem, variant)
            m = np.zeros(len(z["s1"]), bool)
            idx = np.concatenate(sel[k])
            if len(idx) != len(np.unique(idx)) or (len(idx) and not z["s3"][idx].all()):
                raise RuntimeError(f"{k}: stage-4 packets duplicated or outside stage 3")
            m[idx] = True
            z[f"s4_{variant}"] = m
            inf = pd.DataFrame(infos[k])
            if len(inf):
                inf = inf.add_suffix(f"_{variant}").rename(columns={f"flow_{variant}": "flow"})
                fl = fl.merge(inf, on="flow", how="left")
            checks.append(dict(view=view, run=run, stem=stem, stage=f"4 tokenize/{variant}",
                               check="re-derived selection equals every arrow row (counts, bytes, directions, iats, duration)",
                               ok=bool(bad[k] == 0), detail=f"mismatched {bad[k]}, packets {int(m.sum()):,}"))
        np.savez(out_dir(view, run) / f"{stem}.npz", **z)
        fl.to_parquet(out_dir(view, run) / f"{stem}_flows.parquet", index=False)
    ch = pd.DataFrame(checks).sort_values(["run", "view", "stem", "stage"], kind="stable")
    ch.to_csv(K.OUT_DIR / "03_netfound_checks.csv", index=False)
    print(ch.groupby(["run", "view", "stage"]).ok.agg(["sum", "count"]).to_string())
    if not ch.ok.all():
        print(ch[~ch.ok].to_string())
        sys.exit("netFound mapping checks failed")


if __name__ == "__main__":
    main()
