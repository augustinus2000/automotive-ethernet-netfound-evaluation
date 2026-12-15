"""Map every stage of the netFound pipeline back to packet_idx and compute the funnel.

Stage 2 (flow pcaps): key (timestamp_ns, blake2b-128(bytes)) -> packet_idx, 1:1 check.
Stage 3 (extracted binary records): key timestamp_ns -> packet_idx (unique among filtered packets),
         fields (src/dst IP, ports, UDP length) checked against the step-0 parse.
Stage 4 (arrow rows): rows carry the source file in `labels` (--label RESERVED_FILENAME).
         Packet selection is reproduced by calling the ORIGINAL Tokenize.get_bursts_from_flow_file()
         and applying the same limits (burstID < flow_size_limit, head(burst_size_limit) per burst).
         The reproduction is accepted only if, for every row, the re-derived
         (bursts, counts, bytes, directions, iats, flow_duration) equal the arrow row exactly.
"""
import importlib.util
import json
import re
import logging
import struct
from collections import Counter

import numpy as np
import pandas as pd
import pyarrow as pa

import fn_common as F

TOK_PATH = F.PRE / "Tokenize.py"
def addr(name_part):
    """PcapSplitter writes IPv4 a.b.c.d as a-b-c-d and IPv6 ':' as '-'."""
    return name_part.replace("-", ".") if re.fullmatch(r"\d+-\d+-\d+-\d+", name_part) else name_part.replace("-", ":")


FLOW_NAME = re.compile(r".*-connection-(\w+)_(.+)_(\d+)-(.+)_(\d+)\.pcap$")


def load_tokenize(variant):
    spec = importlib.util.spec_from_file_location(f"Tokenize_{variant}", TOK_PATH)
    tok = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tok)                     # module top level only (no __main__ block)
    lim = F.VARIANTS[variant]
    conf = json.loads(F.CONF.read_text())
    tok.FLOW_SIZE_LIMIT, tok.BURST_SIZE_LIMIT = lim["flow_size_limit"], lim["burst_size_limit"]
    tok.BURST_SPLIT_BORDER = lim["burst_split_border"]
    tok.STRICT_IP_CHECK = False
    tok.INTERNAL_IPS = conf["internalIPs"]
    tok.config = conf
    tok.logger = logging.getLogger("tokenize_repro")
    return tok


def read_arrow_rows(shard_dir):
    rows = []
    for p in sorted(shard_dir.glob("shard.*.arrow")):
        with pa.OSFile(str(p), "rb") as f:
            try:
                t = pa.ipc.open_stream(f).read_all()
            except pa.ArrowInvalid:
                continue
        rows += t.to_pylist()
    return rows


def canon(row, with_label=False):
    keys = ["flow_duration", "burst_tokens", "directions", "bytes", "iats", "counts", "protocol"] + (["labels"] if with_label else [])
    return json.dumps([row[k] for k in keys])


# ---------- stage 3 binary format (3_field_extraction.cpp:199-360) ----------
REC_BASE = struct.Struct("<QBBHBBII")      # epoch, ip_hl, tos, total_len, flags, ttl, src, dst  (24 B)
L4_LEN = {17: 6, 1: 2, 6: 15}             # UDP sport,dport,len / ICMP type,code / TCP (no options)


def read_extracted(path):
    b = path.read_bytes()
    if not b:
        return 0, []
    proto = b[0]
    rec = REC_BASE.size + L4_LEN[proto] + 12
    out = []
    for off in range(1, len(b) - rec + 1, rec):
        ts, hl, tos, tl, fl, ttl, src, dst = REC_BASE.unpack_from(b, off)
        extra = b[off + REC_BASE.size: off + REC_BASE.size + L4_LEN[proto]]
        sport = dport = ulen = -1
        if proto == 17:
            sport, dport, ulen = struct.unpack("<HHH", extra)
        out.append((ts, tl, src, dst, sport, dport, ulen))
    if (len(b) - 1) % rec:
        raise RuntimeError(f"{path}: truncated record")
    return proto, out


def analyze_dump(dump, toks):
    df = F.C.load_dump(dump)
    sp = F.SP.assign_split(df, dump)
    kept1 = np.load(F.K1.kept_idx_path(dump))
    checks = []
    n = len(df)
    ts = df.ts_ns.to_numpy()

    # ---- stage 2: flow pcaps ----
    key2idx, ipv6_frames = {}, {}
    is_v6 = (df.inner_type.to_numpy() == 0x86DD) & (df.n_vlan.to_numpy() == 0)
    for i, (t, cl, wl, b) in enumerate(F.K1.iter_raw(F.K1.pcap_path(dump)), start=1):
        key2idx[(t, F.K1.frame_hash(b))] = i
        if is_v6[i - 1]:
            ipv6_frames[i] = b
    flow_of = np.full(n + 1, -1, dtype=np.int64)
    flows = sorted(F.split_dir(dump).glob("*.pcap"))
    seen = Counter()
    for fi, fp in enumerate(flows):
        for t, cl, wl, b in F.K1.iter_raw(fp):
            idx = key2idx.get((t, F.K1.frame_hash(b)))
            if idx is None:
                raise RuntimeError(f"{fp.name}: packet not found in original pcap")
            seen[idx] += 1
            flow_of[idx] = fi
    dup = sum(1 for v in seen.values() if v > 1)
    in2 = np.zeros(n + 1, bool)
    in2[list(seen)] = True
    in1 = np.zeros(n + 1, bool)
    in1[kept1] = True
    checks.append(dict(dump=dump, stage="2 split", check="each stage-1 packet in exactly one flow file",
                       ok=bool(dup == 0 and np.array_equal(in1, in2)), detail=f"flow files {len(flows)}, packets {int(in2.sum()):,}, duplicates {dup}, "
                       f"stage1-only {int((in1 & ~in2).sum())}, stage2-only {int((in2 & ~in1).sum())}"))

    # ---- stage 3: extracted records ----
    ts_k = ts[kept1 - 1]
    if len(np.unique(ts_k)) != len(ts_k):
        raise RuntimeError(f"{dump}: timestamps not unique among stage-1 packets")
    ts2idx = dict(zip(ts_k.tolist(), kept1.tolist()))
    in3 = np.zeros(n + 1, bool)
    field_bad, ext_files, n_v6 = 0, {}, 0
    for fi, fp in enumerate(flows):
        ep = F.extracted_dir(dump) / f"{fp.name}"
        cands = list(F.extracted_dir(dump).glob(fp.name + ".*"))
        if not cands:
            ext_files[fi] = None
            continue
        ep = cands[0]
        ext_files[fi] = ep
        proto, recs = read_extracted(ep)
        for (t, tl, src, dst, sport, dport, ulen) in recs:
            idx = ts2idx.get(t)
            if idx is None or flow_of[idx] != fi:
                raise RuntimeError(f"{ep.name}: record ts {t} does not map to a packet of this flow")
            in3[idx] = True
            r = df.iloc[idx - 1]
            if idx in ipv6_frames:
                # step-0 parser has no IPv6 address/port fields: check against raw bytes.
                # 3_field_extraction keeps only the first 32 bits of each IPv6 address (cpp:180-196).
                fb = ipv6_frames[idx]
                exp = (int.from_bytes(fb[22:26], "big"), int.from_bytes(fb[38:42], "big")) + struct.unpack(">HHH", fb[54:60])
                ok_f = (src, dst, sport, dport, ulen) == exp
                n_v6 += 1
            else:
                ok_f = src == r.ip_src and dst == r.ip_dst and sport == r.sport and dport == r.dport and ulen == r.udp_len
            if proto == 17 and not ok_f:
                field_bad += 1
    checks.append(dict(dump=dump, stage="3 extract", check="records map to stage-2 packets; IP/port/UDP-length fields equal",
                       ok=bool(field_bad == 0), detail=f"extracted files {sum(v is not None for v in ext_files.values())}/{len(flows)}, "
                       f"records {int(in3.sum()):,} (IPv6 checked on raw bytes: {n_v6}), stage2 packets without record {int((in2 & ~in3).sum())}, field mismatches {field_bad}"))

    # ---- stage 4: tokenize (per variant) ----
    in4, row_info = {}, []
    for variant, tok in toks.items():
        lim = F.VARIANTS[variant]
        arrow = read_arrow_rows(F.shards_dir(dump, variant, True))
        by_file = {r["labels"]: r for r in arrow}
        if variant == "default":
            nol = read_arrow_rows(F.shards_dir(dump, variant, False))
            same = sorted(canon(r) for r in arrow) == sorted(canon(r) for r in nol)
            checks.append(dict(dump=dump, stage=f"4 tokenize/{variant}", check="--label RESERVED_FILENAME changes only `labels`",
                               ok=bool(same), detail=f"rows with label {len(arrow)}, without {len(nol)}"))
        sel = np.zeros(n + 1, bool)
        bad_rows = 0
        for fi, ep in ext_files.items():
            info = dict(dump=dump, variant=variant, flow=fi)
            if ep is None:
                info.update(status="no extracted file")
                row_info.append(info)
                continue
            row = by_file.get(str(ep))
            res = tok.tokenize_file(str(ep), str(ep))            # original function, same globals as the CLI
            if row is None or res is None:
                info.update(status="no arrow row" if row is None else "tokenize_file returned None",
                            arrow_row=row is not None, func_row=res is not None)
                bad_rows += int((row is None) != (res is None))
                row_info.append(info)
                continue
            bursts, _ = tok.get_bursts_from_flow_file(str(ep))
            _, recs = read_extracted(ep)
            t0 = min(r[0] for r in recs)
            b = bursts[bursts["burstID"] < lim["flow_size_limit"]]
            b = b.groupby("burstID").head(lim["burst_size_limit"]).reset_index(drop=True)
            ok = (list(b.groupby("burstID").size()) == list(row["counts"]) and
                  list(b.groupby("burstID")["IP_tl"].sum()) == list(row["bytes"]) and
                  [bool(x) for x in b.groupby("burstID")["direction"].first()] == list(row["directions"]) and
                  list(res[3]) == list(row["bytes"]) and list(res[4]) == list(row["iats"]) and list(res[5]) == list(row["counts"]) and
                  int(res[0]) == int(row["flow_duration"]))
            bad_rows += int(not ok)
            for r_ts in (b["rts"].astype(np.int64) + t0).tolist():
                sel[ts2idx[r_ts]] = True
            within = bursts[bursts["burstID"] < lim["flow_size_limit"]]
            info.update(status="ok" if ok else "MISMATCH", bursts=len(row["counts"]), packets=int(sum(row["counts"])),
                        extracted_packets=len(bursts), bursts_total=int(bursts["burstID"].nunique()),
                        dropped_beyond_flow_size_limit=int(len(bursts) - len(within)),
                        dropped_beyond_burst_size_limit=int(len(within) - len(b)))
            row_info.append(info)
        n_rows = sum(1 for r in row_info if r["variant"] == variant and r.get("status") in ("ok", "MISMATCH"))
        checks.append(dict(dump=dump, stage=f"4 tokenize/{variant}", check="re-derived selection equals every arrow row (counts, bytes, directions, iats, duration)",
                           ok=bool(bad_rows == 0), detail=f"arrow rows {len(arrow)}, reproduced rows {n_rows}, mismatched {bad_rows}, packets {int(sel.sum()):,}"))
        if not (sel <= in3).all():
            raise RuntimeError("stage-4 packets outside stage 3")
        in4[variant] = sel
    return df, sp, flows, flow_of, dict(s1=in1, s2=in2, s3=in3, **{f"s4_{v}": m for v, m in in4.items()}), checks, row_info


def funnel_rows(sp, dump, stages):
    rows = []
    split = sp.split.astype(str).to_numpy()
    cls = sp.attack_type.to_numpy()
    for sname, mask in stages.items():
        m = mask[1:]
        for s in F.SPLITS + ("all",):
            ms = np.ones(len(sp), bool) if s == "all" else (split == s)
            for c in F.CLASSES + ("ALL",):
                mc = ms if c == "ALL" else ms & (cls == c)
                tot = int(mc.sum())
                rows.append(dict(dump=dump, stage=sname, split=s, cls=c, total=tot, kept=int((mc & m).sum()),
                                 keep_ratio=(mc & m).sum() / tot if tot else np.nan))
    return rows


def flow_table(df, sp, flows, flow_of, stages, dump):
    rows = []
    split = sp.split.astype(str).to_numpy()
    cls = sp.attack_type.to_numpy()
    t = sp.t_rel.to_numpy()
    for fi, fp in enumerate(flows):
        idx = np.where(flow_of[1:] == fi)[0]          # 0-based positions
        r0 = df.iloc[idx[0]]
        m5 = FLOW_NAME.match(fp.name)          # PcapSplitter name: <stem>-connection-<proto>_<src>_<sport>-<dst>_<dport>.pcap
        row = dict(dump=dump, flow_file=fp.name, proto=m5.group(1), src_ip=addr(m5.group(2)),
                   sport=int(m5.group(3)), dst_ip=addr(m5.group(4)), dport=int(m5.group(5)),
                   first_t=float(t[idx[0]]), last_t=float(t[idx[-1]]), first_split=split[idx[0]],
                   packets=len(idx), packets_extracted=int(stages["s3"][idx + 1].sum()),
                   classes=json.dumps(dict(Counter(cls[idx])), ensure_ascii=False))
        for v in F.VARIANTS:
            k = stages[f"s4_{v}"][idx + 1]
            row[f"kept_{v}"] = int(k.sum())
            row[f"kept_{v}_by_split"] = json.dumps(dict(Counter(split[idx][k])))
            row[f"kept_{v}_classes"] = json.dumps(dict(Counter(cls[idx][k])))
        rows.append(row)
    return rows


def attack_flow_rows(ft):
    rows = []
    for _, f in ft.iterrows():
        c = json.loads(f.classes)
        for a in ("C_D", "C_R"):
            if c.get(a):
                kd, kl = json.loads(f.kept_default_classes), json.loads(f.kept_larger_classes)
                rows.append(dict(dump=f.dump, attack=a, flow_file=f.flow_file, dport=f.dport, sport=f.sport,
                                 attack_packets=c[a], normal_packets_in_flow=c.get("Normal", 0),
                                 flow_type="attack-only flow (separate 5-tuple)" if c.get("Normal", 0) == 0 else "mixed with Normal",
                                 first_t=f.first_t, first_split=f.first_split,
                                 attack_kept_default=kd.get(a, 0), attack_kept_larger=kl.get(a, 0)))
    return rows


def old_comparison(dump, flows):
    rows = []
    # Public release: the earlier outputs compared here (data/tow_test_*) are not distributed.
    legacy = [b for (od, _), b in F.OLD_RUNS.items() if od == dump]
    if dump == "dump2":
        legacy.append(F.PROJECT_ROOT / "data/tow_test_subflow_eval/pretraining")
    if not all(b.exists() for b in legacy):
        return rows
    for (od, variant), base in F.OLD_RUNS.items():
        if od != dump:
            continue
        old_flows = sorted(p.name for p in (base / "split/tow_training").glob("*.pcap"))
        rows.append(dict(dump=dump, variant=variant, item="flow file names", old=len(old_flows), new=len(flows),
                         match=old_flows == [p.name for p in flows]))
        old_rows = []
        for p in (base / "final/combined").glob("*.arrow"):
            with pa.memory_map(str(p)) as m:
                try:
                    old_rows = pa.ipc.open_stream(m).read_all().to_pylist()
                except pa.ArrowInvalid:
                    old_rows = pa.ipc.open_file(m).read_all().to_pylist()
        new_rows = read_arrow_rows(F.shards_dir(dump, variant, False if variant == "default" else True))
        same = sorted(canon(r) for r in old_rows) == sorted(canon(r) for r in new_rows)
        rows.append(dict(dump=dump, variant=variant, item="arrow rows (multiset, all columns except labels)",
                         old=f"{len(old_rows)} rows / {sum(sum(r['counts']) for r in old_rows)} packets",
                         new=f"{len(new_rows)} rows / {sum(sum(r['counts']) for r in new_rows)} packets", match=same))
    if dump == "dump2":
        base = F.PROJECT_ROOT / "data/tow_test_subflow_eval/pretraining"
        old_flows = sorted(p.name for p in (base / "split/tow_test").glob("*.pcap"))
        rows.append(dict(dump=dump, variant="(stage 2 only)", item="flow file names vs data/tow_test_subflow_eval",
                         old=len(old_flows), new=len(flows), match=old_flows == [p.name for p in flows]))
    return rows


def main():
    toks = {v: load_tokenize(v) for v in F.VARIANTS}
    fun, checks, rows_info, flows_all, att, old = [], [], [], [], [], []
    for dump in F.DUMPS:
        print(f"[map] {dump}", flush=True)
        df, sp, flows, flow_of, stages, chk, rinfo = analyze_dump(dump, toks)
        checks += chk
        rows_info += rinfo
        stages_named = {"0 raw": np.ones(len(df) + 1, bool), "1 filter": stages["s1"], "2 split": stages["s2"],
                        "3 extract": stages["s3"], **{f"4 tokenize/{v}": stages[f"s4_{v}"] for v in F.VARIANTS}}
        fun += funnel_rows(sp, dump, stages_named)
        ft = flow_table(df, sp, flows, flow_of, stages, dump)
        flows_all += ft
        att += attack_flow_rows(pd.DataFrame(ft))
        old += old_comparison(dump, flows)
    O = F.OUT_DIR
    pd.DataFrame(fun).to_csv(O / "02_funnel.csv", index=False)
    pd.DataFrame(checks).to_csv(O / "02_mapping_checks.csv", index=False)
    pd.DataFrame(rows_info).to_csv(O / "02_tokenize_rows.csv", index=False)
    pd.DataFrame(flows_all).to_csv(O / "02_flows.csv", index=False)
    pd.DataFrame(att).to_csv(O / "02_attack_flows.csv", index=False)
    if not old:
        old = [dict(status="skipped: legacy artifacts from earlier runs are not distributed with the public release")]
    pd.DataFrame(old).to_csv(O / "02_old_run_comparison.csv", index=False)
    print(pd.DataFrame(checks).to_string(index=False))
    if not pd.DataFrame(checks).ok.all():
        raise SystemExit("mapping checks failed")


if __name__ == "__main__":
    main()
