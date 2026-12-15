"""C2-2: subflow arrows per run and method, each row mapped to C0 obs_idx and verified.

pktcap  : pre_process_src/Tokenize_subflow_meta_pktcap.py run UNCHANGED (defaults 12 bursts / 6 / stride 12 / 72 cap)
          on every trace's extracted directory. Each arrow row's packets are re-derived by calling the original
          module's get_bursts_from_flow_file() (with a record-index column added inside split_bursts_on_dir, which
          changes no computed column; as C1 03) and re-applying the window logic (pktcap.py:66-226, as step 2).
          Every arrow row must equal its re-derived (counts, bytes, iats, directions, start/end time, start/end
          burst, flow_duration, protocol) and the key sets must be equal.
fixed12 : control as step 2. Packets of a flow in time order cut into consecutive chunks of exactly 12 (the
          remainder < 12 is dropped, so flows shorter than 12 packets give no row). Bursts inside a chunk follow
          the original rule (direction + 10 ms), bursts > 6 packets are split into pieces of <= 6; tokens / metadata
          via the original module's helpers.
fixed1  : the same definition with N = 1: one packet per row (counts [1], iats [0], flow_duration 0). Built
          vectorised; on a deterministic sample of flows the rows must equal the generic builder (N = 1) exactly.
Outputs per (run, method, stem): subflows/<method>/<stem>.arrow (rows sorted by source_file, start_time,
subflow_index; schema of the pktcap tokenizer) and <stem>_obs.npz (obs_idx flat + offsets per row).
"""
import contextlib
import importlib
import importlib.util
import io
import json
import logging
import shutil
import subprocess
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.compute as pc

import c2_common as S

M3 = importlib.import_module("03_netfound_map")
SCHEMA = pa.schema([
    pa.field("flow_duration", pa.uint64()), pa.field("burst_tokens", pa.list_(pa.list_(pa.uint16()))),
    pa.field("directions", pa.list_(pa.bool_())), pa.field("bytes", pa.list_(pa.uint32())),
    pa.field("iats", pa.list_(pa.uint64())), pa.field("counts", pa.list_(pa.uint32())),
    pa.field("protocol", pa.uint16()), pa.field("labels", pa.string()), pa.field("source_file", pa.string()),
    pa.field("subflow_index", pa.uint32()), pa.field("start_burst", pa.uint32()), pa.field("end_burst", pa.uint32()),
    pa.field("start_time", pa.uint64()), pa.field("end_time", pa.uint64())])
CHUNK_RECORDS = 20000
XCHECK_EVERY, XCHECK_HEAD = 97, 200      # fixed1 cross-check: flows with index % 97 == 0, first 200 packets
CUR = {}
_M = None


def load_module():
    spec = importlib.util.spec_from_file_location("pktcap_c2", S.PKTCAP_TOKENIZER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    conf = json.loads(S.CONF.read_text())
    m.FLOW_SIZE_LIMIT, m.BURST_SIZE_LIMIT = S.FLOW_SIZE_LIMIT, S.BURST_SIZE_LIMIT
    m.SUBFLOW_STRIDE, m.MAX_PACKETS_PER_SUBFLOW = S.SUBFLOW_STRIDE, S.MAX_PACKETS_PER_SUBFLOW
    m.BURST_SPLIT_BORDER, m.STRICT_IP_CHECK = S.BURST_SPLIT_BORDER, False
    m.INTERNAL_IPS, m.config, m.logger = conf["internalIPs"], conf, logging.getLogger("pktcap_c2")
    orig = m.split_bursts_on_dir

    def with_rec(df, inputfile):
        df = df.copy()
        df["_rec"] = CUR["perm"]          # df is sorted by rts (stable) at this point
        return orig(df, inputfile)
    m.split_bursts_on_dir = with_rec
    return m


def bursts_of(m, ext_path):
    """Original get_bursts_from_flow_file() with a `_rec` column (record index in the extracted file)."""
    _, recs, _ = M3.read_extracted(ext_path)
    if not recs:
        return None
    CUR["perm"] = np.argsort(np.array([r[0] for r in recs], dtype=np.int64), kind="stable")
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            b, _ = m.get_bursts_from_flow_file(str(ext_path))
    except Exception:                       # the tokenizer catches every exception of a file and skips it
        return None
    return None if b is None or b.empty else b


def pktcap_windows(b):
    """Re-derive the pktcap rows of one flow: [(subflow_index, fields, _rec list)] (step 2 logic, with _rec).
    A list, not a dict: subflow_index can repeat inside a flow (packet-capped chunk index base * 100000 + chunk
    can equal a later window's base index)."""
    out = []
    for sb in range(0, int(b["burstID"].max()) + 1, S.SUBFLOW_STRIDE):
        base = b[(b["burstID"] >= sb) & (b["burstID"] < sb + S.FLOW_SIZE_LIMIT)].copy()
        if base.empty:
            continue
        wins = []
        if len(base) > S.MAX_PACKETS_PER_SUBFLOW:
            base = base.sort_values("abs_rts").reset_index(drop=True)
            o_s, o_e = int(base["burstID"].min()), int(base["burstID"].max())
            for ps in range(0, len(base), S.MAX_PACKETS_PER_SUBFLOW):
                ch = base.iloc[ps:ps + S.MAX_PACKETS_PER_SUBFLOW].copy().reset_index(drop=True)
                ch["burstID"] = (ch.index // S.BURST_SIZE_LIMIT).astype(int)
                wins.append((ch, int(sb // S.SUBFLOW_STRIDE) * 100000 + ps // S.MAX_PACKETS_PER_SUBFLOW, o_s, o_e))
        else:
            base["burstID"] = base["burstID"] - sb
            base = base.groupby("burstID").head(S.BURST_SIZE_LIMIT).reset_index(drop=True)
            wins.append((base, int(sb // S.SUBFLOW_STRIDE), int(sb), int(sb + int(base["burstID"].max()))))
        for w, idx, s_b, e_b in wins:
            g = w.groupby("burstID")
            st = g.agg({"IP_tl": "sum", "IAT": lambda x: int(round(x.iloc[0] / 1000)), "direction": "first"}).sort_index()
            out.append((idx, dict(counts=g.size().sort_index().tolist(), bytes=st["IP_tl"].tolist(), iats=st["IAT"].tolist(),
                             directions=[bool(x) for x in st["direction"]], start_time=int(w["abs_rts"].min()),
                             end_time=int(w["abs_rts"].max()), start_burst=s_b, end_burst=e_b,
                             flow_duration=int((w["abs_rts"].max() - w["abs_rts"].min()) / 1000)),
                        w["_rec"].astype(np.int64).tolist()))
    return out


def fixed_rows(m, pk, n, proto, field, source_file):
    """Generic fixed-length builder (step 2 fixed12 with N = n). pk: packets sorted by abs_rts (stable)."""
    out = []
    for ci, s in enumerate(range(0, len(pk) - n + 1, n)):
        ch = pk.iloc[s:s + n].drop(columns=["burstID", "IAT"]).copy()
        ch["rts"] = ch["abs_rts"] - ch["abs_rts"].min()
        fwd = m.split_based_on_iat(ch[ch.direction], 0)
        st = 0 if fwd is None or fwd.empty else int(fwd.burstID.max()) + 1
        bkd = m.split_based_on_iat(ch[~ch.direction], st)
        parts = [x for x in (fwd, bkd) if x is not None and not x.empty]
        b = pd.concat(parts).sort_values(["first_packet_time", "rts"], kind="stable").reset_index(drop=True) \
            if all("first_packet_time" in x for x in parts) else pd.concat(parts).sort_values("rts", kind="stable").reset_index(drop=True)
        if "first_packet_time" not in b:
            b["first_packet_time"] = b.groupby("burstID")["rts"].transform("first")
        b["burstID"] = b["burstID"].diff().ne(0).cumsum() - 1
        b["piece"] = b.groupby("burstID").cumcount() // S.BURST_SIZE_LIMIT
        key = b["burstID"].astype(str) + "_" + b["piece"].astype(str)
        b["burstID"] = key.ne(key.shift()).cumsum() - 1
        bfirst = b.groupby("burstID")["rts"].first()
        iat = bfirst.diff().fillna(0).astype(int)
        b["IAT"] = b["burstID"].map(iat)
        stat = b.groupby("burstID").agg(IP_tl=("IP_tl", "sum"), IAT=("IAT", lambda x: int(round(x.iloc[0] / 1000))),
                                        direction=("direction", "first")).sort_index()
        counts = b.groupby("burstID").size().sort_index().tolist()
        w = b.copy()
        m.tokenize_fields_df(m.config, "IPFields", w)
        m.tokenize_fields_df(m.config, field, w)
        m.tokenize_fields_df(m.config, "Payload", w)
        cols = [x["field"] for x in m.config["IPFields"]] + [x["field"] for x in m.config[field]] + [x["field"] for x in m.config["Payload"]]
        w["concatenated"] = w[cols].sum(axis=1)
        tokens = m.slice_bytes_to_16bit_tokens(w.groupby("burstID")["concatenated"].sum().sort_index())
        out.append((dict(flow_duration=int((ch.abs_rts.max() - ch.abs_rts.min()) / 1000), burst_tokens=list(tokens),
                         directions=[bool(x) for x in stat["direction"]], bytes=[int(x) for x in stat["IP_tl"]],
                         iats=[int(x) for x in stat["IAT"]], counts=[int(x) for x in counts], protocol=proto.value, labels=None,
                         source_file=source_file, subflow_index=ci, start_burst=0, end_burst=len(counts) - 1,
                         start_time=int(ch.abs_rts.min()), end_time=int(ch.abs_rts.max())),
                    ch["_rec"].astype(np.int64).tolist()))
    return out


def fixed1_rows(m, pk, proto, field, source_file):
    """Vectorised N = 1 rows; must equal fixed_rows(m, pk, 1, ...) (checked on a sample)."""
    toks = []
    for fc in m.config["IPFields"] + m.config[field] + m.config["Payload"]:
        nt = fc["numberTokens"]
        v = pk[fc["field"]].tolist()
        if any(x < 0 or x >> (16 * nt) for x in v):
            raise OverflowError(f"{source_file}: {fc['field']} does not fit {nt} tokens")
        for i in range(nt):
            sh = 16 * (nt - 1 - i)
            toks.append([(x >> sh) & 0xFFFF for x in v])
    burst_tokens = [[list(t)] for t in zip(*toks)]
    ts = pk["abs_rts"].astype(np.int64).tolist()
    n = len(pk)
    rows = dict(flow_duration=[0] * n, burst_tokens=burst_tokens, directions=[[bool(x)] for x in pk["direction"]],
                bytes=[[int(x)] for x in pk["IP_tl"]], iats=[[0]] * n, counts=[[1]] * n, protocol=[proto.value] * n,
                labels=[None] * n, source_file=[source_file] * n, subflow_index=list(range(n)), start_burst=[0] * n,
                end_burst=[0] * n, start_time=ts, end_time=ts)
    return rows, pk["_rec"].astype(np.int64).to_numpy()


def _init():
    global _M
    _M = load_module()


def work(task):
    view, run, stem, methods, items = task
    m = _M
    res = {"pktcap": [], "fixed12": [], "fixed1": None, "fixed1_obs": [], "xcheck_rows": 0, "xcheck_bad": 0}
    f1cols = {f.name: [] for f in SCHEMA}
    ext_dir = S.rdir(view, run, "extracted", stem)
    for fi, ext_name, rec_obs in items:
        p = ext_dir / ext_name
        b = bursts_of(m, p)
        if b is None:
            continue
        for idx, f, rec in pktcap_windows(b):
            res["pktcap"].append((ext_name, idx, f, rec_obs[rec]))
        proto = m.get_protocol(str(p))
        field = m.PROTOCOL_FIELDS[proto]
        pk = b.sort_values("abs_rts", kind="stable").reset_index(drop=True)
        if "fixed12" in methods:
            for row, rec in fixed_rows(m, pk, S.FIXED_N["fixed12"], proto, field, ext_name):
                res["fixed12"].append((row, rec_obs[rec]))
        if "fixed1" in methods:
            rows, rec = fixed1_rows(m, pk, proto, field, ext_name)
            for k, v in rows.items():
                f1cols[k].extend(v)
            res["fixed1_obs"].append(rec_obs[rec])
            if fi % XCHECK_EVERY == 0:
                head = pk.iloc[:XCHECK_HEAD]
                gen = fixed_rows(m, head, 1, proto, field, ext_name)
                for i, (g, grec) in enumerate(gen):
                    vec = {k: rows[k][i] for k in rows}
                    res["xcheck_rows"] += 1
                    res["xcheck_bad"] += int(vec != g or grec[0] != rec[i])
    if "fixed1" in methods:
        res["fixed1"] = pa.Table.from_pydict(f1cols, schema=SCHEMA)
        res["fixed1_obs"] = np.concatenate(res["fixed1_obs"]) if res["fixed1_obs"] else np.zeros(0, np.int64)
    return view, run, stem, res


def write_sorted(table, obs_list, view, run, method, stem):
    """Sort rows canonically, write arrow + obs map. obs_list[i] = obs_idx array of table row i."""
    order = pc.sort_indices(table, sort_keys=S.SORT_KEYS).to_numpy()
    table = table.take(order)
    out = S.arrow_path(view, run, method, stem)
    out.parent.mkdir(parents=True, exist_ok=True)
    with pa.OSFile(str(out), "wb") as sink, pa.ipc.new_stream(sink, SCHEMA) as w:
        w.write_table(table)
    if isinstance(obs_list, np.ndarray):          # fixed1: one packet per row
        lens, flat = np.ones(len(order), np.int64), obs_list[order]
    else:
        lens = np.array([len(obs_list[i]) for i in order], dtype=np.int64)
        flat = np.concatenate([obs_list[i] for i in order]) if len(order) else np.zeros(0, np.int64)
    np.savez(S.pmap_path(view, run, method, stem), flat=flat, offsets=np.concatenate([[0], np.cumsum(lens)]))
    dup = len(flat) - len(np.unique(flat))
    return table.num_rows, int(dup), int(len(flat))


def read_shards(d):
    tabs = []
    for p in sorted(d.glob("shard.*.arrow")):
        with pa.OSFile(str(p), "rb") as f:
            try:
                tabs.append(pa.ipc.open_stream(f).read_all())
            except pa.ArrowInvalid:
                continue
    tabs = [t for t in tabs if t.num_rows]
    return pa.concat_tables(tabs).cast(SCHEMA) if tabs else SCHEMA.empty_table()


def run_tokenizer(tr):
    """1) pktcap tokenizer, unchanged."""
    log = []
    for view, run in S.RUNS:
        if S.rdir(view, run, "subflows").exists():
            shutil.rmtree(S.rdir(view, run, "subflows"))
        if S.rdir(view, run, "shards").exists():
            shutil.rmtree(S.rdir(view, run, "shards"))
        for stem in tr.stem:
            src = S.rdir(view, run, "extracted", stem)
            out = S.rdir(view, run, "shards", "pktcap", stem)
            out.mkdir(parents=True)
            n = sum(1 for _ in src.iterdir())
            if n == 0:
                continue
            r = subprocess.run([S.PYTHON, str(S.PKTCAP_TOKENIZER), "--conf_file", str(S.CONF), "--input_dir", str(src),
                                "--output_dir", str(out), "--cores", str(min(S.NPROC, n)),
                                "--logger_file", str(S.rdir(view, run, "shards", f"pktcap_{stem}.log"))],
                               capture_output=True, text=True)
            if r.returncode != 0:
                sys.exit(f"pktcap tokenizer failed {view}/{run}/{stem}: {r.stderr[-2000:]}")
            errs = [l for l in r.stdout.splitlines() if l.startswith("Error tokenizing") or "Unexpected" in l]
            log.append(dict(view=view, run=run, stem=stem, files=n, stdout_error_lines=len(errs),
                            stdout_error_kinds=sorted({e.split(": ", 1)[-1].split(" ")[0] for e in errs})[:5]))
            print(f"[pktcap] {view}/{run}/{stem}: {n:,} files, {len(errs)} tokenizer errors", flush=True)
    S.write_json(S.OUT_DIR / "02_tokenizer_log.json", log)


def build(tr):
    """2) re-derive pktcap rows, build fixed rows, write sorted arrows + obs maps, checks."""
    checks = []
    if S.rdir("V2", "fix", "subflows").exists():
        for view, run in S.RUNS:
            shutil.rmtree(S.rdir(view, run, "subflows"), ignore_errors=True)
    tasks = []
    for view, run in S.RUNS:
        methods = S.METHODS[(view, run)]
        for stem in tr.stem:
            fl = pd.read_parquet(S.rdir(view, run, "map", f"{stem}_flows.parquet"))
            z = dict(np.load(S.rdir(view, run, "map", f"{stem}_rec.npz")))   # load once
            items, size = [], 0
            for r in fl[fl.records > 0].itertuples():
                items.append((r.flow, r.extracted, z["rec"][z["rec_off"][r.flow]:z["rec_off"][r.flow + 1]].copy()))
                size += r.records
                if size >= CHUNK_RECORDS:
                    tasks.append((view, run, stem, methods, items))
                    items, size = [], 0
            if items:
                tasks.append((view, run, stem, methods, items))
    tasks.sort(key=lambda t: -sum(len(x[2]) for x in t[4]))          # largest first
    acc = {}
    with Pool(S.NPROC, initializer=_init) as p:
        for i, (view, run, stem, res) in enumerate(p.imap_unordered(work, tasks, chunksize=1)):
            a = acc.setdefault((view, run, stem), {"pktcap": [], "fixed12": [], "fixed1": [], "fixed1_obs": [], "xr": 0, "xb": 0})
            a["pktcap"] += res["pktcap"]
            a["fixed12"] += res["fixed12"]
            if res["fixed1"] is not None:
                a["fixed1"].append(res["fixed1"])
                a["fixed1_obs"].append(res["fixed1_obs"])
            a["xr"] += res["xcheck_rows"]
            a["xb"] += res["xcheck_bad"]
            if i % 200 == 0:
                print(f"[build] {i:,}/{len(tasks):,} tasks", flush=True)
    counts = []
    for view, run in S.RUNS:
        methods = S.METHODS[(view, run)]
        for stem in tr.stem:
            a = acc.get((view, run, stem), {"pktcap": [], "fixed12": [], "fixed1": [], "fixed1_obs": [], "xr": 0, "xb": 0})
            # pktcap: arrow vs re-derived
            t = read_shards(S.rdir(view, run, "shards", "pktcap", stem))
            # (source_file, subflow_index) is not unique in the tokenizer output: a packet-capped chunk index
            # base * 100000 + chunk can equal a later window's base index. start_burst / start_time disambiguate.
            der = {(sf, idx, f["start_burst"], f["start_time"]): (f, obs) for sf, idx, f, obs in a["pktcap"]}
            rows = t.drop(["burst_tokens"]).to_pylist()
            rkeys = [(r["source_file"], r["subflow_index"], r["start_burst"], r["start_time"]) for r in rows]
            bad, obs_list = 0, []
            for r, key in zip(rows, rkeys):
                f, obs = der.get(key, (None, np.zeros(0, np.int64)))
                bad += int(f is None or any(r[k] != v for k, v in f.items()) or r["protocol"] is None)
                obs_list.append(obs)
            keys_equal = (set(der) == set(rkeys) and len(der) == len(a["pktcap"]) == len(rows) == len(set(rkeys)))
            dup_index = len(rows) - len({k[:2] for k in rkeys})
            n, dup, npk = write_sorted(t, obs_list, view, run, "pktcap", stem)
            checks.append(dict(view=view, run=run, method="pktcap", stem=stem, check="re-derived windows equal every arrow row; same key set",
                               ok=bool(bad == 0 and keys_equal), detail=f"rows {len(rows):,}, re-derived {len(der):,}, mismatched {bad}, "
                                                                        f"rows sharing (source_file, subflow_index) {dup_index}"))
            checks.append(dict(view=view, run=run, method="pktcap", stem=stem, check="each packet in at most one subflow",
                               ok=bool(dup == 0), detail=f"packets {npk:,}, duplicated {dup}"))
            counts.append(dict(view=view, run=run, method="pktcap", stem=stem, rows=n))
            if "fixed12" in methods:
                rows12 = [r for r, _ in a["fixed12"]]
                t12 = pa.Table.from_pylist(rows12, schema=SCHEMA) if rows12 else SCHEMA.empty_table()
                obs12 = [o for _, o in a["fixed12"]]
                bad = sum(1 for r, o in a["fixed12"] if sum(r["counts"]) != len(o) or len(o) != 12)
                n, dup, npk = write_sorted(t12, obs12, view, run, "fixed12", stem)
                checks.append(dict(view=view, run=run, method="fixed12", stem=stem, check="every row has exactly 12 packets; each packet in at most one row",
                                   ok=bool(bad == 0 and dup == 0), detail=f"rows {n:,}, bad {bad}, duplicated {dup}"))
                counts.append(dict(view=view, run=run, method="fixed12", stem=stem, rows=n))
            if "fixed1" in methods:
                t1 = pa.concat_tables(a["fixed1"]) if a["fixed1"] else SCHEMA.empty_table()
                o1 = np.concatenate(a["fixed1_obs"]) if a["fixed1_obs"] else np.zeros(0, np.int64)
                n, dup, npk = write_sorted(t1, o1, view, run, "fixed1", stem)
                checks.append(dict(view=view, run=run, method="fixed1", stem=stem, check="one packet per row; each packet in at most one row",
                                   ok=bool(dup == 0 and npk == n), detail=f"rows {n:,}, duplicated {dup}"))
                checks.append(dict(view=view, run=run, method="fixed1", stem=stem,
                                   check=f"vectorised rows equal generic builder (N = 1) on sampled flows (index % {XCHECK_EVERY} == 0, first {XCHECK_HEAD} packets)",
                                   ok=bool(a["xb"] == 0 and (a["xr"] > 0 or n == 0)), detail=f"compared {a['xr']:,}, mismatched {a['xb']}"))
                counts.append(dict(view=view, run=run, method="fixed1", stem=stem, rows=n))
            print(f"[write] {view}/{run}/{stem}", flush=True)
    ch = pd.DataFrame(checks)
    ch.to_csv(S.OUT_DIR / "02_subflow_checks.csv", index=False)
    pd.DataFrame(counts).to_csv(S.OUT_DIR / "02_subflow_rows.csv", index=False)
    print(ch.groupby(["view", "run", "method", "check"]).ok.agg(["sum", "count"]).to_string())
    if not ch.ok.all():
        print(ch[~ch.ok].to_string())
        sys.exit("subflow checks failed")


def main():
    tr = S.traces()
    run_tokenizer(tr)
    build(tr)


if __name__ == "__main__":
    main()
