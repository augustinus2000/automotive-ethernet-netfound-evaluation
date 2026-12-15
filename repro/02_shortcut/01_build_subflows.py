"""Build subflow arrows for both methods.

pktcap  : pre_process_src/Tokenize_subflow_meta_pktcap.py run UNCHANGED (its defaults: 12 bursts / 6 pkts / stride 12 / 72 cap).
fixed12 : control written here. Each flow's packets (time order) are cut into consecutive chunks of exactly
          FIXED_N packets (the remainder < FIXED_N at the end of a flow is dropped). Inside a chunk, bursts follow
          the original rule (direction split + gap > 10 ms, using the original split_based_on_iat), and any burst
          longer than 6 packets is split into consecutive pieces of <= 6 so that all FIXED_N packets are kept.
          Token / metadata columns are produced with the original module's helpers and the same schema.

Stages 2-3 are re-run with the original scripts on the step-1 filter output and must equal step 1b byte-for-byte.
Each method's rows are written to one combined arrow in a canonical order (source_file, start_time, subflow_index).
"""
import importlib.util
import json
import logging
import os
import shutil
import subprocess
import sys
from multiprocessing import Pool

import numpy as np
import pandas as pd
import pyarrow as pa

import sc_common as S


def run(cmd, env=None):
    print("[run]", " ".join(map(str, cmd)), flush=True)
    r = subprocess.run(list(map(str, cmd)), capture_output=True, text=True, env=env)
    if r.returncode != 0:
        sys.exit(f"failed ({r.returncode}): {r.stderr[-3000:]}")
    return r


def load_pktcap_module():
    spec = importlib.util.spec_from_file_location("pktcap", S.PKTCAP_TOKENIZER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    conf = json.loads(S.CONF.read_text())
    m.FLOW_SIZE_LIMIT, m.BURST_SIZE_LIMIT, m.SUBFLOW_STRIDE, m.MAX_PACKETS_PER_SUBFLOW = 12, 6, 12, 72
    m.BURST_SPLIT_BORDER, m.STRICT_IP_CHECK = S.BURST_SPLIT_BORDER, False
    m.INTERNAL_IPS, m.config, m.logger = conf["internalIPs"], conf, logging.getLogger("pktcap")
    return m


def read_rows(paths):
    rows, schema = [], None
    for p in paths:
        with pa.OSFile(str(p), "rb") as f:
            try:
                t = pa.ipc.open_stream(f).read_all()
            except pa.ArrowInvalid:
                continue
        schema = t.schema
        rows += t.to_pylist()
    return rows, schema


def write_rows(rows, schema, path):
    rows = sorted(rows, key=lambda r: (r["source_file"], r["start_time"], r["subflow_index"]))
    t = pa.Table.from_pylist(rows, schema=schema)
    with pa.OSFile(str(path), "wb") as sink, pa.ipc.new_stream(sink, schema) as w:
        w.write_table(t)
    return rows


def canon(r):
    return json.dumps([r[k] for k in ("flow_duration", "burst_tokens", "directions", "bytes", "iats", "counts", "protocol",
                                      "source_file", "subflow_index", "start_burst", "end_burst", "start_time", "end_time")])


def fixed_subflows(m, ext_file):
    """Return list of (row dict, abs_rts list) for one extracted flow file."""
    bursts, _ = m.get_bursts_from_flow_file(str(ext_file))
    if bursts is None or bursts.empty:
        return []
    proto = m.get_protocol(str(ext_file))
    field = m.PROTOCOL_FIELDS[proto]
    pk = bursts.sort_values("abs_rts", kind="stable").reset_index(drop=True)
    out = []
    for ci, s in enumerate(range(0, len(pk) - S.FIXED_N + 1, S.FIXED_N)):
        ch = pk.iloc[s:s + S.FIXED_N].drop(columns=["burstID", "IAT"]).copy()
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
        # split bursts longer than BURST_SIZE_LIMIT into consecutive pieces (keeps every packet)
        b["piece"] = b.groupby("burstID").cumcount() // S.BURST_SIZE_LIMIT
        key = b["burstID"].astype(str) + "_" + b["piece"].astype(str)
        b["burstID"] = key.ne(key.shift()).cumsum() - 1
        first = b.groupby("burstID")["rts"].transform("first")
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
        row = dict(flow_duration=int((ch.abs_rts.max() - ch.abs_rts.min()) / 1000), burst_tokens=list(tokens),
                   directions=[bool(x) for x in stat["direction"]], bytes=[int(x) for x in stat["IP_tl"]],
                   iats=[int(x) for x in stat["IAT"]], counts=[int(x) for x in counts], protocol=proto.value, labels=None,
                   source_file=ext_file.name, subflow_index=ci, start_burst=0, end_burst=len(counts) - 1,
                   start_time=int(ch.abs_rts.min()), end_time=int(ch.abs_rts.max()))
        out.append((row, ch["abs_rts"].astype(np.int64).tolist()))
    return out


_M = None


def _init_worker():
    global _M
    _M = load_pktcap_module()


def _fixed_worker(ext_file):
    return fixed_subflows(_M, ext_file)


def main():
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PATH=f"{S.PCAPPP_BIN}:{os.environ['PATH']}")
    fn_manifest = json.loads((S.PROJECT_ROOT / "results/01b_netfound_funnel/manifest.json").read_text())["intermediate_files"]
    step1 = json.loads((S.PROJECT_ROOT / "results/01_coverage/manifest.json").read_text())["intermediate_files"]
    m = load_pktcap_module()
    log = {}
    for dump in S.DUMPS:
        src = S.K1.filtered_pcap_path(dump)
        if S.C.sha256(src) != step1[str(src.relative_to(S.PROJECT_ROOT))]["sha256"]:
            sys.exit(f"{src}: sha256 differs from step-1 manifest")
        if S.d(dump).exists():
            shutil.rmtree(S.d(dump))        # this step's own derived outputs only
        S.d(dump, "filtered").mkdir(parents=True)
        os.link(src, S.d(dump, "filtered", f"{S.STEM[dump]}.pcap"))
        run([S.PRE / "2_pcap_splitting.sh", S.d(dump, "filtered"), S.d(dump, "split")], env)
        run([S.PRE / "3_extract_fields.sh", S.d(dump, "split"), S.d(dump, "extracted"), ""], env)
        # stage 3 must be identical to step 1b
        same = 0
        for p in sorted(S.extracted_dir(dump).iterdir()):
            key = str((S.FN.extracted_dir(dump) / p.name).relative_to(S.PROJECT_ROOT))
            if key not in fn_manifest or fn_manifest[key]["sha256"] != S.C.sha256(p):
                sys.exit(f"{p.name}: extracted file differs from step 1b")
            same += 1
        # pktcap (unchanged script)
        shards = S.d(dump, "subflows", "pktcap_shards")
        shards.mkdir(parents=True)
        r = run([S.PYTHON, S.PKTCAP_TOKENIZER, "--conf_file", S.CONF, "--input_dir", S.extracted_dir(dump),
                 "--output_dir", shards, "--logger_file", S.d(dump, "pktcap_tokenizer.log")], env)
        rows, schema = read_rows(sorted(shards.glob("shard.*.arrow")))
        S.arrow_dir(dump, "pktcap").mkdir(parents=True)
        rows = write_rows(rows, schema, S.arrow_dir(dump, "pktcap") / "combined.arrow")
        if S.OLD["arrow"][dump].exists():
            old_rows, _ = read_rows([S.OLD["arrow"][dump]])
            same_old = sorted(map(canon, rows)) == sorted(map(canon, old_rows))
        else:  # public release: legacy arrows are not distributed
            old_rows, same_old = [], None
        # fixed12 (control)
        frows, fmap = [], []
        files = sorted(S.extracted_dir(dump).iterdir())
        with Pool(min(len(files), os.cpu_count() - 2), initializer=_init_worker) as pool:
            # largest files first so the long C_D flow does not start last
            results = pool.map(_fixed_worker, sorted(files, key=lambda p: -p.stat().st_size), chunksize=1)
        for res in results:
            for row, ts in res:
                frows.append(row)
                fmap.append((row["source_file"], row["subflow_index"], ts))
        S.arrow_dir(dump, "fixed12").mkdir(parents=True)
        frows = write_rows(frows, schema, S.arrow_dir(dump, "fixed12") / "combined.arrow")
        fm = {(a, b): t for a, b, t in fmap}
        np.save(S.arrow_dir(dump, "fixed12") / "packet_ts.npy",
                np.array([fm[(r["source_file"], r["subflow_index"])] for r in frows], dtype=np.int64))
        log[dump] = dict(extracted_files_identical_to_1b=same, pktcap_rows=len(rows), pktcap_equals_old_arrow=same_old,
                         old_rows=len(old_rows), fixed12_rows=len(frows),
                         pktcap_stdout_errors=[l for l in r.stdout.splitlines() if "Error" in l or "Unexpected" in l])
        print(f"[{dump}] pktcap {len(rows):,} rows (equals old: {same_old}), fixed12 {len(frows):,} rows", flush=True)
    S.write_json(S.OUT_DIR / "01_build_log.json", log)


if __name__ == "__main__":
    main()
