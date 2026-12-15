"""Flow split for ET-BERT / YaTC / NetMamba and cross-check of the PUBLIC preprocessing functions (not the models).

Split   : cc_common.split_connections (bidirectional 5-tuple, TCP/UDP; others -> one misc file) on the unfiltered
          V2 / V1 inputs. APPROXIMATION of SplitCap -s session, ShieldGPT `splitter -f five_tuple` and the per-flow pcaps
          YaTC expects. Step 1c used PcapSplitter -m connection; on CarDS it stops writing after a file re-open failure
          (see 02b_netfound_fixsplit.py), so it is not used as the stand-in here.
          Every input record is mapped 1:1 to (flow file, position in flow) with cc_common.KeyIndex.
Run     : per flow file, YaTC data_process.read_MFR_bytes and NetMamba dataset_common.read_5hp_list (default mode),
          on the full flow (flows <= FULL_MAX packets) and on a pcap holding only its first 5 packets.
          Recorded: exception type, whether output(full) == output(first 5), number of all-zero packet slots.
ET-BERT is not run (tshark, SplitCap, flowcontainer not installed; no system packages installed by decision);
its conditions are rules in 05_analyze.py (APPROXIMATION).
"""
import contextlib
import importlib.util
import io
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd

import cc_common as K

FULL_MAX = 2000
CHUNK = 2000
FM_VIEWS = ("V2", "V1")


def fm(view, *parts):
    return K.vdir(view, "fm", *parts)


def split_map(args):
    view, stem = args
    inp = K.input_path(view, stem)
    out = fm(view, "split", stem)
    flow, pos, names = K.split_connections(inp, out, stem)
    # verify: every written flow file maps back 1:1 to the input records it was built from
    ki = K.KeyIndex(inp)
    for fi, name in enumerate(names):
        idx = ki.take(out / name)
        if not (np.array_equal(flow[idx], np.full(len(idx), fi)) and np.array_equal(pos[idx], np.arange(len(idx)))):
            raise RuntimeError(f"{out / name}: flow file does not match the split map")
    if ki.unused():
        raise RuntimeError(f"{view}/{stem}: packets not in any flow file")
    np.savez(fm(view, "map", f"{stem}.npz"), flow=flow, pos=pos)
    rows = pd.DataFrame(dict(flow=np.arange(len(names)), file=names, misc=[n.endswith("-misc.pcap") for n in names],
                             packets=np.bincount(flow, minlength=len(names))))
    rows.to_parquet(fm(view, "map", f"{stem}_flows.parquet"), index=False)
    return dict(view=view, stem=stem, stage="fm split", check="each input record in exactly one flow file (1:1, order kept)",
                ok=True, detail=f"records {ki.n:,}, flow files {len(names):,}, duplicate keys {ki.dup_keys}")


MODS = {}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(path).parent))
    spec.loader.exec_module(m)
    return m


def first_k_pcap(src, k, dst):
    data = Path(src).read_bytes()
    off, n = 24, 0
    while off < len(data) and n < k:
        off += 16 + struct.unpack_from("<I", data, off + 8)[0]
        n += 1
    Path(dst).write_bytes(data[:off])


def call(f):
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return f(), "ok"
    except Exception as e:
        return None, f"exception: {type(e).__name__}"


def crosscheck(args):
    view, stem, items = args
    if not MODS:
        MODS["yatc"] = load("yatc_data_process", K.REPOS["YaTC"] / "data_process.py")
        MODS["nm"] = load("netmamba_dataset_common", K.REPOS["NetMamba"] / "dataset/dataset_common.py")
    yatc, nm = MODS["yatc"], MODS["nm"]
    out = []
    with tempfile.TemporaryDirectory() as td:
        cut = Path(td) / "first5.pcap"
        for fi, name, packets in items:
            fp = fm(view, "split", stem, name)
            first_k_pcap(fp, K.FIRST_N, cut)
            row = dict(flow=fi)
            ys, s1 = call(lambda: yatc.read_MFR_bytes(str(cut)))
            row["yatc_status"] = s1
            if s1 == "ok":
                row["yatc_zero_slots"] = sum(ys[i * 640:(i + 1) * 640] == "0" * 640 for i in range(5))
            ns, s2 = call(lambda: nm.read_5hp_list(str(cut))[0]["data"])
            row["netmamba_status"] = s2
            if s2 == "ok":
                row["netmamba_zero_slots"] = int(sum((ns[i * 320:(i + 1) * 320] == 0).all() for i in range(min(5, packets))))
            if packets > K.FIRST_N and packets <= FULL_MAX:
                yf, t1 = call(lambda: yatc.read_MFR_bytes(str(fp)))
                nf_, t2 = call(lambda: nm.read_5hp_list(str(fp))[0]["data"])
                row["yatc_first5_only"] = (t1 == s1) and (yf == ys)
                row["netmamba_first5_only"] = (t2 == s2) and (s2 != "ok" or bool(np.array_equal(nf_, ns)))
            out.append(row)
    return view, stem, out


def main():
    tr = K.traces()
    jobs = []
    for view in FM_VIEWS:
        if fm(view).exists():
            shutil.rmtree(fm(view))
        fm(view, "map").mkdir(parents=True)
        jobs += [(view, r.stem) for r in tr.itertuples()]
    with Pool(min(K.NPROC, 16)) as p:
        checks = p.map(split_map, jobs)
    tasks = []
    for view, stem in jobs:
        fl = pd.read_parquet(fm(view, "map", f"{stem}_flows.parquet"))
        items = list(zip(fl.flow, fl.file, fl.packets))
        tasks += [(view, stem, items[i:i + CHUNK]) for i in range(0, len(items), CHUNK)]
    res = {}
    with Pool(K.NPROC) as p:
        for view, stem, out in p.imap_unordered(crosscheck, tasks):
            res.setdefault((view, stem), []).extend(out)
    for view, stem in jobs:
        fl = pd.read_parquet(fm(view, "map", f"{stem}_flows.parquet"))
        fl = fl.merge(pd.DataFrame(res[(view, stem)]), on="flow", how="left")
        fl.to_parquet(fm(view, "map", f"{stem}_flows.parquet"), index=False)
    ch = pd.DataFrame(checks)
    ch.to_csv(K.OUT_DIR / "04_fm_split_checks.csv", index=False)
    print(ch.groupby("view").ok.agg(["sum", "count"]).to_string(), flush=True)


if __name__ == "__main__":
    main()
