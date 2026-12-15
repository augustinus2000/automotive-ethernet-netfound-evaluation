"""Diagnostic run (NOT the original behaviour): netFound with stage 2 replaced, V2 only.

Why: on CarDS, PcapSplitter -m connection (PcapPlusPlus 24.09, called by 2_pcap_splitting.sh) re-opens a flow file it
had closed under the reverse-direction file name, fails ("Cannot open ... for reading and writing") and writes no
further packet of that input, with exit code 0. The original run (02) keeps that behaviour. This run shows what the
remaining stages do when every filtered packet reaches a flow file.

  1  the stage-1 output of 02 (hard link)
  2  cc_common.split_connections (bidirectional 5-tuple, TCP/UDP; others -> one misc file)
  3  pre_process_src/3_extract_fields.sh <split> <extracted> ""          (original)
  4  pre_process_src/Tokenize.py, default and larger, --label RESERVED_FILENAME   (original)
"""
import os
import shutil
from multiprocessing import Pool

import numpy as np

import cc_common as K

importlib_run = __import__("importlib").import_module("02_netfound_run")
VIEW, RUN = "V2", "nf_fixsplit"


def root(*parts):
    return K.vdir(VIEW, RUN, *parts)


def split_one(stem):
    src = K.vdir(VIEW, "nf", "filtered", f"{stem}.pcap")
    flow, pos, names = K.split_connections(src, root("split", stem), stem)
    return stem, len(flow), len(names)


def main():
    env = dict(os.environ, PATH=f"{K.PCAPPP_BIN}:{os.environ['PATH']}")
    tr = K.traces()
    stems = list(tr.stem)
    if root().exists():
        shutil.rmtree(root())
    root("split").mkdir(parents=True)
    with Pool(8) as p:
        for s, n, f in p.imap_unordered(split_one, stems):
            print(f"[split] {s}: {n:,} packets -> {f:,} files", flush=True)
    importlib_run.run([K.PRE / "3_extract_fields.sh", root("split"), root("extracted"), ""], env)
    for s in stems:
        for variant, lim in K.VARIANTS.items():
            out = root("shards", f"{variant}_label", s)
            out.mkdir(parents=True)
            importlib_run.run([K.PYTHON, K.PRE / "Tokenize.py", "--conf_file", K.CONF,
                               "--input_dir", root("extracted", s), "--output_dir", out,
                               "--flow_size_limit", lim["flow_size_limit"], "--burst_size_limit", lim["burst_size_limit"],
                               "--burst_split_border", lim["burst_split_border"],
                               "--logger_file", root(f"tokenizer_{s}_{variant}_label.log"), "--label", "RESERVED_FILENAME"], env)
    print("[done] fixsplit", flush=True)


if __name__ == "__main__":
    main()
