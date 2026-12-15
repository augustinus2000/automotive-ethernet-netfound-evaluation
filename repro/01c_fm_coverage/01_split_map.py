"""Split the ORIGINAL pcaps into flows and map every flow file back to packet_idx.

Splitter: PcapSplitter -m connection (APPROXIMATION of SplitCap -s session used by ET-BERT, of the per-flow pcaps
YaTC expects, and of ShieldGPT `splitter -f five_tuple` used by NetMamba). PcapSplitter writes TCP/UDP connections
(5-tuple, both directions) to one file each and every other packet to a single "<stem>-0001.pcap" file ("misc").
Output: data/derived/01c_fm_coverage/<dump>/split/*.pcap and flow_map.npz (per packet: flow id, position in flow).
"""
import shutil
import subprocess
import sys

import numpy as np
import pandas as pd

import fm_common as F


def main():
    F.OUT_DIR.mkdir(parents=True, exist_ok=True)
    flows_all = []
    for dump in F.DUMPS:
        out = F.split_dir(dump)
        if out.exists():
            shutil.rmtree(out)          # this step's own derived outputs only
        out.mkdir(parents=True)
        src = F.K1.pcap_path(dump)
        link = F.DERIVED_DIR / dump / f"{F.STEM[dump]}.pcap"
        if link.exists():
            link.unlink()
        link.symlink_to(src)            # file name only decides the output prefix
        r = subprocess.run([str(F.PCAPSPLITTER), "-f", str(link), "-o", str(out), "-m", "connection"], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(r.stderr)
        key2idx = {(t, F.K1.frame_hash(b)): i for i, (t, _, _, b) in enumerate(F.K1.iter_raw(src), start=1)}
        n = len(key2idx)
        flow_id = np.full(n + 1, -1, np.int64)
        pos = np.full(n + 1, -1, np.int64)
        files = sorted(out.glob("*.pcap"))
        for fi, fp in enumerate(files):
            k = 0
            for t, _, _, b in F.K1.iter_raw(fp):
                idx = key2idx[(t, F.K1.frame_hash(b))]
                if flow_id[idx] != -1:
                    sys.exit(f"{dump}: packet {idx} in two flow files")
                flow_id[idx], pos[idx] = fi, k
                k += 1
            flows_all.append(dict(dump=dump, flow=fi, file=fp.name, misc="-connection-" not in fp.name, packets=k))
        if (flow_id[1:] == -1).any():
            sys.exit(f"{dump}: {(flow_id[1:] == -1).sum()} packets not in any output file")
        np.savez(F.DERIVED_DIR / dump / "flow_map.npz", flow_id=flow_id, pos=pos)
        print(f"[{dump}] {len(files)} files, all {n:,} packets mapped 1:1", flush=True)
    pd.DataFrame(flows_all).to_csv(F.OUT_DIR / "01_flows.csv", index=False)


if __name__ == "__main__":
    main()
