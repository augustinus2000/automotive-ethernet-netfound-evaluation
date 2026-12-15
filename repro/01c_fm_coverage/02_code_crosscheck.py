"""Run the PUBLIC preprocessing functions (not the models) on the flow pcaps to cross-check the coverage rules.

YaTC     : data_process.read_MFR_bytes(pcap)            (~/external/YaTC/data_process.py)
NetMamba : dataset_common.read_5hp_list(pcap[, if_augment]) (~/external/NetMamba/dataset/dataset_common.py)
Checks per flow file:
  * output on the full flow == output on a pcap holding only its first 5 packets  -> only the first 5 packets are used
  * the misc file (non-TCP/UDP packets) -> what the function does with it (exception / zero slots)
  * NetMamba augment mode (not the default): number of 5-packet windows == packets - 4 (only flows <= AUG_MAX packets,
    larger flows would allocate packets x 1600 bytes and are skipped; their coverage is computed by rule in 03).
ET-BERT is not run: its cleaning (tshark -Y), flow split (SplitCap.exe) and flow features (flowcontainer -> tshark)
need tools that are not installed; its conditions are reproduced as rules in 03 (APPROXIMATION).
"""
import importlib.util
import struct
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

import fm_common as F

AUG_MAX = 3000


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(path).parent))
    spec.loader.exec_module(m)          # module level of these files only defines functions / imports
    return m


def first_k_pcap(src, k, dst):
    data = Path(src).read_bytes()
    end = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    off, n = 24, 0
    while off < len(data) and n < k:
        caplen = struct.unpack_from(end + "I", data, off + 8)[0]
        off += 16 + caplen
        n += 1
    Path(dst).write_bytes(data[:off])


def main():
    yatc = load("yatc_data_process", F.REPOS["YaTC"] / "data_process.py")
    nm = load("netmamba_dataset_common", F.REPOS["NetMamba"] / "dataset/dataset_common.py")
    flows = pd.read_csv(F.OUT_DIR / "01_flows.csv")
    rows = []
    with tempfile.TemporaryDirectory() as td:
        for r in flows.itertuples():
            fp = F.split_dir(r.dump) / r.file
            cut = Path(td) / "first5.pcap"
            first_k_pcap(fp, F.FIRST_N, cut)
            row = dict(dump=r.dump, file=r.file, misc=r.misc, packets=r.packets)
            # YaTC
            try:
                full, short = yatc.read_MFR_bytes(str(fp)), yatc.read_MFR_bytes(str(cut))
                row.update(yatc_status="ok", yatc_first5_only=full == short,
                           yatc_zero_packet_slots=sum(full[i * 640:(i + 1) * 640] == "0" * 640 for i in range(5)))
            except Exception as e:
                row.update(yatc_status=f"exception: {type(e).__name__}: {str(e)[:80]}")
            # NetMamba default
            try:
                full = nm.read_5hp_list(str(fp))[0]["data"]
                short = nm.read_5hp_list(str(cut))[0]["data"]
                row.update(netmamba_status="ok", netmamba_first5_only=bool(np.array_equal(full, short)),
                           netmamba_zero_packet_slots=int(sum((full[i * 320:(i + 1) * 320] == 0).all() for i in range(5))),
                           netmamba_ip_zeroed=bool(all((full[i * 320 + 12:i * 320 + 20] == 0).all() for i in range(min(5, r.packets)))))
            except Exception as e:
                row.update(netmamba_status=f"exception: {type(e).__name__}: {str(e)[:80]}")
            # NetMamba augment (not default)
            if r.packets <= AUG_MAX:
                try:
                    res = nm.read_5hp_list(str(fp), if_augment=True)
                    row.update(netmamba_aug_windows=len(res), netmamba_aug_expected=max(r.packets - F.FIRST_N + 1, 1))
                except Exception as e:
                    row.update(netmamba_aug_windows=f"exception: {type(e).__name__}")
            else:
                row.update(netmamba_aug_windows="skipped (> %d packets)" % AUG_MAX)
            rows.append(row)
            print(r.dump, r.file[:60], row.get("yatc_status"), row.get("netmamba_status"), flush=True)
    pd.DataFrame(rows).to_csv(F.OUT_DIR / "02_code_crosscheck.csv", index=False)


if __name__ == "__main__":
    main()
