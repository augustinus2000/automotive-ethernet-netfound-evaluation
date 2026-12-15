"""2b-1: do IP addresses and ports reach the netFound model input on TOW-IDS? (same method as C2 06_input_checks T3)

Extracted flow files of step 2 (data/derived/02_shortcut/<dump>/extracted, = step 1b, read-only) are copied with
  IPv4 address fields (src32, dst32) XOR 0x01010101 and TCP/UDP ports XOR 0x5A5A   (bijections)
then the unchanged pktcap tokenizer and the step-2 fixed12 builder are run on the copy and on the original.
Model columns (C2 ARROW_MODEL_FIELDS) and start/end time must be identical row by row.
internalIPs check: the tokenizer decides the direction with INTERNAL_IPS (127.0.0.1/8) and, when no flow address
is internal, the first packet's source (Tokenize_subflow_meta_pktcap.py:376-396). Membership of every address must
be the same before and after the XOR, otherwise the test would not hold the direction rule fixed.
Reference: the tokenizer re-run on the original files must equal the step-2 combined.arrow (pktcap).
Record layout (as C1 03_netfound_map.py:30-32): 22-byte base "<QBBHBBII" (ts, ip_hl, tos, total_len, flags, ttl,
src32, dst32), then L4 fields (UDP 6, ICMP 2, TCP 17 bytes, ports first), then 12 payload bytes; first file byte =
protocol. File names (which carry addresses / ports) are not changed: source_file is not a model column (C2 T5).
Outputs: results 01_input_checks.csv; work dir data/derived/02b_tow_threshold/input_checks (removed and rebuilt).
"""
import importlib
import shutil
import struct
import subprocess
import sys
from multiprocessing import Pool

import pyarrow as pa
import pandas as pd

import tt_common as T
import sc_common as S

B = importlib.import_module("01_build_subflows")       # step 2: load_pktcap_module, fixed12 builder, read_rows
REC_BASE = struct.Struct("<QBBHBBII")
L4_LEN = {17: 6, 1: 2, 6: 17}
PAYLOAD = 12
W = T.DERIVED_DIR / "input_checks"


def rewrite(src_dir, dst_dir, m, stats):
    dst_dir.mkdir(parents=True)
    for p in sorted(src_dir.iterdir()):
        b = bytearray(p.read_bytes())
        if b and b[0] in L4_LEN:
            rec = REC_BASE.size + L4_LEN[b[0]] + PAYLOAD
            if (len(b) - 1) % rec:
                sys.exit(f"{p.name}: size not a multiple of the record length")
            for off in range(1, len(b), rec):
                for k in (14, 18):
                    a = struct.unpack_from("<I", b, off + k)[0]
                    na = a ^ 0x01010101
                    stats["addresses"].add(a)
                    stats["internal_changed"] += int(m.is_internal_ip(a) != m.is_internal_ip(na))
                    stats["internal_before"] += int(m.is_internal_ip(a))
                    struct.pack_into("<I", b, off + k, na)
                if b[0] in (6, 17):
                    sp, dp = struct.unpack_from("<HH", b, off + REC_BASE.size)
                    struct.pack_into("<HH", b, off + REC_BASE.size, sp ^ 0x5A5A, dp ^ 0x5A5A)
                stats["records"] += 1
        else:
            stats["other_files"] += 1
        (dst_dir / p.name).write_bytes(bytes(b))


def pktcap(src, out):
    out.mkdir(parents=True)
    r = subprocess.run([S.PYTHON, str(S.PKTCAP_TOKENIZER), "--conf_file", str(S.CONF), "--input_dir", str(src),
                        "--output_dir", str(out), "--logger_file", str(out / "tok.log")], capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr[-2000:])
    rows, _ = B.read_rows(sorted(out.glob("shard.*.arrow")))
    return rows


def fixed12(src):
    files = sorted(src.iterdir(), key=lambda p: -p.stat().st_size)
    with Pool(min(len(files), 16), initializer=B._init_worker) as pool:
        res = pool.map(B._fixed_worker, files, chunksize=1)
    return [row for r in res for row, _ in r]


def keyed(rows):
    d = {(r["source_file"], r["subflow_index"]): r for r in rows}
    if len(d) != len(rows):
        raise SystemExit("duplicate (source_file, subflow_index)")
    return d


def compare(a, b):
    a, b = keyed(a), keyed(b)
    if set(a) != set(b):
        return False, f"keys {len(a):,} vs {len(b):,}"
    bad = sum(1 for k in a if any(a[k][f] != b[k][f] for f in T.ARROW_MODEL_FIELDS + ("start_time", "end_time")))
    return bad == 0, f"rows {len(a):,}, mismatched {bad}"


def main():
    if W.exists():
        shutil.rmtree(W)
    W.mkdir(parents=True)
    T.OUT_DIR.mkdir(parents=True, exist_ok=True)
    m = B.load_pktcap_module()
    rows = []
    for dump in S.DUMPS:
        src = S.extracted_dir(dump)
        with pa.OSFile(str(S.arrow_dir(dump, "pktcap") / "combined.arrow"), "rb") as f:
            step2 = pa.ipc.open_stream(f).read_all().to_pylist()
        base = pktcap(src, W / dump / "tok_base")
        ok, det = compare(step2, base)
        rows.append(dict(dump=dump, test="reference", check="pktcap tokenizer re-run on the original files equals step-2 combined.arrow",
                         ok=ok, detail=det))
        stats = dict(addresses=set(), internal_changed=0, internal_before=0, records=0, other_files=0)
        mod = W / dump / "extracted_xor" / src.name
        mod.parent.mkdir(parents=True)
        rewrite(src, mod, m, stats)
        nflip = sum(1 for a in stats["addresses"] if m.is_internal_ip(a) != m.is_internal_ip(a ^ 0x01010101))
        rows.append(dict(dump=dump, test="internalIPs membership", check="no address changes INTERNAL_IPS membership under XOR 0x01010101",
                         ok=bool(stats["internal_changed"] == 0 and nflip == 0),
                         detail=f"records {stats['records']:,}, distinct addresses {len(stats['addresses'])}, "
                                f"internal before {stats['internal_before']}, membership changed (fields) {stats['internal_changed']}, "
                                f"(distinct) {nflip}, files without IP records {stats['other_files']}"))
        ok, det = compare(base, pktcap(mod, W / dump / "tok_xor"))
        rows.append(dict(dump=dump, test="T3 pktcap", check="addresses ^ 0x01010101, ports ^ 0x5A5A -> identical model columns (pktcap)",
                         ok=ok, detail=det))
        ok, det = compare(fixed12(src), fixed12(mod))
        rows.append(dict(dump=dump, test="T3 fixed12", check="addresses ^ 0x01010101, ports ^ 0x5A5A -> identical model columns (fixed12)",
                         ok=ok, detail=det))
    out = pd.DataFrame(rows)
    out.to_csv(T.OUT_DIR / "01_input_checks.csv", index=False)
    print(out.to_string())
    if not out.ok.all():
        raise SystemExit("input check failed")


if __name__ == "__main__":
    main()
