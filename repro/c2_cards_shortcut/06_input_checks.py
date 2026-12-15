"""C2-6: which excluded information (CARDS_DATASET 10) can reach the netFound input. Tests, V2 fix run.

  T1 input format      every V2/V1 input is a classic pcap (magic a1b2c3d4, linktype 1, us timestamps) whose
                       record count equals the C1 map: no pcapng comment / interface / direction can be present.
  T2 MAC / VLAN        frames of one trace with every MAC address byte flipped and the VLAN ID changed give
                       byte-identical stage-1/3 output (1_filter, C1 splitter, 3_extract_fields.sh).
  T3 addresses / ports in the extracted files, IPv4/IPv6 32-bit address fields XOR 0x01010101 (a bijection that
                       keeps internalIPs membership, checked) and ports XOR 0x5A5A: the unchanged pktcap tokenizer
                       gives identical model columns.
  T4 absolute time     every timestamp + 200 days: identical model columns (start_time / end_time shift only).
  T5 non-model columns start_time, end_time, source_file, labels, flow_duration changed in arrow rows: embeddings
                       identical (the driver passes no such column to base_transformer).
Outputs: results 06_input_checks.csv.
"""
import filecmp
import importlib
import shutil
import struct
import subprocess
import sys

import numpy as np
import pandas as pd
import pyarrow as pa

import c2_common as S

K = S.K
M3 = importlib.import_module("03_netfound_map")
B2 = importlib.import_module("02_build_subflows")
EMB = importlib.import_module("04_embed")
STEM = "c09"                                    # test trace with VLAN-tagged IPv4/IPv6 traffic and malicious rows
SHIFT_NS = 200 * 86400 * 10**9
W = S.d("input_checks")


def pcap_format(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
    magic, _, _, _, _, _, link = struct.unpack("<IHHiIII", hdr)
    return magic == 0xA1B2C3D4 and link == 1


def tokenize_dir(src, out):
    out.mkdir(parents=True)
    r = subprocess.run([S.PYTHON, str(S.PKTCAP_TOKENIZER), "--conf_file", str(S.CONF), "--input_dir", str(src),
                        "--output_dir", str(out), "--cores", str(S.NPROC), "--logger_file", str(out / "tok.log")],
                       capture_output=True, text=True)
    if r.returncode:
        sys.exit(r.stderr[-2000:])
    return B2.read_shards(out).to_pylist()


def keyed(rows, shift=0):
    # (source_file, subflow_index) is not unique in pktcap output (02); start_burst / start_time disambiguate
    d = {(r["source_file"], r["subflow_index"], r["start_burst"], r["start_time"] - shift): r for r in rows}
    if len(d) != len(rows):
        raise RuntimeError("duplicate row keys")
    return d


def rewrite_extracted(src_dir, dst_dir, fn):
    """Apply fn(proto, record bytearray) to every record of every extracted file."""
    dst_dir.mkdir(parents=True)
    for p in sorted(src_dir.iterdir()):
        b = bytearray(p.read_bytes())
        if b and b[0] in M3.L4_LEN:
            rec = M3.REC_BASE.size + M3.L4_LEN[b[0]] + M3.PAYLOAD
            for off in range(1, len(b) - rec + 1, rec):
                fn(b[0], b, off)
        (dst_dir / p.name).write_bytes(bytes(b))


def compare_rows(a, b, shift=0):
    a, b = keyed(a), keyed(b, shift)
    if set(a) != set(b):
        return False, f"keys {len(a):,} vs {len(b):,}"
    bad = sum(1 for k in a if any(a[k][f] != b[k][f] for f in S.ARROW_MODEL_FIELDS)
              or b[k]["start_time"] - a[k]["start_time"] != shift or b[k]["end_time"] - a[k]["end_time"] != shift)
    return bad == 0, f"rows {len(a):,}, mismatched {bad}"


def main():
    if W.exists():
        shutil.rmtree(W)
    W.mkdir(parents=True)
    rows = []
    tr = S.traces()
    # T1
    bad = []
    for view in ("V2", "V1"):
        for s in tr.stem:
            p = K.input_path(view, s)
            n = sum(1 for _ in K.iter_pcap(p))
            if not pcap_format(p) or n != len(np.load(K.map_path(view, s))["obs_idx"]):
                bad.append(f"{view}/{s}")
    rows.append(dict(test="T1 input format", check="classic pcap, linktype 1, records = C1 map (V2, V1; 28 traces each)",
                     ok=not bad, detail=f"failed {bad}"))
    # T2 MAC / VLAN flipped in the input frames
    recs, nvlan = [], 0
    for ts, cl, wl, fr in K.iter_pcap(K.input_path("V2", STEM)):
        fr = bytearray(fr)
        for i in range(12):
            fr[i] ^= 0xFF
        o = 12
        while fr[o:o + 2] in (b"\x81\x00", b"\x88\xa8"):
            tci = int.from_bytes(fr[o + 2:o + 4], "big") ^ 0x0ABC
            fr[o + 2:o + 4] = tci.to_bytes(2, "big")
            nvlan += 1
            o += 4
        recs.append((ts, bytes(fr), wl))
    K.write_pcap(W / "t2_input.pcap", recs)
    subprocess.run([str(S.PRE / "1_filter"), str(W / "t2_input.pcap"), str(W / "t2_filtered.pcap")], check=True, capture_output=True)
    K.split_connections(W / "t2_filtered.pcap", W / "t2_split" / STEM, STEM)
    subprocess.run([str(S.PRE / "3_extract_fields.sh"), str(W / "t2_split"), str(W / "t2_extracted"), ""], check=True, capture_output=True)
    mine, ref = W / "t2_extracted" / STEM, S.rdir("V2", "fix", "extracted", STEM)
    names = sorted(p.name for p in mine.iterdir())
    same = names == sorted(p.name for p in ref.iterdir()) and all(filecmp.cmp(mine / n, ref / n, shallow=False) for n in names)
    rows.append(dict(test="T2 MAC / VLAN", check=f"{STEM}: all MAC bytes flipped, VLAN ID ^ 0xABC -> extracted files byte-identical",
                     ok=bool(same), detail=f"frames {len(recs):,}, VLAN tags changed {nvlan:,}, extracted files {len(names):,}"))
    # baseline tokenizer output on the original extracted files (re-run here)
    base = tokenize_dir(ref, W / "tok_base")
    arrow_rows = EMB.read_arrow(S.arrow_path("V2", "fix", "pktcap", STEM)).to_pylist()
    ok, det = compare_rows(arrow_rows, base)
    rows.append(dict(test="T3/T4 reference", check="tokenizer re-run equals the 02 arrow (V2 fix pktcap)", ok=ok, detail=det))
    # T3 addresses / ports
    m = B2.load_module()
    internal_changed = [0]

    def addr_port(proto, b, off):
        for k in (14, 18):
            a = struct.unpack_from("<I", b, off + k)[0]
            na = a ^ 0x01010101
            internal_changed[0] += int(m.is_internal_ip(a) != m.is_internal_ip(na))
            struct.pack_into("<I", b, off + k, na)
        if proto in (6, 17):
            sp, dp = struct.unpack_from("<HH", b, off + M3.REC_BASE.size)
            struct.pack_into("<HH", b, off + M3.REC_BASE.size, sp ^ 0x5A5A, dp ^ 0x5A5A)
    rewrite_extracted(ref, W / "t3_extracted", addr_port)
    ok, det = compare_rows(base, tokenize_dir(W / "t3_extracted", W / "tok_t3"))
    rows.append(dict(test="T3 addresses / ports", check="address fields ^ 0x01010101, ports ^ 0x5A5A -> identical model columns",
                     ok=bool(ok and internal_changed[0] == 0), detail=f"{det}, internalIPs membership changed {internal_changed[0]}"))

    # T4 absolute time
    def shift(proto, b, off):
        struct.pack_into("<Q", b, off, struct.unpack_from("<Q", b, off)[0] + SHIFT_NS)
    rewrite_extracted(ref, W / "t4_extracted", shift)
    ok, det = compare_rows(base, tokenize_dir(W / "t4_extracted", W / "tok_t4"), shift=SHIFT_NS)
    rows.append(dict(test="T4 absolute time", check="all timestamps + 200 days -> identical model columns, start/end shifted",
                     ok=ok, detail=det))
    # T5 non-model arrow columns
    tok, model, col = EMB.setup()
    t = EMB.read_arrow(S.arrow_path("V2", "fix", "pktcap", STEM)).slice(0, 2048)
    e0 = EMB.embed_table(t, W / "t5_a.arrow", tok, model, col)
    n = t.num_rows
    t2 = t.set_column(t.schema.get_field_index("start_time"), "start_time", pa.array(np.asarray(t["start_time"]) + SHIFT_NS, pa.uint64()))
    t2 = t2.set_column(t2.schema.get_field_index("end_time"), "end_time", pa.array(np.asarray(t["end_time"]) + SHIFT_NS, pa.uint64()))
    t2 = t2.set_column(t2.schema.get_field_index("source_file"), "source_file", pa.array(["x"] * n, pa.string()))
    t2 = t2.set_column(t2.schema.get_field_index("labels"), "labels", pa.array(["malicious"] * n, pa.string()))
    t2 = t2.set_column(t2.schema.get_field_index("flow_duration"), "flow_duration", pa.array([987654321] * n, pa.uint64()))
    e1 = EMB.embed_table(t2, W / "t5_b.arrow", tok, model, col)
    diff = float(np.abs(e0 - e1).max())
    rows.append(dict(test="T5 non-model columns", check="start/end time, source_file, labels, flow_duration changed -> identical embeddings",
                     ok=diff == 0.0, detail=f"rows {n:,}, max |diff| {diff}"))
    out = pd.DataFrame(rows)
    out.to_csv(S.OUT_DIR / "06_input_checks.csv", index=False)
    print(out.to_string())
    if not out.ok.all():
        sys.exit("input checks failed")


if __name__ == "__main__":
    main()
