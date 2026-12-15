"""Run the original netFound 1_filter on the original pcaps and map its output back to packet_idx.

Mapping: 1_filter writes kept packets unchanged and in input order (1_filter.cpp:55-84), so each
output record is matched to the next input record with the same
(timestamp_ns, caplen, wirelen, blake2b-128 of the frame bytes). The script aborts unless
  * (timestamp_ns, hash) is unique in the input (no ambiguous match),
  * every output record is matched exactly once, in increasing input order,
  * matched records are byte-identical.
"""
import subprocess
import sys

import numpy as np

import cov_common as K


def map_output(dump):
    src, out = K.pcap_path(dump), K.filtered_pcap_path(dump)
    keys = [(ts, K.frame_hash(b)) for ts, _, _, b in K.iter_raw(src)]
    if len(set(keys)) != len(keys):
        raise RuntimeError(f"{dump}: (timestamp, hash) not unique in input; mapping would be ambiguous")
    orig = list(K.iter_raw(src))
    kept, j = [], 0
    n_out = 0
    for ts, cl, wl, b in K.iter_raw(out):
        n_out += 1
        while j < len(orig) and not (orig[j][0] == ts and orig[j][1] == cl and orig[j][2] == wl and orig[j][3] == b):
            j += 1
        if j == len(orig):
            raise RuntimeError(f"{dump}: output record {n_out} has no matching input record after position {kept[-1] if kept else 0}")
        kept.append(j + 1)       # 1-based packet_idx
        j += 1
    kept = np.asarray(kept, dtype=np.int64)
    if len(np.unique(kept)) != len(kept) or not np.all(np.diff(kept) > 0):
        raise RuntimeError(f"{dump}: mapping is not one-to-one / order preserving")
    return dict(dump=dump, input_packets=len(orig), output_packets=n_out, mapped=len(kept),
                unique_input_keys=True, one_to_one=True, order_preserved=True, byte_identical=True), kept


def main():
    K.DERIVED_DIR.mkdir(parents=True, exist_ok=True)
    K.OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows, inter = [], {}
    for dump in K.DUMPS:
        src, out = K.pcap_path(dump), K.filtered_pcap_path(dump)
        # same invocation as pre_process_src/1_filter.sh: "$filter_script {} $output_folder/{/}" (no time shift)
        cmd = [str(K.NETFOUND_FILTER_BIN), str(src), str(out)]
        print("[run]", " ".join(cmd), flush=True)
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"1_filter failed ({r.returncode}): {r.stderr}")
        info, kept = map_output(dump)
        np.save(K.kept_idx_path(dump), kept)
        info["filter_stderr"] = r.stderr.strip()
        rows.append(info)
        for p in (out, K.kept_idx_path(dump)):
            inter[str(p.relative_to(K.PROJECT_ROOT))] = dict(bytes=p.stat().st_size, sha256=K.sha256(p))
        print(f"[map] {dump}: {info['output_packets']:,} output -> {info['mapped']:,} packet_idx", flush=True)
    K.write_json(K.OUT_DIR / "01_netfound_mapping.json", dict(
        mapping_key="(timestamp_ns, caplen, wirelen, blake2b-128(frame bytes)), sequential match in input order",
        results=rows,
        filter_binary=dict(path=str(K.NETFOUND_FILTER_BIN.relative_to(K.PROJECT_ROOT)), sha256=K.sha256(K.NETFOUND_FILTER_BIN)),
        filter_source=dict(path=str(K.NETFOUND_FILTER_SRC.relative_to(K.PROJECT_ROOT)), sha256=K.sha256(K.NETFOUND_FILTER_SRC)),
        filter_wrapper=dict(path=str(K.NETFOUND_FILTER_SH.relative_to(K.PROJECT_ROOT)), sha256=K.sha256(K.NETFOUND_FILTER_SH)),
        intermediate_files=inter))


if __name__ == "__main__":
    main()
