"""Synthetic reproduction of the PcapSplitter -m connection failure seen on CarDS (CARDS_COVERAGE.md 4.3).

Each test pcap holds N UDP/IPv6 flows (A -> B_i, one packet each), then one more packet of flow 0, then one
unrelated packet. The extra flow-0 packet is either in the SAME direction as the first one or REVERSED (B_0 -> A).
Recorded: PcapSplitter exit code, whether it printed "Cannot open", files written, packets written / packets in.
Expected if PcapSplitter keeps a bounded set of open files and re-opens an evicted flow under the name built from the
current packet: SAME always succeeds; REVERSED fails (and nothing after it is written) once N exceeds the bound.
Output: results/c1_cards_coverage/05b_pcapsplitter_repro.csv. Work files: data/derived/c1_cards_coverage/pcapsplitter_repro/.
"""
import shutil
import struct
import subprocess

import pandas as pd

import cc_common as K

WORK = K.DERIVED_DIR / "pcapsplitter_repro"
NS = (100, 240, 245, 248, 249, 250, 251, 252, 255, 260, 400)


def ipv6(i):
    return bytes.fromhex("fd000000000000000000000000") + struct.pack(">BH", 1, i)


def udp_frame(src, dst, sp, dp):
    payload = b"x"
    udp = struct.pack(">HHHH", sp, dp, 8 + len(payload), 0) + payload
    ip = struct.pack(">IHBB", 0x60000000, len(udp), 17, 64) + src + dst
    eth = bytes.fromhex("020000000002020000000001") + b"\x86\xdd"
    return eth + ip + udp


def build(n, reverse):
    a = ipv6(0xFFFF)
    recs = [udp_frame(a, ipv6(i), 1000 + i, 2000) for i in range(n)]
    recs.append(udp_frame(ipv6(0), a, 2000, 1000) if reverse else udp_frame(a, ipv6(0), 1000, 2000))
    recs.append(udp_frame(a, ipv6(0xFFFE), 5, 6))
    return [(1_000_000_000 + k * 1_000_000, fr, len(fr)) for k, fr in enumerate(recs)]


def run(name, recs, extra=()):
    src, out = WORK / f"{name}.pcap", WORK / f"o_{name}"
    K.write_pcap(src, recs)
    out.mkdir()
    r = subprocess.run([str(K.PCAPPP_BIN / "PcapSplitter"), "-f", str(src), "-o", f"{out}/", "-m", "connection", *extra],
                       capture_output=True, text=True)
    files = list(out.iterdir())
    written = sum(1 for f in files for _ in K.iter_pcap(f))
    return dict(test=name, exit_code=r.returncode, cannot_open="Cannot open" in r.stderr, files=len(files),
                packets_in=len(recs), packets_written=written)


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    rows = []
    for n in NS:
        for rev in (False, True):
            rows.append(dict(N=n, direction="reversed" if rev else "same", p_option="", **run(f"n{n}_{'rev' if rev else 'same'}", build(n, rev))))
    rows.append(dict(N=400, direction="reversed", p_option="-p 1000", **run("n400_rev_p1000", build(400, True), ("-p", "1000"))))
    df = pd.DataFrame(rows)
    df.to_csv(K.OUT_DIR / "05b_pcapsplitter_repro.csv", index=False)
    print(df.to_string(index=False), flush=True)


if __name__ == "__main__":
    main()
