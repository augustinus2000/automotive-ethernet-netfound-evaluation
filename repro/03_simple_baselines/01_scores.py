"""Per-packet rule scores R1-R7 (higher = more anomalous), causal (only past packets / train statistics).

Output: data/derived/03_simple_baselines/packets.parquet with split, labels, keys and every rule score.
"""
import numpy as np
import pandas as pd

import sb_common as S

PTP_SYNC = 0


def stream_key(df):
    """Protocol-aware stream key (same family as the earlier stream chunks): UDP 5-tuple, IP_OTHER (IPs, proto),
    VLAN (MACs, VLAN id, inner type), other Ethernet (MACs, EtherType)."""
    g = df.group.to_numpy()
    k = np.where(g == "IPv4/UDP", "U|" + df.ip_src.astype(str) + "|" + df.ip_dst.astype(str) + "|" + df.sport.astype(str) + "|" + df.dport.astype(str),
        np.where(g == "IPv4/other", "I|" + df.ip_src.astype(str) + "|" + df.ip_dst.astype(str) + "|" + df.ip_proto.astype(str),
        np.where(df.n_vlan.to_numpy() > 0, "V|" + df.src_mac.astype(str) + "|" + df.dst_mac.astype(str) + "|" + df.vlan_id.astype(str) + "|" + df.inner_type.astype(str),
                 "E|" + df.src_mac.astype(str) + "|" + df.dst_mac.astype(str) + "|" + df.inner_type.astype(str))))
    return k


def xspur_key(df):
    """X-SPUR style flow key: src/dst MAC, src/dst IP, transport ports (missing fields empty)."""
    f = lambda c: df[c].where(df[c] >= 0).astype("Int64").astype(str).replace("<NA>", "")
    return (f("src_mac") + "|" + f("dst_mac") + "|" + f("ip_src") + "|" + f("ip_dst") + "|" + f("sport") + "|" + f("dport")).to_numpy()


def window_count(times, keys):
    """For each packet: number of packets with the same key in (t - RATE_WINDOW_S, t]."""
    out = np.empty(len(times), np.int64)
    order = pd.Series(np.arange(len(times))).groupby(keys).indices
    for _, idx in order.items():
        t = times[idx]
        out[idx] = np.arange(len(idx)) - np.searchsorted(t, t - S.RATE_WINDOW_S, side="right") + 1
    return out


def main():
    S.DERIVED_DIR.mkdir(parents=True, exist_ok=True)
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    frames = []
    for dump in S.DUMPS:
        df = S.C.load_dump(dump)
        sp = S.SP.assign_split(df, dump)
        t = df.t_rel.to_numpy()
        x = pd.DataFrame({"dump": dump, "packet_idx": df.idx, "t": t, "split": sp.split.astype(str), "label": df.label,
                          "keep_length": sp.keep_length, "group": df.group, "stream": stream_key(df), "xspur_flow": xspur_key(df)})
        for c in ("dport", "src_mac", "dst_mac", "ip_src", "ip_dst", "pl_hash", "avtp_hash", "ptp_type", "ptp_seq"):
            x[c] = df[c].to_numpy()
        x["is_udp"] = (df.group == "IPv4/UDP").to_numpy()
        # R3: gPTP Sync interval and sequence repeats (per source MAC), causal
        x["R3a_gptp_sync_interval"] = 0.0
        x["R3b_gptp_seq_repeat"] = 0.0
        sync = (x.group == "gPTP") & (x.ptp_type == PTP_SYNC)
        for mac, g in x[sync].groupby("src_mac"):
            dt = np.diff(g.t.to_numpy(), prepend=np.nan)
            x.loc[g.index, "R3a_gptp_sync_interval"] = np.nan_to_num(-np.log10(np.clip(dt, 1e-6, None)), nan=0.0)
            x.loc[g.index, "R3b_gptp_seq_repeat"] = _seq_repeat(g.t.to_numpy(), g.ptp_seq.to_numpy())
        # R4: identical AVTP PDU seen earlier in this capture (causal running count)
        av = x.avtp_hash.to_numpy() != -1
        x["R4_avtp_pdu_repeat"] = 0.0
        x.loc[av, "R4_avtp_pdu_repeat"] = x[av].groupby("avtp_hash").cumcount().to_numpy()
        # R6 / R7 raw counts in the last 100 ms
        x["cnt_group"] = window_count(t, x.group.to_numpy())
        x["cnt_stream"] = window_count(t, x.stream.to_numpy())
        frames.append(x)
    x = pd.concat(frames, ignore_index=True)
    tr = x[(x.split == "train") & (x.label == "Normal")]

    # R1, R2, R5: sets learned from train Normal
    udp_ports = set(tr.dport[tr.is_udp])
    x["R1_udp_dport_unseen"] = (x.is_udp & ~x.dport.isin(udp_ports)).astype(float)
    seen = {c: set(tr[c][tr[c] >= 0]) for c in ("src_mac", "dst_mac", "ip_src", "ip_dst")}
    x["R2_address_unseen"] = sum(((x[c] >= 0) & ~x[c].isin(seen[c])).astype(float) for c in seen)
    pairs = set(zip(tr.dport[tr.is_udp], tr.pl_hash[tr.is_udp]))
    can = x.is_udp & x.dport.isin(udp_ports)          # ports unseen in train are R1's job
    x["R5_can_payload_unseen"] = 0.0
    x.loc[can, "R5_can_payload_unseen"] = [0.0 if (p, h) in pairs else 1.0 for p, h in zip(x.dport[can], x.pl_hash[can])]
    # R6: z-score per protocol group; R7: z-score per stream key (unseen key / zero std -> its group statistics)
    gs = tr.groupby("group").cnt_group.agg(["mean", "std"])
    gm, gsd = x.group.map(gs["mean"]), x.group.map(gs["std"]).fillna(1.0).clip(lower=1.0)
    x["R6_protocol_rate"] = ((x.cnt_group - gm.fillna(0)) / gsd).fillna(0.0)
    ks = tr.groupby("stream").cnt_stream.agg(["mean", "std"])
    km, ksd = x.stream.map(ks["mean"]), x.stream.map(ks["std"])
    gs2 = tr.groupby("group").cnt_stream.agg(["mean", "std"])
    km = km.fillna(x.group.map(gs2["mean"])).fillna(0.0)
    ksd = ksd.where(ksd > 0).fillna(x.group.map(gs2["std"])).fillna(1.0).clip(lower=1.0)
    x["R7_stream_rate"] = (x.cnt_stream - km) / ksd
    keep = ["dump", "packet_idx", "t", "split", "label", "keep_length", "group", "xspur_flow"] + list(S.RULES)
    x[keep].to_parquet(S.DERIVED_DIR / "packets.parquet", index=False)
    S.write_json(S.OUT_DIR / "01_learned_from_train_normal.json", dict(
        train_normal_packets=len(tr), udp_ports_seen=sorted(map(int, udp_ports)),
        addresses_seen={c: len(v) for c, v in seen.items()}, can_port_payload_pairs_seen=len(pairs),
        group_rate_stats=gs.round(3).to_dict(), streams_with_stats=int(len(ks))))
    print("[done] packet scores:", len(x))


def _seq_repeat(times, seqs):
    """Syncs with the same sequenceId (same source) in the previous SEQ_WINDOW_S seconds (excluding the packet itself)."""
    out = np.zeros(len(times))
    for _, idx in pd.Series(np.arange(len(times))).groupby(seqs).indices.items():
        tt = times[idx]
        out[idx] = np.arange(len(idx)) - np.searchsorted(tt, tt - S.SEQ_WINDOW_S, side="right")
    return out


if __name__ == "__main__":
    main()
