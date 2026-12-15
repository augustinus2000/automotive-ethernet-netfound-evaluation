"""C3-2: per-packet rule scores R1-R10 (higher = more anomalous) for each view, causal (past packets of the same trace
and train-benign statistics only).

Phase A (per trace): view rows in time order, keys and train-independent running quantities.
Phase B: sets / statistics learned from P1 train benign rows of the same view.
Phase C (per trace): rule scores.

data/derived/c3_cards_baselines/scores/<view>.parquet   one row per view row of every C3 trace: trace index, obs_idx,
    relative time, flow key code, labels / roles (evaluation only), rule scores, bookkeeping columns for 04 (never rules).
results/c3_cards_baselines/02_learned_<view>.json       what was learned from train benign
"""
import shutil
from multiprocessing import Pool

import numpy as np
import pandas as pd

import c3_common as S

C = S.C
ETH_IPV4, ETH_IPV6 = 0x0800, 0x86DD
GROUP_OF = {(ETH_IPV6, 17): "IPv6/UDP", (ETH_IPV6, 6): "IPv6/TCP", (ETH_IPV6, 58): "IPv6/ICMPv6",
            (ETH_IPV4, 17): "IPv4/UDP", (ETH_IPV4, 6): "IPv4/TCP", (ETH_IPV4, 1): "IPv4/ICMP"}
ETYPE_GROUP = {0x0806: "ARP", 0x88F7: "gPTP", 0x22F0: "AVTP", 0x88CC: "LLDP"}


def phase_dir(view):
    return S.DERIVED_DIR / "phaseA" / view


def load_view(trace, view):
    """Feature frame (whitelisted columns only) and bookkeeping frame for one trace, view rows in time order."""
    pk = pd.read_parquet(C.packets_path(trace), columns=list(S.FEATURE_COLS) + list(S.BOOK_COLS))
    fd = pd.read_parquet(S.fields_path(trace))
    assert (fd.obs_idx.to_numpy() == pk.obs_idx.to_numpy()).all()
    sel = pk.v2.to_numpy() if view in ("V2", "V2_noimp") else pk.v1.to_numpy()
    if view == "V2_noimp":
        sel = sel & ~pk.ts_imputed.to_numpy()
    pk, fd = pk[sel], fd[sel]
    order = np.lexsort((pk.obs_idx.to_numpy(), pk.ts_ns.to_numpy()))
    pk, fd = pk.iloc[order].reset_index(drop=True), fd.iloc[order].reset_index(drop=True)
    feat = pd.concat([pk[list(S.FEATURE_COLS)], fd[list(S.FIELD_COLS)]], axis=1)
    book = pk[list(S.BOOK_COLS)].copy()
    return feat, book


def _s(a):
    return pd.Series(a).astype(str)


def keys(f):
    """Protocol group, stream key (R7), X-SPUR flow key, endpoint strings."""
    inner, proto = f.inner_type.to_numpy(), f.ip_proto.to_numpy()
    grp = np.array([GROUP_OF.get((i, p)) or ("IPv6/other" if i == ETH_IPV6 else "IPv4/other" if i == ETH_IPV4 else
                                             ETYPE_GROUP.get(i, "other")) for i, p in zip(inner, proto)], dtype=object)
    ip = (f.ip_ver.to_numpy() > 0)
    l4 = np.isin(proto, (6, 17)) & ip & (f.sport.to_numpy() >= 0)
    ips, ipd, sp, dp = _s(f.ip_src), _s(f.ip_dst), _s(f.sport), _s(f.dport)
    pr = _s(proto)
    stream = np.where(l4, "L|" + ips + "|" + ipd + "|" + pr + "|" + sp + "|" + dp,
             np.where(ip, "I|" + ips + "|" + ipd + "|" + pr,
                      "E|" + _s(f.src_mac) + "|" + _s(f.dst_mac) + "|" + _s(f.vlan_id) + "|" + _s(inner)))
    opt = lambda c: f[c].where(f[c] >= 0).astype("Int64").astype(str).replace("<NA>", "")
    flow = (opt("src_mac") + "|" + opt("dst_mac") + "|" + f.ip_src.astype(str) + "|" + f.ip_dst.astype(str) + "|"
            + opt("sport") + "|" + opt("dport")).to_numpy()
    ep_s = np.where(l4, ips + "|" + pr + "|" + sp, "")
    ep_d = np.where(l4, ipd + "|" + pr + "|" + dp, "")
    return grp, stream, flow, ep_s, ep_d, l4


def window_count(t, k, w):
    """For each row: rows with the same key in (t - w, t]."""
    out = np.empty(len(t), np.int64)
    for _, idx in pd.Series(np.arange(len(t))).groupby(k).indices.items():
        tt = t[idx]
        out[idx] = np.arange(len(idx)) - np.searchsorted(tt, tt - w, side="right") + 1
    return out


def tcp_unanswered(f, t):
    """R5 raw: per TCP row, TCP rows to the same destination IP in (t - 1 s, t] whose reverse 4-tuple had not appeared."""
    tcp = np.where(f.tcp_flags.to_numpy() >= 0)[0]
    src, dst = f.ip_src.to_numpy(), f.ip_dst.to_numpy()
    sp, dp = f.sport.to_numpy(), f.dport.to_numpy()
    seen, un = set(), np.zeros(len(tcp), bool)
    for j, i in enumerate(tcp):
        fwd = (src[i], dst[i], sp[i], dp[i])
        un[j] = (dst[i], src[i], dp[i], sp[i]) not in seen
        seen.add(fwd)
    out = np.zeros(len(t), np.int64)
    for _, gi in pd.Series(np.arange(len(tcp))).groupby(dst[tcp]).indices.items():
        rows = tcp[gi]
        tt = t[rows]
        cu = np.concatenate([[0], np.cumsum(un[gi])])
        lo = np.searchsorted(tt, tt - S.EVENT_WINDOW_S, side="right")
        out[rows] = cu[np.arange(len(gi)) + 1] - cu[lo]
    return out


def rtp_raw(f, t, stream):
    """R9 raw, per UDP stream with RTP candidates: sequence step, signed timestamp step (vs the previous RTP row of the
    stream), conflict (same stream, SSRC, seq within 1 s with a different payload hash), and SSRC different from the
    stream's first SSRC in this trace."""
    n = len(t)
    seq_step = np.full(n, -1, np.int64)
    ts_step = np.zeros(n, np.int64)
    has_prev = np.zeros(n, bool)
    conflict = np.zeros(n, bool)
    ssrc_change = np.zeros(n, bool)
    v2 = f.rtp_v2.to_numpy()
    if not v2.any():
        return seq_step, ts_step, has_prev, conflict, ssrc_change
    seq, ts, ssrc, ph = f.rtp_seq.to_numpy(), f.rtp_ts.to_numpy(), f.rtp_ssrc.to_numpy(), f.pl_hash.to_numpy()
    cand = set(stream[v2])
    for k, idx in pd.Series(np.arange(n)).groupby(stream).indices.items():
        if k not in cand:
            continue
        last, recent = None, {}
        for i in idx:
            if not v2[i]:
                continue
            if last is None:
                first_ssrc = ssrc[i]
            ssrc_change[i] = ssrc[i] != first_ssrc
            if last is not None:
                seq_step[i] = (seq[i] - seq[last]) % 65536
                d = (ts[i] - ts[last]) % (1 << 32)
                ts_step[i] = d - (1 << 32) if d >= (1 << 31) else d
                has_prev[i] = True
            r = recent.get((ssrc[i], seq[i]))
            if r is not None and t[i] - r[0] <= S.EVENT_WINDOW_S and r[1] != ph[i]:
                conflict[i] = True
            recent[(ssrc[i], seq[i])] = (t[i], ph[i])
            last = i
    return seq_step, ts_step, has_prev, conflict, ssrc_change


def prep(args):
    view, ti, row = args
    f, book = load_view(row["trace"], view)
    t = (f.ts_ns.to_numpy() - f.ts_ns.to_numpy().min()) / 1e9 if len(f) else np.zeros(0)
    grp, stream, flow, ep_s, ep_d, l4 = keys(f)
    x = pd.DataFrame({"trace_i": ti, "obs_idx": f.obs_idx.to_numpy(), "t": t, "group": grp, "stream": stream, "flow": flow,
                      "ep_s": ep_s, "ep_d": ep_d, "l4": l4})
    for c in ("src_mac", "dst_mac", "ip_src", "ip_dst", "ip_proto", "ip_ttl", "inner_type", "sport", "dport", "wirelen",
              "tcp_flags", "tcp_window", "tcp_opts", "rtp_v2", "rtp_ssrc"):
        x[c] = f[c].to_numpy()
    x["cnt_stream"] = window_count(t, stream, S.RATE_WINDOW_S)
    x["cnt_group"] = window_count(t, grp, S.RATE_WINDOW_S)
    x["tcp_unans"] = tcp_unanswered(f, t)
    x["flow_first"] = ~pd.Series(flow).duplicated().to_numpy()
    x["rtp_seq_step"], x["rtp_ts_step"], x["rtp_has_prev"], x["rtp_conflict"], x["rtp_ssrc_change"] = rtp_raw(f, t, stream)
    for c in S.BOOK_COLS:                                    # carried for evaluation / diagnostics only
        x["bk_" + c] = book[c].to_numpy()
    x.to_parquet(phase_dir(view) / f"{ti:03d}.parquet", index=False)
    return ti, len(x)


def learn(tr):
    """Sets and statistics from train-benign rows (tr: concatenated phase-A frames of the P1 train traces)."""
    L = {}
    L["addr"] = {c: set(tr[c][(tr[c] != -1) & (tr[c] != "")]) for c in ("src_mac", "dst_mac", "ip_src", "ip_dst")}
    L["endpoints"] = set(tr.ep_s[tr.l4]) | set(tr.ep_d[tr.l4])
    # TCP service endpoints: endpoints that talked to >= 2 distinct peer endpoints in train (listening ports);
    # UDP ports are kept literally. Used by R3 to replace ephemeral TCP ports.
    tc = tr[tr.l4 & (tr.ip_proto == 6)]
    peers = pd.concat([pd.DataFrame({"ep": tc.ep_s, "peer": tc.ep_d}), pd.DataFrame({"ep": tc.ep_d, "peer": tc.ep_s})])
    L["tcp_service"] = set(peers.groupby("ep").peer.nunique().loc[lambda s: s >= 2].index)
    L["len_keys"] = set(length_key(tr, L))
    L["tcp_flags"] = set(tr.tcp_flags[tr.tcp_flags >= 0])
    L["flows"] = set(tr.flow)
    L["group_stats"] = tr.groupby("group").cnt_group.agg(["mean", "std"])
    L["stream_stats"] = tr.groupby("stream").cnt_stream.agg(["mean", "std"])
    L["stream_group_stats"] = tr.groupby("group").cnt_stream.agg(["mean", "std"])
    # RTP streams: UDP streams with >= RTP_MIN_PKTS rows, >= RTP_MIN_FRAC RTP v2, dominant SSRC >= RTP_MIN_FRAC
    u = tr[tr.l4 & (tr.ip_proto == 17)]
    g = u.groupby("stream")
    st = pd.DataFrame({"n": g.size(), "v2": g.rtp_v2.mean()})
    dom = u[u.rtp_v2].groupby("stream").rtp_ssrc.agg(lambda s: s.value_counts(normalize=True).iloc[0])
    st["dom"] = dom.reindex(st.index).fillna(0)
    rtp = st[(st.n >= S.RTP_MIN_PKTS) & (st.v2 >= S.RTP_MIN_FRAC) & (st.dom >= S.RTP_MIN_FRAC)].index
    L["rtp"] = {}
    for k in rtp:
        r = tr[(tr.stream == k) & tr.rtp_v2]
        p = r[r.rtp_has_prev]
        L["rtp"][k] = dict(steps=set(p.rtp_seq_step), ts_min=int(p.rtp_ts_step.min()), ts_max=int(p.rtp_ts_step.max()),
                           ssrc=set(r.rtp_ssrc), n=len(r))
    # R10 sender fingerprints per source MAC
    L["fp"] = {}
    for mac, gm in tr.groupby("src_mac"):
        tcpm = gm.tcp_flags >= 0
        L["fp"][mac] = dict(ttl=set(gm.ip_ttl[gm.ip_ttl >= 0]), win=set(gm.tcp_window[tcpm]), opts=set(gm.tcp_opts[tcpm]))
    return L


def length_key(x, L):
    """R3 key: (protocol, src port, dst port, frame length); TCP ports of non-service endpoints -> 'e'."""
    sp, dp = x.sport.astype(str), x.dport.astype(str)
    tcp = (x.ip_proto == 6) & x.l4
    sp = sp.where(~tcp | x.ep_s.isin(L["tcp_service"]), "e")
    dp = dp.where(~tcp | x.ep_d.isin(L["tcp_service"]), "e")
    wl = x.wirelen.astype(str)
    return np.where(x.l4, "L|" + x.ip_proto.astype(str) + "|" + sp + "|" + dp + "|" + wl,
                    "O|" + x.inner_type.astype(str) + "|" + x.ip_proto.astype(str) + "|" + wl)


_L = None


def _init(L):
    global _L
    _L = L


def score(args):
    view, ti = args
    L = _L
    x = pd.read_parquet(phase_dir(view) / f"{ti:03d}.parquet")
    out = pd.DataFrame({"trace_i": x.trace_i, "obs_idx": x.obs_idx, "t": x.t})
    # R1
    out["R1_address_unseen"] = sum(((x[c] != -1) & (x[c] != "") & ~x[c].isin(L["addr"][c])).astype(float)
                                   for c in ("src_mac", "dst_mac", "ip_src", "ip_dst"))
    # R2
    out["R2_endpoint_unseen"] = (x.l4 & ~x.ep_s.isin(L["endpoints"]) & ~x.ep_d.isin(L["endpoints"])).astype(float)
    # R3
    out["R3_length_unseen"] = (~pd.Series(length_key(x, L)).isin(L["len_keys"])).astype(float).to_numpy()
    # R4
    out["R4_tcp_flags_unseen"] = ((x.tcp_flags >= 0) & ~x.tcp_flags.isin(L["tcp_flags"])).astype(float)
    # R5
    out["R5_tcp_unanswered"] = x.tcp_unans.astype(float)
    # R6: first appearances (in this trace) of flow keys unseen in train, in the last 1 s
    t = x.t.to_numpy()
    ev = np.sort(t[x.flow_first.to_numpy() & ~x.flow.isin(L["flows"]).to_numpy()])
    out["R6_new_flow_rate"] = (np.searchsorted(ev, t, side="right") - np.searchsorted(ev, t - S.EVENT_WINDOW_S, side="right")).astype(float)
    # R7 / R8: z-scores (unseen stream key / zero std -> its group statistics; std floor 1)
    gs = L["group_stats"]
    gm, gsd = x.group.map(gs["mean"]).fillna(0.0), x.group.map(gs["std"]).fillna(1.0).clip(lower=1.0)
    out["R8_protocol_rate"] = ((x.cnt_group - gm) / gsd).to_numpy()
    ks, gs2 = L["stream_stats"], L["stream_group_stats"]
    km = x.stream.map(ks["mean"]).fillna(x.group.map(gs2["mean"])).fillna(0.0)
    ksd = x.stream.map(ks["std"])
    ksd = ksd.where(ksd > 0).fillna(x.group.map(gs2["std"])).fillna(1.0).clip(lower=1.0)
    out["R7_stream_rate"] = ((x.cnt_stream - km) / ksd).to_numpy()
    # R9 (and the replaced first definition R9orig, not in the unions)
    r9, r9o = np.zeros(len(x)), np.zeros(len(x))
    for k, spec in L["rtp"].items():
        m = (x.stream == k).to_numpy()
        if not m.any():
            continue
        v2 = x.rtp_v2.to_numpy()[m]
        hp = x.rtp_has_prev.to_numpy()[m]
        step = x.rtp_seq_step.to_numpy()[m]
        tss = x.rtp_ts_step.to_numpy()[m]
        common = ((~v2).astype(float) + (v2 & hp & ~np.isin(step, list(spec["steps"])))
                  + (v2 & x.rtp_conflict.to_numpy()[m]))
        r9[m] = common + (v2 & hp & (tss < min(spec["ts_min"], 0))) + (v2 & x.rtp_ssrc_change.to_numpy()[m])
        r9o[m] = (common + (v2 & hp & ((tss < spec["ts_min"]) | (tss > spec["ts_max"])))
                  + (v2 & ~np.isin(x.rtp_ssrc.to_numpy()[m], list(spec["ssrc"]))))
    out["R9_rtp_continuity"] = r9
    out["R9orig_rtp_vs_train"] = r9o
    # R10
    r10 = np.zeros(len(x))
    for mac, idx in pd.Series(np.arange(len(x))).groupby(x.src_mac.to_numpy()).indices.items():
        fp = L["fp"].get(mac)
        if fp is None:
            continue
        g = x.iloc[idx]
        tcpm = (g.tcp_flags >= 0).to_numpy()
        bad = ((g.ip_ttl >= 0) & ~g.ip_ttl.isin(fp["ttl"])).to_numpy()
        bad |= tcpm & ~g.tcp_window.isin(fp["win"]).to_numpy()
        bad |= tcpm & ~g.tcp_opts.isin(fp["opts"]).to_numpy()
        r10[idx] = bad
    out["R10_sender_fingerprint"] = r10
    # X-SPUR flow key code (per trace) and bookkeeping
    out["flow_code"] = pd.factorize(x.flow)[0].astype(np.int64)
    for c in x.columns:
        if c.startswith("bk_"):
            out[c] = x[c].to_numpy()
    return out


def summary(L, tr, view):
    return dict(view=view, train_benign_rows=len(tr),
                addresses_seen={c: len(v) for c, v in L["addr"].items()}, endpoints_seen=len(L["endpoints"]),
                tcp_service_endpoints=len(L["tcp_service"]), length_keys_seen=len(L["len_keys"]),
                tcp_flags_seen=sorted(int(v) for v in L["tcp_flags"]), flow_keys_seen=len(L["flows"]),
                streams_with_rate_stats=int(len(L["stream_stats"])), group_rate_stats=L["group_stats"].round(3).to_dict(),
                rtp_streams={k: dict(rows=v["n"], seq_steps=sorted(int(s) for s in v["steps"]), ts_step_min=v["ts_min"],
                                     ts_step_max=v["ts_max"], ssrc_count=len(v["ssrc"])) for k, v in L["rtp"].items()},
                sender_fingerprints={str(m): dict(ttl=len(v["ttl"]), tcp_window=len(v["win"]), tcp_opts=len(v["opts"]))
                                     for m, v in L["fp"].items()})


def main():
    S.OUT_DIR.mkdir(parents=True, exist_ok=True)
    cat = S.catalog()
    cat.to_csv(S.OUT_DIR / "02_traces.csv", index=False,
               columns=["trace", "name", "curated_split", "category", "attack_type", "p1_role", "eval_a_xspur",
                        "eval_b_session", "eval_other_fp", "eval_attack_extra"])
    rows = cat.to_dict("records")
    train_i = [i for i, r in enumerate(rows) if r["p1_role"] == "train"]
    (S.DERIVED_DIR / "scores").mkdir(parents=True, exist_ok=True)
    for view in S.VIEWS:
        pd_ = phase_dir(view)
        if pd_.exists():
            shutil.rmtree(pd_)
        pd_.mkdir(parents=True)
        order = sorted(range(len(rows)), key=lambda i: -rows[i]["file_size"])
        with Pool(S.N_PROC) as pool:
            for ti, n in pool.imap_unordered(prep, [(view, i, rows[i]) for i in order]):
                pass
        tr = pd.concat([pd.read_parquet(pd_ / f"{i:03d}.parquet") for i in train_i], ignore_index=True)
        assert not tr.bk_malicious.any()
        L = learn(tr)
        S.write_json(S.OUT_DIR / f"02_learned_{view}.json", summary(L, tr, view))
        del tr
        with Pool(S.N_PROC, initializer=_init, initargs=(L,)) as pool:
            parts = pool.map(score, [(view, i) for i in range(len(rows))])
        sc = pd.concat(parts, ignore_index=True)
        sc.to_parquet(S.scores_path(view), index=False)
        shutil.rmtree(pd_)
        print(f"[{view}] rows {len(sc):,}", flush=True)
    shutil.rmtree(S.DERIVED_DIR / "phaseA", ignore_errors=True)


if __name__ == "__main__":
    main()
