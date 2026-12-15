"""C2-7: CARDS_SHORTCUT.md and manifest.json."""
import datetime
import json
import platform
import subprocess

import numpy as np
import pandas as pd
import torch

import c2_common as S

O = S.OUT_DIR
A = list(S.ATTACKS)
NF = f"netFound_kNN_k{S.K_FIXED}"
SHOW = [NF, "netFound_Mahalanobis", "packet_count_raw", "packet_count_abs_dev_from_train_median", "burst_count_raw",
        "burst_count_abs_dev_from_train_median", "duration_abs_dev_from_train_median", "bytes_sum_abs_dev_from_train_median",
        "dport_novelty", "metadata_all_Mahalanobis", "metadata_no_count_Mahalanobis", f"metadata_all_kNN_k{S.K_FIXED}",
        f"metadata_no_count_kNN_k{S.K_FIXED}"]
DIAG = ["D_unpaired", "D_rxtx_delay_recent", "D_iface_unseen", "D_capture_day"]
KEY = [NF, "packet_count_raw", "burst_count_abs_dev_from_train_median", "dport_novelty"]


def md(df, fmt="{:.4f}"):
    return S.md(df.reset_index(drop=True), fmt)


def macro(met):
    m = met[met.task.isin(A)].groupby(["view", "run", "method", "eval_set", "score"]).agg(
        auroc=("auroc", "mean"), auprc=("auprc", "mean"), attacks=("task", "nunique")).reset_index()
    m["task"] = "macro"
    return m


def wide(met, view, run, method, scores, metric, sets=("a", "b")):
    x = met[(met.view == view) & (met.run == run) & (met.method == method) & met.score.isin(scores) & met.eval_set.isin(sets)]
    x = x.assign(col=x.eval_set + "/" + x.task)
    p = x.pivot_table(index="score", columns="col", values=metric, aggfunc="first")
    cols = [f"{s}/{t}" for s in sets for t in ["macro", "overall"] + A if f"{s}/{t}" in p.columns]
    return p.reindex([s for s in scores if s in p.index])[cols].reset_index()


def main():
    met = pd.read_csv(O / "05_metrics.csv")
    met = pd.concat([met, macro(met)], ignore_index=True)
    cm = pd.read_csv(O / "05_count_matched.csv")
    cmd = pd.read_csv(O / "05_count_matched_detail.csv")
    thr = pd.read_csv(O / "05_thresholds.csv")
    bs = pd.read_csv(O / "05_benign_session.csv")
    dist = pd.read_csv(O / "03_count_distribution.csv")
    cov = pd.read_csv(O / "03_coverage.csv")
    ind = pd.read_csv(O / "03_indirect_paths.csv")
    rtp = pd.read_csv(O / "03_replacertp_flow.csv")
    ic = pd.read_csv(O / "06_input_checks.csv")
    rows_n = pd.read_csv(O / "02_subflow_rows.csv")
    tr = S.traces()
    L = []
    w = L.append
    w("# CARDS_SHORTCUT — CarDS에서 netFound subflow 표현과 단순 통계량·세션 지름길 비교 (C2)\n")
    w("이 파일은 `repro/c2_cards_shortcut/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.\n")
    w("## 설정\n")
    w("- 질문: CarDS에서 netFound(frozen) 표현의 탐지 성능이 패킷 수 같은 단순 통계량이나 세션 차이로 설명되는가. TOW-IDS 2단계를 CarDS에 적용했다.")
    w("- 입력: C1 view pcap(classic pcap, pcapng comment 없음, sha256을 C1 manifest와 대조). ①③은 원본, ①과 ③ 결과는 C1과 바이트 단위로 같다(14절).")
    w("  - **주 입력은 'V2 분할 보정'**이다. ②만 C1의 5-tuple 분할기(`cc_common.split_connections`)로 바꿨다. PcapSplitter 결함(C1 4.3절)이 Nmap sA·sF malicious를 대부분 지워서, 원본 실행 결과로는 표현을 비교할 수 없기 때문이다. **원본 동작이 아니다.**")
    w("  - 'V2 원본 실행'(PcapSplitter)은 실제 파이프라인 결과로 보조 행(pktcap, kNN과 주요 baseline)만 낸다(10절). 'V1 분할 보정'은 민감도 분석이다(9절).")
    w("- 분할·평가 집합: `splits.assign_split_cards`와 `eval_masks`만 쓴다(C1 `traces()`). memory = P1 train benign 10 trace의 모든 subflow, threshold = P1 val benign 2 trace. test 라벨은 평가에만 쓴다. 분할이 trace 단위라 split 경계에 걸치는 subflow는 없다.")
    w("- subflow 방식")
    w("  - `pktcap`: `Tokenize_subflow_meta_pktcap.py`를 **수정 없이** 기본값(12 burst / burst당 6 / stride 12 / 72 cap)으로 실행. flow 전체를 덮는다.")
    w("  - `fixed12`(대조, 2단계와 같은 정의): flow의 패킷을 시간순으로 정확히 12개씩 자른다(나머지 버림). **12패킷 미만 flow는 subflow가 없으므로 1–2패킷 flow인 Nmap과 RestAPI malicious는 대부분 빠진다**(6절). 긴 flow 안의 ReplaceRTP를 패킷 수 통제 아래에서 본다.")
    w("  - `fixed1`(대조): 같은 정의에서 N = 1. 패킷 하나가 subflow 하나다. 패킷 수·burst 수·IAT·duration이 모두 상수라 **헤더 내용만 남는다**. 1패킷 flow인 Nmap에서 패킷 수 지름길을 통제하는 조건이다.")
    w("  - fixed12와 fixed1은 패킷 수만 통제한다. fixed12에서 burst 구조와 duration 차이는 남는다.")
    w(f"- 점수: netFound-small frozen, masked pooling(attention_mask 평균), kNN = cosine 거리 평균, **k = {S.K_FIXED} 고정**(사전 결정). 같은 memory 벡터는 한 번만 두고 개수로 가중한다(fixed1, 수학적으로 같음). Mahalanobis(LedoitWolf)와 다른 k는 보조다.")
    w("- baseline(2단계와 같은 정의): 패킷 수, burst 수, duration, bytes 합(원값과 train 중앙값으로부터의 거리), dport 신규성(1 − train 빈도, dport = subflow가 속한 flow의 첫 패킷 목적지 포트), 메타데이터 9개(`metadata_all`)와 count 관련 2개를 뺀 7개(`metadata_no_count`)의 kNN·Mahalanobis.")
    w("- **세션 진단 점수(`D_*`)는 평가 교란 진단이며 주 결과가 아니다.** CARDS_DATASET 10절의 제외 항목(짝 여부, Rx→Tx 지연, 인터페이스, 캡처 날짜)을 C3와 같은 정의로 패킷마다 만들고 subflow 안 최댓값을 쓴다(7절).")
    w("- 지표: AUROC / AUPRC. (a) `eval_a_xspur`: 공격별 = 10개 trace의 benign 전체 + 그 공격의 malicious. (b) `eval_b_session`: 공격별 = 그 공격 trace 안의 subflow만. subflow 라벨 = malicious 패킷이 1개 이상.")
    w("  - **주 요약은 공격 5개 AUROC의 단순 평균(macro)**이다(결과 전에 정함). `overall`은 subflow 수가 많은 Nmap sA가 좌우한다.")
    w(f"  - (a)−(b) AUROC 차이가 {S.GAP_FLAG} 이상이면 '세션 교란 의존 가능'으로 표시한다(C3와 같은 기준).")
    w("- **netFound 입력에는 IP 주소·MAC·포트가 없다.** 토큰은 IP hl·tos·tl·flags·ttl, TCP flags·wsize·seq·ack·urp, UDP len, ICMP type·code, payload 앞 12 B이고, 그 밖에 burst별 방향·bytes·패킷 수·IAT와 protocol이 들어간다(8절 시험). 그래서 **C3에서 Nmap을 잡은 '처음 보는 주소'(R1) 신호를 netFound는 쓸 수 없다.** 주소는 flow 분할과 방향 판정에만 간접적으로 쓰인다.\n")
    w("subflow 수(run, 방식, 역할)\n")
    rr = rows_n.merge(tr[["stem", "role"]], on="stem").groupby(["view", "run", "method", "role"]).rows.sum().unstack("role").reset_index()
    w(md(rr) + "\n")

    w("## 1. 주 요약 (V2 분할 보정): 공격 5개 macro AUROC\n")
    x = met[(met.view == "V2") & (met.run == "fix") & (met.task == "macro") & met.score.isin(SHOW + DIAG) & met.eval_set.isin(["a", "b"])]
    x = x.assign(col=x.method + " " + x.eval_set).pivot_table(index="score", columns="col", values="auroc", aggfunc="first")
    cols = [f"{m} {e}" for m in S.METHODS[("V2", "fix")] for e in ("a", "b")]
    x = x.reindex([s for s in SHOW + DIAG if s in x.index])[cols].reset_index()
    w(md(x) + "\n")
    w("- 열 이름은 `방식 평가집합`이다. `D_*` 행은 평가 교란 진단이다.")
    w("- macro는 양성 subflow가 있는 공격만 평균한다. 방식마다 들어간 공격이 다르므로 열끼리 직접 비교하지 않는다(아래 표). **fixed12의 macro는 ReplaceRTP 하나의 값이다**(Nmap·RestAPI는 12패킷 미만 flow라 subflow가 없다).\n")
    x = met[(met.view == "V2") & (met.run == "fix") & (met.score == NF) & met.eval_set.isin(["a", "b"]) & met.task.isin(A)]
    x = x.groupby(["method", "eval_set"]).task.apply(lambda v: ", ".join(a for a in A if a in set(v))).unstack("eval_set").reset_index()
    w("macro에 들어간 공격\n")
    w(md(x) + "\n")
    w("macro AUPRC\n")
    x = met[(met.view == "V2") & (met.run == "fix") & (met.task == "macro") & met.score.isin(SHOW) & met.eval_set.isin(["a", "b"])]
    x = x.assign(col=x.method + " " + x.eval_set).pivot_table(index="score", columns="col", values="auprc", aggfunc="first")
    w(md(x.reindex([s for s in SHOW if s in x.index])[cols].reset_index()) + "\n")

    w("## 2. 공격별 결과 (V2 분할 보정)\n")
    for method in S.METHODS[("V2", "fix")]:
        for metric in ("auroc", "auprc"):
            w(f"### {method} — {metric.upper()}\n")
            w(md(wide(met, "V2", "fix", method, SHOW + DIAG, metric)) + "\n")
    w("양성 subflow 수 / 음성 subflow 수 (V2 분할 보정)\n")
    n = met[(met.view == "V2") & (met.run == "fix") & (met.score == NF) & met.eval_set.isin(["a", "b"]) & (met.task != "macro")]
    n = n.assign(col=n.eval_set + "/" + n.task, v=n.n_pos.astype(int).map("{:,}".format) + " / " + (n.n - n.n_pos).astype(int).map("{:,}".format))
    n = n.pivot_table(index="method", columns="col", values="v", aggfunc="first")
    w(md(n[[c for c in [f"{s}/{t}" for s in ("a", "b") for t in ["overall"] + A] if c in n.columns]].reset_index()) + "\n")
    w("- RestAPI crash는 양성 subflow가 매우 적어(malicious 5패킷) AUROC를 해석하지 않는다.\n")

    w(f"## 3. (a)와 (b)의 AUROC 차이 (V2 분할 보정, ≥ {S.GAP_FLAG}이면 `*`)\n")
    for method in S.METHODS[("V2", "fix")]:
        x = met[(met.view == "V2") & (met.run == "fix") & (met.method == method) & met.score.isin(SHOW + DIAG) & met.eval_set.isin(["a", "b"])]
        p = x.pivot_table(index=["score", "task"], columns="eval_set", values="auroc", aggfunc="first").dropna()
        p["gap"] = p["a"] - p["b"]
        g = p["gap"].unstack("task")
        g = g.reindex([s for s in SHOW + DIAG if s in g.index])[[c for c in ["macro"] + A if c in g.columns]]
        g = g.apply(lambda col: col.map(lambda v: "" if pd.isna(v) else f"{v:+.3f}" + (" *" if v >= S.GAP_FLAG else "")))
        w(f"### {method}\n")
        w(md(g.reset_index()) + "\n")

    w("## 4. subflow 패킷 수 분포 (train benign 대비)\n")
    w("- `frac_1pkt` = 패킷 1개인 subflow 비율. pktcap에서는 flow 하나가 1패킷이면 subflow도 1패킷이다.\n")
    order = ["train benign", "val benign", "test benign (benign traces)"] + [f"test benign in {a} trace" for a in A] + [f"test malicious {a}" for a in A]
    for (view, run, method) in (("V2", "fix", "pktcap"), ("V2", "fix", "fixed12"), ("V1", "fix", "pktcap"), ("V2", "orig", "pktcap")):
        x = dist[(dist.view == view) & (dist.run == run) & (dist.method == method)].set_index("group").reindex(order).dropna(how="all").reset_index()
        w(f"### {S.RUN_LABEL[(view, run)]} — {method}\n")
        w(md(x[["group", "subflows", "frac_1pkt", "frac_2pkt", "frac_le12", "q1", "median", "q3", "mean", "median_bursts"]]) + "\n")

    w("## 5. 패킷 수를 맞춘 비교 (pktcap)\n")
    w("- 같은 패킷 수를 가진 benign·malicious subflow끼리만 AUROC를 계산한다(2단계 정의). `pair_weighted` = (음성 수 × 양성 수) 가중 평균, `macro_counts_ge30` = 양쪽 30개 이상인 패킷 수의 단순 평균. `pos_covered` = 비교에 들어간 양성 비율.")
    w("- fixed12와 fixed1은 모든 subflow의 패킷 수가 같으므로 1·2절 값이 곧 패킷 수를 맞춘 결과다.\n")
    for (view, run) in (("V2", "fix"), ("V1", "fix"), ("V2", "orig")):
        x = cm[(cm.view == view) & (cm.run == run) & cm.score.isin([NF, "packet_count_raw", "burst_count_raw", "dport_novelty", "metadata_no_count_Mahalanobis", "D_unpaired"])].copy()
        x["pos_covered"] = x.pos_covered.astype(int).map("{:,}".format) + "/" + x.pos_total.astype(int).map("{:,}".format)
        w(f"### {S.RUN_LABEL[(view, run)]}\n")
        w(md(x[["eval_set", "task", "score", "unmatched_auroc", "pair_weighted_auroc", "macro_auroc_counts_ge30", "counts_ge30", "pos_covered"]]
             .sort_values(["eval_set", "task", "score"])) + "\n")
    w("### 1·2패킷 subflow 안의 AUROC (V2 분할 보정, pktcap, Nmap)\n")
    x = cmd[(cmd.view == "V2") & (cmd.run == "fix") & cmd["count"].isin([1, 2]) & cmd.task.str.startswith("Nmap") &
            cmd.score.isin([NF, "dport_novelty", "metadata_no_count_Mahalanobis", "D_unpaired"])]
    w(md(x[["eval_set", "task", "count", "score", "n_neg", "n_pos", "auroc"]].sort_values(["eval_set", "task", "count", "score"])) + "\n")

    w("## 6. subflow가 덮는 패킷 (단계별, malicious / benign)\n")
    c = cov.merge(tr[["stem", "role", "attack"]], on="stem")
    c["group"] = np.where(c.attack.eq(""), c.role + " benign traces", c.role + " " + c.attack)
    for (view, run) in S.RUNS:
        x = c[(c.view == view) & (c.run == run)].groupby(["group", "stage"])[["benign", "malicious"]].sum().reset_index()
        x["v"] = x.malicious.map("{:,}".format) + " / " + x.benign.map("{:,}".format)
        p = x.pivot_table(index="group", columns="stage", values="v", aggfunc="first").reset_index()
        w(f"### {S.RUN_LABEL[(view, run)]} (malicious / benign 패킷)\n")
        w(md(p) + "\n")

    w("## 7. 세션 지름길 진단 — **평가 교란 진단, 주 결과 아님**\n")
    w("- `D_*`는 탐지 특징에서 뺀 항목만으로 만든 점수다. (a)에서 높고 (b)에서 0.5 근처면 trace·세션 단위 차이, (b)에서도 높으면 패킷 단위 기록 차이다(C3 7절과 같은 해석). netFound 입력에는 이 항목이 직접 들어가지 않는다(8절).")
    w("- 1·2절 표의 `D_*` 행과 같은 값이다. 아래는 공격별 AUROC다.\n")
    for method in S.METHODS[("V2", "fix")]:
        w(f"### {method}\n")
        w(md(wide(met, "V2", "fix", method, DIAG, "auroc")) + "\n")
    w("### 정상끼리 비교: test 공격 trace의 benign vs benign trace의 benign — **평가 교란 진단, 주 결과 아님**\n")
    w("- malicious 라벨 없이 trace 소속(공격 세션 여부)만 쓴다. AUROC가 0.5보다 크면 그 점수가 공격 세션의 정상 트래픽을 더 이상하다고 본다는 뜻이다. 즉 (a)의 점수에 세션 차이가 섞일 수 있다.\n")
    x = bs[(bs.run == "fix")].pivot_table(index="score", columns=["view", "method"], values="auroc", aggfunc="first")
    x.columns = [f"{v} {m}" for v, m in x.columns]
    w(md(x.reindex([s for s in SHOW + DIAG if s in x.index]).reset_index()) + "\n")

    w("## 8. 제외 정보가 netFound 입력에 들어가는 경로\n")
    w("### 직접 경로 시험 (`06_input_checks.csv`)\n")
    w(md(ic) + "\n")
    w("- comment 필드(Interface, Direction, Port, Propagation, Origin, Label)와 인터페이스 번호는 classic pcap에 쓸 자리가 없다(T1). MAC·VLAN은 추출 레코드에 없다(T2). 주소·포트는 추출되지만 tokenizer가 포트를 읽고 버리며, 주소는 flow 안 방향 판정에만 쓴다(T3). 절대 시각과 `start_time`·`end_time`·`flow_duration`은 모델에 들어가지 않는다(T4, T5; driver는 `flow_duration`을 `base_transformer`에 넘기지 않는다).")
    w("- 따라서 **직접 경로는 없다.** 아래 간접 경로가 남는다.\n")
    w("### 간접 경로\n")
    w("1. **timestamp 출처와 Rx→Tx 지연**: V2에서 쌍은 Tx 시각, 짝 없는 Rx는 Rx 시각을 쓴다. malicious는 주입 시각이라 Rx→Tx 지연이 없다. 이 차이가 IAT와 10 ms burst 분할에 들어갈 수 있다. V1은 모든 행이 Tx 시각이다(9절).")
    w("2. **짝 여부와 view 구성**: ReplaceRTP flow에는 공격 장치가 중계하지 않은 원본 카메라 프레임(짝 없는 Rx)과 교체 프레임(malicious Tx)이 함께 들어간다. V1에서는 원본 Rx가 빠진다(아래 표, 9절).")
    w("3. **`ts_imputed`**: DoIP 보정 패킷은 앞 패킷 시각을 받아 IAT가 0이 된다(모두 benign). 그런 subflow를 뺀 V2_noimp를 9절에 낸다.")
    w("4. **방향 채널(원본 동작)**: 추출된 TCP flow는 모두 IPv6라 주소 32비트 절단으로 방향을 잃고(C1 5절), UDP(IPv4) flow는 한 방향 트래픽뿐이다. 그래서 모든 subflow에서 방향 토큰이 한 값이다(`frac_all_same_direction`). 방향은 benign과 malicious를 가르는 정보가 될 수 없다.\n")
    x = ind[(ind.run == "fix") & (ind.method == "pktcap")]
    w("subflow별 간접 경로 지표 (pktcap)\n")
    w(md(x[["view", "group", "subflows", "frac_rows_with_rx_time", "mean_frac_rx_time", "rows_with_imputed", "frac_all_same_direction", "frac_unpaired_any"]]) + "\n")
    w("ReplaceRTP test trace에서 malicious가 가장 많은 connection flow의 구성 (view별, 인터페이스·방향·짝 여부·malicious별 패킷 수)\n")
    w(md(rtp) + "\n")

    w("## 9. 민감도: V1(Tx만), V2_noimp(보정 timestamp subflow 제외)\n")
    for metric in ("auroc",):
        x = met[(met.run == "fix") & met.score.isin(KEY) & met.eval_set.isin(["a", "b"]) & met.task.isin(["macro"] + A)]
        x = x.assign(col=x.eval_set + "/" + x.task).pivot_table(index=["method", "score", "view"], columns="col", values=metric, aggfunc="first")
        cols = [f"{s}/{t}" for s in ("a", "b") for t in ["macro"] + A if f"{s}/{t}" in x.columns]
        w(md(x[cols].reset_index().sort_values(["method", "score", "view"])) + "\n")

    w("## 10. 보조: V2 원본 실행 (PcapSplitter, pktcap)\n")
    w("- 실제 netFound 파이프라인 그대로다. PcapSplitter 결함으로 Nmap sA·sF malicious 대부분이 subflow에 없다(6절). 남은 subflow만 평가하므로 공격 간 비교에는 쓰지 않는다.\n")
    x = met[(met.view == "V2") & (met.run == "orig")]
    w(md(wide(x, "V2", "orig", "pktcap", [s for s in SHOW + DIAG if s in set(x.score)], "auroc")) + "\n")

    w("## 11. 보조: curated train 공격 trace (`eval_attack_extra`, 같은 trace 안 benign vs malicious)\n")
    for method in S.METHODS[("V2", "fix")]:
        x = met[(met.view == "V2") & (met.run == "fix") & (met.method == method) & (met.eval_set == "extra") & met.score.isin(SHOW + DIAG)]
        p = x.pivot_table(index="score", columns="task", values="auroc", aggfunc="first")
        w(f"### {method} — AUROC\n")
        w(md(p.reindex([s for s in SHOW + DIAG if s in p.index])[[c for c in ["macro", "overall"] + A if c in p.columns]].reset_index()) + "\n")

    w("## 12. val benign 기준 threshold — FPR / FNR (보조)\n")
    w("- threshold = val benign 점수 중 `score > t` 비율이 α 이하가 되는 가장 작은 t(C3 `threshold`). FNR은 (a) 공격별 malicious subflow, FPR은 각 평가 집합의 benign subflow.\n")
    x = thr[(thr.run == "fix")]
    w(md(x[["view", "method", "score", "alpha", "val_fpr", "fpr_a_benign", "fpr_b_benign"] + [f"fnr_{a}" for a in A]]) + "\n")

    w(f"## 13. k 민감도 (V2 분할 보정, AUROC) — 참고용, k는 {S.K_FIXED}로 고정\n")
    ks = [f"netFound_kNN_k{k}" for k in S.K_SENS]
    x = met[(met.view == "V2") & (met.run == "fix") & met.score.isin(ks) & met.task.isin(["macro", "overall"]) & met.eval_set.isin(["a", "b"])]
    x = x.assign(col=x.method + " " + x.eval_set + "/" + x.task).pivot_table(index="score", columns="col", values="auroc", aggfunc="first")
    w(md(x.reindex(ks).reset_index()) + "\n")

    w("## 14. 검증\n")
    for f, keys in (("01_flow_checks.csv", ["view", "run", "stage", "check"]), ("02_subflow_checks.csv", ["view", "run", "method", "check"]),
                    ("03_label_checks.csv", ["view", "run", "method", "check"]), ("04_embedding_checks.csv", ["view", "run", "method", "check"])):
        ch = pd.read_csv(O / f)
        g = ch.groupby(keys, dropna=False).ok.agg(["sum", "count"]).reset_index()
        w(f"### `{f}`\n")
        w(md(g) + "\n")
    e = pd.read_csv(O / "04_embedding_checks.csv")
    w("임베딩 검사 상세\n")
    w(md(e) + "\n")
    fs = pd.read_csv(O / "01_flow_summary.csv")
    w("단계별 레코드 수 (run별 합계)\n")
    w(md(fs.groupby(["view", "run"])[["input_records", "filtered", "not_written", "flow_files", "extracted_files", "extracted_records"]].sum().reset_index()) + "\n")
    ch2 = pd.read_csv(O / "02_subflow_checks.csv")
    dup = ch2.detail.str.extract(r"sharing \(source_file, subflow_index\) (\d+)")[0].dropna().astype(int)
    ch2 = ch2.assign(dup=ch2.detail.str.extract(r"sharing \(source_file, subflow_index\) (\d+)")[0].astype(float))
    w(f"- pktcap tokenizer 출력에서 `(source_file, subflow_index)`가 겹치는 행: run별 " +
      ", ".join(f"{v}/{r} {int(g.dup.sum()):,}" for (v, r), g in ch2[ch2.method == "pktcap"].groupby(["view", "run"])) +
      ". 72패킷으로 자른 창의 index(`base × 100000 + chunk`)가 뒤 창의 base index와 같아질 수 있기 때문이다(원본 tokenizer 동작). 행 대조는 `start_burst`, `start_time`을 더한 키로 했다.\n")
    tl = json.loads((O / "02_tokenizer_log.json").read_text())
    tl = pd.DataFrame(tl).groupby(["view", "run"]).agg(files=("files", "sum"), tokenizer_error_lines=("stdout_error_lines", "sum")).reset_index()
    w("pktcap tokenizer가 건너뛴 파일(`Error tokenizing ...`, 대부분 IP가 2개를 넘는 misc 파일)\n")
    w(md(tl) + "\n")
    w("## 15. 실행 정보\n")
    w("`results/c2_cards_shortcut/manifest.json` 참고.\n")
    (O / "CARDS_SHORTCUT.md").write_text("\n".join(L))

    # manifest
    files = {}
    for view, run in S.RUNS:
        for method in S.METHODS[(view, run)]:
            for p in sorted(S.rdir(view, run, "subflows", method).glob("*")) + sorted(S.emb_dir(view, run, method).glob("*")):
                if p.suffix in (".arrow", ".npz", ".npy", ".parquet") and not p.name.startswith("cache-"):
                    files[str(p.relative_to(S.PROJECT_ROOT))] = dict(bytes=p.stat().st_size, sha256=S.CC.sha256(p))
    code = {p.name: S.CC.sha256(p) for p in sorted(S.HERE.glob("*.py")) + [S.HERE / "run_all.sh", S.HERE / "README.md"] if p.exists()}
    man = dict(
        generated_at=datetime.datetime.now().isoformat(timespec="seconds"),
        project_git_head_at_run=subprocess.run(["git", "rev-parse", "HEAD"], cwd=S.PROJECT_ROOT, capture_output=True, text=True).stdout.strip(),
        code_sha256=code,
        split_function_sha256=S.CC.sha256(S.PROJECT_ROOT / "repro/c0_cards_dataset/splits.py"),
        tokenizer_under_study=dict(path="pre_process_src/Tokenize_subflow_meta_pktcap.py", sha256=S.CC.sha256(S.PKTCAP_TOKENIZER)),
        netfound_files_sha256={p: S.CC.sha256(S.PROJECT_ROOT / p) for p in (
            "pre_process_src/1_filter", "pre_process_src/2_pcap_splitting.sh", "pre_process_src/3_extract_fields.sh",
            "pre_process_src/3_field_extraction", "configs/DefaultConfigNoTCPOptions.json")},
        pcapsplitter_sha256=S.CC.sha256(S.PCAPPP_BIN / "PcapSplitter"),
        checkpoint=dict(path="checkpoints/netFound-small", model_sha256=S.CC.sha256(next(S.CHECKPOINT.glob("*.safetensors"), S.CHECKPOINT / "pytorch_model.bin"))),
        c1_manifest_sha256=S.CC.sha256(S.C1_MANIFEST),
        settings=dict(K_FIXED=S.K_FIXED, K_SENS=list(S.K_SENS), FIXED_N=S.FIXED_N, ALPHAS=list(S.ALPHAS), GAP_FLAG=S.GAP_FLAG,
                      pktcap=[S.FLOW_SIZE_LIMIT, S.BURST_SIZE_LIMIT, S.SUBFLOW_STRIDE, S.MAX_PACKETS_PER_SUBFLOW], runs=[list(r) for r in S.RUNS]),
        gpu=torch.cuda.get_device_name(0) if torch.cuda.is_available() else None, torch=torch.__version__, python=platform.python_version(),
        intermediate_files=files)
    S.write_json(O / "manifest.json", man)
    print("[done] report")


if __name__ == "__main__":
    main()
