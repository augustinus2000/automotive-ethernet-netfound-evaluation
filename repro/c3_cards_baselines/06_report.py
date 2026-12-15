"""C3-6: CARDS_BASELINES.md + manifest.json from the CSV / JSON outputs of 01-05."""
import hashlib
import json
import platform

import numpy as np
import pandas as pd
import scapy
import sklearn

import c3_common as S

O = S.OUT_DIR
UNITS = {"packet": "패킷 단위", "xspur_flow_upto10pkt_window": "X-SPUR 방식 창 (flow 안 최대 10패킷, stride 1)"}
PREV = {"xspur_flow_10pkt_window_exact": "정확히 10패킷 윈도우(이전 정의)"}
SCORES = list(S.RULES) + list(S.EXTRA_SCORES) + ["union_calibrated"]
TYPES = list(S.ATTACK_TYPES)


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, (float, np.floating)):
                cells.append("-" if np.isnan(v) else fmt.format(v))
            elif isinstance(v, (int, np.integer)) and not isinstance(v, bool):
                cells.append(f"{v:,}")
            else:
                cells.append(str(v))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def label(s):
    return s + " (교체된 첫 정의, union 제외)" if s in S.EXTRA_SCORES else s


def main():
    cat = S.catalog()
    met = pd.read_csv(O / "03_metrics.csv")
    thr = pd.read_csv(O / "03_thresholds.csv")
    ofp = pd.read_csv(O / "03_other_fp_by_trace.csv")
    cov = pd.read_csv(O / "03_unit_coverage.csv")
    dia = pd.read_csv(O / "04_diagnostics.csv")
    tests = pd.read_csv(O / "05_tests.csv")
    fields = pd.read_csv(O / "01_fields.csv")
    dev = pd.read_csv(O / "02b_dev_rtp_check.csv")
    learned = json.loads((O / "02_learned_V2.json").read_text())
    ref = json.loads((S.HERE / "reference.json").read_text())
    lines = []
    w = lines.append

    def auc(view, unit, es, task, score, col="auroc"):
        r = met[(met.view == view) & (met.unit == unit) & (met.eval_set == es) & (met.task == task) & (met.score == score)]
        return float(r[col].iloc[0]) if len(r) else np.nan

    def npos(view, unit, es, task):
        r = met[(met.view == view) & (met.unit == unit) & (met.eval_set == es) & (met.task == task)]
        return (int(r.n_pos.iloc[0]), int(r.n_neg.iloc[0])) if len(r) else (0, 0)

    w("# CARDS_BASELINES — CarDS Ethernet 단순 규칙 baseline (C3)\n")
    w("이 파일은 `repro/c3_cards_baselines/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.\n")
    w("## 1. 설정\n")
    w("- 분할·평가 집합: `repro/c0_cards_dataset/splits.assign_split_cards`와 `eval_masks`만 쓴다. "
      "규칙의 정상 범위는 **P1 train benign trace 10개**에서만 배우고, threshold는 **P1 val benign trace 2개**에서만 정한다. "
      "test 라벨은 평가에만 쓴다. 특정 공격의 값을 미리 넣은 규칙은 없다. P1+(CAN 분류 trace 추가 학습)는 이번 단계에서 하지 않았다.")
    w("- view: **V2 병합이 주 결과**다. V1(Tx만)과 V2에서 `ts_imputed` 행을 뺀 것(V2_noimp)은 민감도 분석이다(8절). "
      "각 view는 학습·threshold·평가를 그 view의 행으로 따로 한다.")
    w("- 규칙 입력 열은 화이트리스트(`c3_common.FEATURE_COLS` + `FIELD_COLS`)로 제한한다. "
      "CARDS_DATASET 10절의 제외 항목(comment 필드 전체, 인터페이스·링크, 쌍 정보, Rx→Tx 지연, `ts_imputed`, 절대 시각·trace 이름·분류)은 "
      "규칙에 들어가지 않는다(테스트: 9절의 whitelist / bookkeeping). 시간은 trace 안의 상대 시각만 쓴다.")
    w("- 모든 규칙은 같은 trace의 과거 행과 train 통계만 쓴다(causal, 테스트: causality). trace가 바뀌면 상태를 새로 시작한다.")
    w(f"- **주 지표는 AUROC / AUPRC.** threshold 표는 보조이며, α는 val benign에서의 목표 FPR(0.1% 기본, 1% 보조). "
      "threshold = val benign 점수 중 `score > t`의 비율이 α 이하가 되는 가장 작은 t.")
    w(f"- 평가 단위: 패킷 / X-SPUR 방식 창(flow 키 = 출발지·목적지 MAC, 출발지·목적지 IP, 전송 계층 포트, 없는 필드는 빈 값; "
      f"X-SPUR §III-A대로 trace 안 flow별 시간순 **최대 {S.XSPUR_WIN}개**의 연속 패킷 창, stride 1. {S.XSPUR_WIN}행 이상 flow는 {S.XSPUR_WIN}행 창들, "
      f"{S.XSPUR_WIN}행 미만 flow는 그 길이의 창 하나). 창 점수 = 창 안 패킷 점수의 최댓값, malicious 패킷이 하나라도 있으면 양성 창.")
    w(f"- 이전 정의(정확히 {S.XSPUR_WIN}패킷 창만, 짧은 flow는 빠짐)는 '정확히 10패킷 윈도우(이전 정의)'로 2·8·9절에 남겨 비교한다.")
    w("- 평가 집합: (a) `eval_a_xspur` = test benign 5 + test 공격 5 trace, 음성은 10개 trace의 benign 전체. "
      "(b) `eval_b_session` = test 공격 5 trace만. `b/pooled`는 5개 trace의 benign 전체가 음성이고, "
      "`b/<유형>`은 **그 공격 trace 안의 benign만** 음성이다(같은 캡처 세션). `eval_other_fp` = curated test CAN 분류 18 trace(다른 세션 정상)의 FPR. "
      "`eval_attack_extra` = curated train 공격 6 trace(학습에 안 씀), 보조 결과.")
    w("- 공격 유형은 trace 이름에서 읽는다(라벨에는 유형이 없다): " + ", ".join(
        f"{t} = {', '.join(cat[(cat.attack_type == t) & cat.eval_a_xspur].name)}" for t in TYPES) + ".")
    w("- 합친 규칙: `union_each_alpha` = 각 규칙을 α로 맞춘 뒤 하나라도 넘으면 경보. `union_calibrated` = 각 규칙의 val benign 초과 확률 p의 "
      "최솟값으로 만든 −log10(min p), 합집합의 val FPR이 α가 되도록 맞춤. 두 합집합 모두 R1–R10만 쓴다.\n")

    w("### 규칙\n")
    w(md(pd.DataFrame([dict(rule=k, definition=v) for k, v in list(S.RULES.items()) + list(S.EXTRA_SCORES.items())])))
    w("일반 원리: R1 닫힌 장치 집합, R2 고정된 서비스 endpoint, R3 서비스별 고정 메시지 형식, R4 정상 TCP 플래그 조합, R5 정상 연결은 양방향, "
      "R6 안정적인 flow 집합, R7·R8 주기 트래픽의 일정한 속도, R9 시퀀스 번호·타임스탬프의 연속성, R10 송신자별 헤더 지문.\n")
    val_rtp = int(fields[fields.trace.isin(cat[cat.p1_role == "val"].trace)].rtp_v2_candidates.sum())
    tr_ssrc = set(" ".join(dev[dev.role == "P1 train"].ssrcs.astype(str)).split())
    n_dev = int((dev.role != "P1 train").sum())
    n_new = sum(bool(set(str(x).split()) - tr_ssrc) for x in dev[dev.role != "P1 train"].ssrcs)
    w("### R9 정의 변경 (결과를 본 뒤의 수정, 기록)\n")
    w("- 첫 정의(`R9orig_rtp_vs_train`)는 SSRC를 train에서 본 값과 비교했고, timestamp 간격을 train의 [최솟값, 최댓값]과 비교했다. "
      "첫 실행에서 이 점수가 test benign과 다른 세션 trace에서 크게 반응했다(아래 표의 R9orig 행).")
    w("- 원인은 평가 집합이 아닌 **dev trace**(curated train CAN 분류 중 후방 카메라 RTP가 있는 trace, P1·평가 어디에도 안 씀)로만 확인했다(`02b_dev_rtp_check.csv`). "
      f"dev {n_dev}개 중 {n_new}개 trace의 SSRC가 P1 train에 없다(같은 장소·시기 캡처끼리는 같은 값도 있다; RFC 3550에서 SSRC는 세션마다 무작위). "
      "timestamp 간격 최댓값도 캡처마다 조금 다르다.")
    w(md(dev))
    w("- 수정: SSRC는 '같은 trace 안에서 스트림의 첫 SSRC와 다름', timestamp는 역행만 본다. RTCP(PT 72–76, RFC 5761 구분 규칙)는 RTP 후보에서 뺀다. "
      "첫 정의는 진단 점수로 남겨 함께 보고하고 합집합에는 넣지 않는다.")
    w(f"- val 2개 trace에는 RTP 후보 패킷이 {val_rtp:,}개다. 따라서 R9의 threshold는 val에서 보정되지 않는다(점수 > 0이면 경보).\n")

    w("### train benign에서 배운 것 (V2)\n")
    w(f"- 행 {learned['train_benign_rows']:,}. 주소 {learned['addresses_seen']}, endpoint {learned['endpoints_seen']:,}, "
      f"TCP 서비스 endpoint {learned['tcp_service_endpoints']}, 길이 키 {learned['length_keys_seen']:,}, TCP 플래그 {learned['tcp_flags_seen']}, "
      f"flow 키 {learned['flow_keys_seen']:,}, 속도 통계 스트림 {learned['streams_with_rate_stats']:,}.")
    for k, v in learned["rtp_streams"].items():
        w(f"- RTP 스트림 `{k}`: {v['rows']:,}행, seq 간격 {v['seq_steps']}, timestamp 간격 [{v['ts_step_min']:,}, {v['ts_step_max']:,}], SSRC {v['ssrc_count']}개.")
    w(f"- R10 지문: 송신 MAC {len(learned['sender_fingerprints'])}개(MAC별 hop limit·TCP window·TCP 옵션 값 수는 `02_learned_V2.json`).\n")

    # ---- 2. AUROC
    w("## 2. AUROC (V2, 주 결과)\n")
    for unit, uname in {**UNITS, **PREV}.items():
        w(f"### {uname}\n")
        cnt = {f"a/{t}": npos("V2", unit, "a", t) for t in ["overall"] + TYPES}
        cnt.update({f"b/{t}": npos("V2", unit, "b", t) for t in ["pooled"] + TYPES})
        w("양성/음성 단위 수: " + ", ".join(f"{k} {p:,}/{n:,}" for k, (p, n) in cnt.items()) + "\n")
        rows = []
        for s in SCORES:
            r = {"score": label(s)}
            r["a overall AUROC / AUPRC"] = f"{auc('V2', unit, 'a', 'overall', s):.4f} / {auc('V2', unit, 'a', 'overall', s, 'auprc'):.4f}"
            for t in TYPES:
                r[f"a {t}"] = auc("V2", unit, "a", t, s)
            r["b pooled AUROC / AUPRC"] = f"{auc('V2', unit, 'b', 'pooled', s):.4f} / {auc('V2', unit, 'b', 'pooled', s, 'auprc'):.4f}"
            for t in TYPES:
                r[f"b {t}"] = auc("V2", unit, "b", t, s)
            rows.append(r)
        w(md(pd.DataFrame(rows)))
        w("`-` = 그 단위에 양성이 없음.\n")

    # ---- 3. gap
    w("## 3. (a)와 (b)의 AUROC 차이 (V2)\n")
    w(f"- Δ = AUROC(a) − AUROC(b). 전체는 a/overall − b/pooled, 유형별은 a/<유형> − b/<유형>(같은 trace 안 benign만 음성).")
    w(f"- **Δ ≥ {S.AUROC_GAP_FLAG}**(결과 전에 정한 기준)인 칸에 ⚠를 붙인다: (a)에서만 높고 (b)에서 떨어지므로 trace 단위 차이(세션 교란)에 기대고 있을 가능성이 있다. "
      "다만 (b)의 음성은 공격 trace 안의 benign이라 공격의 영향(응답 패킷, 속도 변화)도 받는다. 그래서 Δ가 크다고 곧 교란이라는 뜻은 아니다. 7절 진단과 함께 본다.\n")
    for unit, uname in UNITS.items():
        w(f"### {uname}\n")
        rows = []
        for s in SCORES:
            r = {"score": label(s)}
            flags = []
            for t_a, t_b, nm in [("overall", "pooled", "전체")] + [(t, t, t) for t in TYPES]:
                a, b = auc("V2", unit, "a", t_a, s), auc("V2", unit, "b", t_b, s)
                d = a - b
                cell = "-" if np.isnan(d) else f"{a:.3f} / {b:.3f} / {d:+.3f}" + (" ⚠" if d >= S.AUROC_GAP_FLAG else "")
                if not np.isnan(d) and d >= S.AUROC_GAP_FLAG:
                    flags.append(nm)
                r[f"{nm} (a / b / Δ)"] = cell
            r["세션 교란 의존 가능"] = ", ".join(flags) if flags else ""
            rows.append(r)
        w(md(pd.DataFrame(rows)))

    # ---- 4. thresholds
    for alpha in S.ALPHAS:
        w(f"## {4 if alpha == S.ALPHAS[0] else 5}. val benign 기준 threshold (α = {alpha:.1%}) — FPR / FNR (V2)\n")
        w("`val_rate_above_min` = val benign에서 점수가 최솟값보다 큰 비율. `a_fpr` = (a)의 benign, `b_fpr` = 공격 trace 안 benign, "
          "`test_benign_fpr` = test benign trace 5개, `other_fp_fpr` = CAN 분류 test 18개(다른 세션). FNR은 (a)의 유형별 malicious 단위.\n")
        for unit, uname in UNITS.items():
            x = thr[(thr.view == "V2") & (thr.unit == unit) & (thr.alpha == alpha)].copy()
            x["score"] = x.score.map(label)
            x = x.rename(columns={"test_benign_trace_fpr": "test_benign_fpr"})
            cols = ["score", "threshold", "val_rate_above_min", "val_fpr", "a_fpr", "b_fpr", "test_benign_fpr", "other_fp_fpr"] + [f"{t}_fnr" for t in TYPES]
            w(f"### {uname}\n")
            w(md(x[cols]))

    # ---- other fp by trace
    w("## 6. 다른 세션 정상 trace의 오탐 (`eval_other_fp`, α = 0.1%, V2)\n")
    w("CAN 분류 test 18 trace 각각의 FPR의 중앙값과 최댓값.\n")
    for unit, uname in UNITS.items():
        x = ofp[(ofp.view == "V2") & (ofp.unit == unit) & (ofp.alpha == S.ALPHAS[0])]
        g = x.groupby("score").fpr.agg(["median", "max"]).reindex(SCORES + ["union_each_alpha"]).reset_index()
        g["score"] = g.score.map(label)
        w(f"### {uname}\n")
        w(md(g.rename(columns={"median": "fpr_median", "max": "fpr_max"})))

    # ---- diagnostics
    w("## 7. 세션 지름길 진단 — **평가 교란 진단, 주 결과 아님**\n")
    w("- 탐지 특징에서 뺀 항목(10절)만으로 만든 점수의 AUROC. 규칙과 같은 방식(train benign으로 학습)인 `D_*`와, "
      "**평가 집합 라벨을 이용한 진단(주 결과 아님)**인 오라클 분리도 `O_*`(범주별 malicious 비율을 그 평가 집합에서 구해 점수로 씀; 연속값은 max(AUROC, 1−AUROC))로 나눈다.")
    w("- (a)에서 높고 (b)에서 0.5 근처면 trace·세션 단위 차이다. (b)에서도 높으면 패킷 단위 기록 차이(인터페이스·쌍 여부 등)다. 어느 쪽이든 이 열들을 특징으로 쓰면 탐지 성능이 부풀려진다.\n")
    for unit, uname in UNITS.items():
        x = dia[dia.unit == unit]
        p = x.pivot_table(index=["kind", "score"], columns=["eval_set", "task"], values="auroc")
        keep = [c for c in [("a", "overall"), ("b", "overall")] + [(e, t) for e in ("a", "b") for t in TYPES] if c in p.columns]
        p = p[keep].reset_index()
        p.columns = ["kind", "score"] + [f"{e}/{t}" for e, t in keep]
        w(f"### {uname}\n")
        w(md(p))
    w("`b/overall` = (b) 5개 trace 합산(b/pooled과 같은 집합).\n")

    # ---- coverage
    w("## 8. 단위가 덮는 malicious 패킷 (V2)\n")
    x = cov[(cov.view == "V2")].pivot_table(index=["eval_set", "cls"], columns="unit", values=["packets", "packets_in_some_unit"]).reset_index()
    names = {"packet": "패킷", "xspur_flow_upto10pkt_window": "최대 10", "xspur_flow_10pkt_window_exact": "정확히 10(이전)"}
    x.columns = ["eval_set", "class"] + [f"{a} ({names[b]})" for a, b in x.columns[2:]]
    x[x.columns[2:]] = x[x.columns[2:]].astype(np.int64)
    w(md(x))

    # ---- previous window definition
    w("## 9. 창 정의 비교: 최대 10패킷(현재) vs 정확히 10패킷(이전 정의) (V2)\n")
    w("(a)/overall과 (b)/pooled의 AUROC, 그리고 α = 0.1%에서의 유형별 FNR. 이전 정의에서는 10패킷 미만 flow의 malicious 패킷이 평가에서 빠졌다(8절).\n")
    cur, prev = "xspur_flow_upto10pkt_window", "xspur_flow_10pkt_window_exact"
    rows = []
    tc = thr[(thr.view == "V2") & (thr.alpha == S.ALPHAS[0])].set_index(["unit", "score"])
    for s_ in SCORES:
        r = {"score": label(s_)}
        for es, task in (("a", "overall"), ("b", "pooled")):
            a1, a0 = auc("V2", cur, es, task, s_), auc("V2", prev, es, task, s_)
            r[f"{es}/{task} 최대10 / 이전 (Δ)"] = f"{a1:.4f} / {a0:.4f} ({a1 - a0:+.4f})"
        for t in TYPES:
            f1, f0 = tc.loc[(cur, s_), f"{t}_fnr"], tc.loc[(prev, s_), f"{t}_fnr"]
            r[f"{t} FNR 최대10 / 이전"] = ("-" if np.isnan(f1) else f"{f1:.4f}") + " / " + ("-" if np.isnan(f0) else f"{f0:.4f}")
        rows.append(r)
    w(md(pd.DataFrame(rows)))
    w("단위 수(V2): " + ", ".join(f"{UNITS.get(u, PREV.get(u))} (a) 양성 {npos('V2', u, 'a', 'overall')[0]:,} / 음성 {npos('V2', u, 'a', 'overall')[1]:,}"
                                  for u in (cur, prev)) + "\n")

    # ---- sensitivity
    w("## 10. 민감도 분석: V1, V2_noimp\n")
    w("AUROC와 V2 대비 차이. 학습·threshold·평가를 각 view로 다시 했다.\n")
    for unit, uname in UNITS.items():
        rows = []
        for s in SCORES:
            r = {"score": label(s)}
            for es, task in (("a", "overall"), ("b", "pooled")):
                base = auc("V2", unit, es, task, s)
                r[f"V2 {es}/{task}"] = base
                for v in ("V1", "V2_noimp"):
                    x = auc(v, unit, es, task, s)
                    r[f"{v} {es}/{task} (Δ)"] = "-" if np.isnan(x) else f"{x:.4f} ({x - base:+.4f})"
            rows.append(r)
        w(f"### {uname}\n")
        w(md(pd.DataFrame(rows)))
    x = thr[(thr.unit == "packet") & (thr.alpha == S.ALPHAS[0]) & thr.score.isin(["union_calibrated", "union_each_alpha"])]
    w("α = 0.1% 패킷 단위 합집합의 view별 FPR / FNR:\n")
    w(md(x[["view", "score", "val_fpr", "a_fpr", "b_fpr", "other_fp_fpr"] + [f"{t}_fnr" for t in TYPES]]))

    # ---- extra
    w("## 11. 보조: curated train 공격 trace (`eval_attack_extra`, V2)\n")
    w("음성은 같은 trace 안의 benign이다(b 방식). FNR은 α = 0.1%.\n")
    for unit, uname in UNITS.items():
        rows = []
        tx = thr[(thr.view == "V2") & (thr.unit == unit) & (thr.alpha == S.ALPHAS[0])].set_index("score")
        for s in SCORES:
            r = {"score": label(s), "pooled": auc("V2", unit, "extra", "pooled", s)}
            for t in TYPES:
                r[t] = auc("V2", unit, "extra", t, s)
            for t in TYPES:
                r[f"{t}_fnr"] = tx.loc[s, f"extra_{t}_fnr"] if s in tx.index else np.nan
            rows.append(r)
        w(f"### {uname}\n")
        w(md(pd.DataFrame(rows).dropna(axis=1, how="all")))

    # ---- reference
    w("## 12. 참고 비교값 (단위가 달라 직접 비교 아님)\n")
    w(f"- {ref['_note']}")
    w(f"- X-SPUR CarDS AUC {ref['X-SPUR CarDS AUC']}; FNR: " + ", ".join(
        f"{k} {v if not isinstance(v, list) else f'{v[0]:.1%}–{v[1]:.1%}'}" for k, v in ref["X-SPUR CarDS FNR"].items()))
    w(f"- AERO 재구현 AUC(X-SPUR 보고) {ref['AERO re-implementation AUC (reported by X-SPUR)']}")
    w(f"- 이 단계(V2, (a)): union_calibrated AUROC 패킷 {auc('V2', 'packet', 'a', 'overall', 'union_calibrated'):.4f}, "
      f"X-SPUR 창(최대 10) {auc('V2', 'xspur_flow_upto10pkt_window', 'a', 'overall', 'union_calibrated'):.4f}. X-SPUR는 curated 분할이 아닌 자체 trace 목록(미공개)을 쓴다.\n")

    # ---- limitations
    w("## 13. 한계\n")
    tb = thr[(thr.view == "V2") & (thr.unit == "packet") & (thr.alpha == S.ALPHAS[0])].set_index("score")
    om = ofp[(ofp.view == "V2") & (ofp.unit == "packet") & (ofp.alpha == S.ALPHAS[0]) & (ofp.score == "R8_protocol_rate")].fpr.max()
    w(f"- **R8 오탐(val 시나리오 구성 문제)**: R8 프로토콜 속도 규칙은 val benign FPR {tb.loc['R8_protocol_rate', 'val_fpr']:.1%}로 맞췄는데 "
      f"test benign trace FPR {tb.loc['R8_protocol_rate', 'test_benign_trace_fpr']:.1%}, 다른 세션 trace 최대 {om:.1%}다(패킷 단위, α = 0.1%). "
      "val 2개 trace(저속 주행, 시동 꺼짐)에 후진 주행·후방 카메라 트래픽이 없어서 프로토콜별 속도 분포가 옮겨지지 않는다. "
      f"합집합의 test benign FPR(union_calibrated {tb.loc['union_calibrated', 'test_benign_trace_fpr']:.1%})도 주로 이 때문이다. "
      "이번 단계에서는 민감도 분석(P1+, val 구성 변경)을 하지 않고 기록만 한다.")
    w(f"- R9의 threshold는 val에서 보정되지 않는다(val에 RTP 없음, 1절).")
    w("- (b)의 음성은 공격 trace 안의 benign이라 공격의 영향을 받는다. (a)−(b) 차이는 세션 교란의 상한 신호로만 읽는다(3절).\n")

    # ---- tests
    w("## 14. 테스트 (`05_tests.csv`)\n")
    w(f"{int(tests.ok.sum())}/{len(tests)} 통과.\n")
    w(md(tests.assign(ok=tests.ok.map({True: "예", False: "아니오"}))))

    (O / "CARDS_BASELINES.md").write_text("\n".join(lines) + "\n")

    files = sorted(p for p in S.HERE.iterdir() if p.suffix in (".py", ".sh", ".md", ".json"))
    c0 = S.REPO / "repro/c0_cards_dataset"
    man = dict(code_sha256={p.name: sha(p) for p in files},
               c0_code_sha256={n: sha(c0 / n) for n in ("splits.py", "cards_common.py", "pcapng.py")},
               inputs=[dict(trace=t, c0_parquet_bytes=S.C.packets_path(t).stat().st_size, c0_parquet_sha256=sha(S.C.packets_path(t)))
                       for t in cat.trace],
               derived=[dict(path=str(S.scores_path(v).relative_to(S.REPO)), bytes=S.scores_path(v).stat().st_size) for v in S.VIEWS],
               python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__, sklearn=sklearn.__version__,
               scapy=scapy.VERSION)
    S.write_json(O / "manifest.json", man)
    print("[done] CARDS_BASELINES.md")


if __name__ == "__main__":
    main()
