"""Generate results/03_simple_baselines/BASELINES.md and manifest.json."""
import json
import platform
import subprocess
import sys

import numpy as np
import pandas as pd

import sb_common as S

O = S.OUT_DIR
TASKS = ["overall", "C_D_vs_Normal", "C_R_vs_Normal", "P_I_vs_Normal", "F_I_vs_Normal", "M_F_vs_Normal"]
UNITS = {"packet": "패킷 단위", "xspur_flow_upto10pkt_window": "X-SPUR 방식 (flow 안 최대 10패킷 창, stride 1)",
         "xspur_flow_10pkt_window_exact": "정확히 10패킷 윈도우(이전 정의)",
         "aero_keep_length_2048pkt_window": "AERO 방식 (keep_length 패킷 2048 창, stride 1)"}
ORDER = list(S.RULES) + ["union_calibrated", "union_each_alpha"]


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join("" if (isinstance(v, float) and pd.isna(v)) else (fmt.format(v) if isinstance(v, (float, np.floating)) else str(v)) for v in r) + " |")
    return "\n".join(out)


def cov_pk(cov, unit, cls):
    r = cov[(cov.unit == unit) & (cov.cls == cls)].iloc[0]
    return f"{int(r.packets_in_some_unit):,}/{int(r.packets):,}"


def window_compare(m, t):
    cur, prev = "xspur_flow_upto10pkt_window", "xspur_flow_10pkt_window_exact"
    rows = []
    for sc in [o for o in ORDER if o != "union_each_alpha"]:
        r = {"score": sc}
        for task in TASKS:
            a1 = m[(m.unit == cur) & (m.score == sc) & (m.task == task)].auroc.iloc[0]
            a0 = m[(m.unit == prev) & (m.score == sc) & (m.task == task)].auroc.iloc[0]
            r[task] = f"{a1:.4f} / " + ("-" if pd.isna(a0) else f"{a0:.4f} ({a1 - a0:+.4f})")
        rows.append(r)
    for unit in (cur, prev):
        y = t[(t.unit == unit) & (t.alpha == S.ALPHAS[0]) & (t.score == "union_calibrated")].iloc[0]
        rows.append(dict(score=f"union_calibrated FNR α 0.1% ({'최대 10' if unit == cur else '이전'})",
                         **{task: ("-" if task == "overall" else ("-" if pd.isna(y[f"{task[:3]}_fnr"]) else f"{y[f'{task[:3]}_fnr']:.4f}"))
                            for task in TASKS}))
    return pd.DataFrame(rows)


def main():
    m = pd.read_csv(O / "02_metrics.csv")
    t = pd.read_csv(O / "02_thresholds.csv")
    cov = pd.read_csv(O / "02_unit_coverage.csv")
    learned = json.loads((O / "01_learned_from_train_normal.json").read_text())
    ref = json.loads((S.HERE / "reference_fnr.json").read_text())

    lines = [
        "# BASELINES — TOW-IDS 다섯 공격의 단순 규칙 baseline (3단계)",
        "",
        "이 파일은 `repro/03_simple_baselines/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.",
        "",
        "## 설정",
        "",
        "- 분할: `repro/00_dataset/splits.assign_split`. 규칙의 정상 범위는 **train split의 정상 패킷**(dump1+dump2)에서만 배우고, threshold는 **val split의 정상 단위**에서만 정한다. test 라벨은 평가에만 쓴다. 특정 공격의 값을 미리 넣은 규칙은 없다.",
        f"- 학습 정상 패킷 {learned['train_normal_packets']:,}개. UDP 목적지 포트 {len(learned['udp_ports_seen'])}개, (포트, payload) 쌍 {learned['can_port_payload_pairs_seen']:,}개, 주소 수 {learned['addresses_seen']}, 스트림 키 {learned['streams_with_stats']}개(R7 통계).",
        "- 모든 규칙은 과거 패킷 또는 train 통계만 쓴다(causal).",
        "- **주 지표는 AUROC / AUPRC.** threshold 표는 보조이며, α는 val 정상에서의 목표 FPR(0.1% 기본, 1% 보조). threshold = val 정상 점수 중 `score > t`의 비율이 α 이하가 되는 가장 작은 t.",
        "- 평가 단위: 패킷 / X-SPUR 방식(flow 키 = 출발지·목적지 MAC, 출발지·목적지 IP, 전송 계층 포트, 없는 필드는 빈 값; X-SPUR §III-A대로 flow 안 시간순 최대 10개의 연속 패킷 창, stride 1; 10패킷 미만 flow는 그 길이의 창 하나) / AERO 방식(dump·split별 keep_length 패킷 시간순 2048 창, stride 1). "
        "창 점수 = 창 안 패킷 점수의 최댓값, 공격 패킷이 하나라도 있으면 공격 창, 공격 유형 X가 하나라도 있으면 'X 포함'. split 경계를 넘는 창은 쓰지 않는다.",
        "- 이전 정의(정확히 10패킷 창만, 10패킷 미만 flow는 빠짐)는 '정확히 10패킷 윈도우(이전 정의)'로 모든 표에 남겨 비교한다(비교 요약은 5b절).",
        "- 합친 규칙: `union_each_alpha` = 각 규칙을 α로 맞춘 뒤 하나라도 넘으면 경보(합집합의 val FPR은 α보다 클 수 있음). "
        "`union_calibrated` = 각 규칙의 val 정상 초과 확률 p의 최솟값으로 만든 점수 −log10(min p)를 합집합의 val FPR이 α가 되도록 맞춤(AUROC도 계산).",
        "",
        "### 규칙",
        "",
        md(pd.DataFrame([dict(rule=k, definition=v) for k, v in S.RULES.items()])),
        "",
        "## 1. AUROC / AUPRC (test split, 두 dump 합산)",
        "",
    ]
    for u, title in UNITS.items():
        x = m[m.unit == u].copy()
        x["v"] = x.apply(lambda r: f"{r.auroc:.4f} / {r.auprc:.4f}" if not pd.isna(r.auroc) else "-", axis=1)
        p = x.pivot_table(index="score", columns="task", values="v", aggfunc="first").reindex(columns=TASKS).reindex([o for o in ORDER if o in x.score.unique()]).reset_index()
        npos = x[x.score == ORDER[0]].set_index("task").n_pos.reindex(TASKS)
        lines += [f"### {title}", "", "test 양성 단위 수: " + ", ".join(f"{k} {int(v):,}" for k, v in npos.items() if not pd.isna(v)) +
                  f"; 음성(정상) 단위 수 {int(x.n_neg.iloc[0]):,}", "", md(p), ""]
    for alpha in S.ALPHAS:
        lines += [f"## {'2' if alpha == S.ALPHAS[0] else '3'}. val 정상 기준 threshold (α = {alpha:.1%}) — FNR / FPR", "",
                  "`val_n` = threshold를 정한 val 정상 단위 수. `val_pos_rate` = val 정상에서 점수가 최솟값보다 큰(규칙이 반응한) 비율. "
                  "`test_fpr_far` = 공격 패킷으로부터 1초 넘게 떨어진 test 정상 단위만의 FPR — **테스트 라벨을 이용한 진단용 분석, 주 결과 아님.**", ""]
        for u, title in UNITS.items():
            x = t[(t.unit == u) & (t.alpha == alpha)].copy()
            x["score"] = pd.Categorical(x["score"], ORDER)
            x = x.sort_values("score")
            cols = ["score", "threshold", "val_n", "val_pos_rate", "val_fpr", "test_fpr", "test_fpr_far"] + [f"{a}_fnr" for a in S.ATTACKS]
            x = x.rename(columns={"val_normal_units": "val_n", "val_normal_rate_score_above_min": "val_pos_rate", "test_fpr_far_from_attacks": "test_fpr_far"})
            lines += [f"### {title}", "", f"test 정상 단위 {int(x.test_normal_units.iloc[0]):,} (공격에서 1초 넘게 떨어진 것 {int(x.test_normal_units_far_from_attacks.iloc[0]):,}), "
                      + "test 공격 단위: " + ", ".join(f"{a} {int(x[f'{a}_test_units'].iloc[0]):,}" for a in S.ATTACKS), "", md(x[cols]), ""]
    # rule-alone table: each rule calibrated alone at alpha; FNR of its intended target attack(s) and test Normal FPR
    target = {"R1_udp_dport_unseen": ["C_D"], "R2_address_unseen": ["M_F"], "R3a_gptp_sync_interval": ["P_I"],
              "R3b_gptp_seq_repeat": ["P_I"], "R4_avtp_pdu_repeat": ["F_I"], "R5_can_payload_unseen": ["C_R"],
              "R6_protocol_rate": list(S.ATTACKS), "R7_stream_rate": list(S.ATTACKS)}
    alone = []
    for u in UNITS:
        for alpha in S.ALPHAS:
            for r in S.RULES:
                x = t[(t.unit == u) & (t.alpha == alpha) & (t.score == r)].iloc[0]
                alone.append(dict(unit=u, alpha=f"{alpha:.1%}", rule=r, target=",".join(target[r]),
                                  target_fnr=" / ".join(f"{a} {x[f'{a}_fnr']:.4f}" if not pd.isna(x[f"{a}_fnr"]) else f"{a} -" for a in target[r]),
                                  test_fpr=x.test_fpr, val_n=int(x.val_normal_units)))
    fi = []
    for u in UNITS:
        for alpha in S.ALPHAS:
            x = t[(t.unit == u) & (t.alpha == alpha) & (t.score == "R4_avtp_pdu_repeat")].iloc[0]
            fi.append(dict(source=f"이 단계 R4 단독, {u}, α {alpha:.1%}", F_I_fnr=x.F_I_fnr, test_fpr=x.test_fpr, val_n=int(x.val_normal_units)))
    fi.append(dict(source="X-SPUR (보고값)", F_I_fnr=ref["X-SPUR (reported FNR)"]["F_I"], test_fpr=ref["X-SPUR (reported overall FPR)"], val_n=np.nan))
    lines += ["## 3b. 규칙별 단독 성능 (각 규칙을 α로 단독 보정)", "",
              "`target` = 규칙을 설계할 때 겨냥한 공격(R6·R7은 속도 규칙이라 다섯 공격 모두 표시). FNR은 test의 해당 공격 단위, FPR은 test 정상 단위.", "",
              md(pd.DataFrame(alone)), "",
              "### F_I: R4 단독 vs X-SPUR", "",
              "**X-SPUR 전체 FPR은 0.81%(보고값), 단위와 threshold 선택 방식이 달라 직접 비교 아님.**", "",
              md(pd.DataFrame(fi)), ""]
    # reference comparison
    rows = []
    for u, title in UNITS.items():
        x = t[(t.unit == u) & (t.alpha == S.ALPHAS[0]) & (t.score == "union_each_alpha")].iloc[0]
        y = t[(t.unit == u) & (t.alpha == S.ALPHAS[0]) & (t.score == "union_calibrated")].iloc[0]
        rows.append(dict(source=f"이 단계 {u} union_each_alpha (α 0.1%)", **{a: x[f"{a}_fnr"] for a in S.ATTACKS}, test_fpr=x.test_fpr))
        rows.append(dict(source=f"이 단계 {u} union_calibrated (α 0.1%)", **{a: y[f"{a}_fnr"] for a in S.ATTACKS}, test_fpr=y.test_fpr))
    for k, v in ref.items():
        if not k.startswith("_") and isinstance(v, dict):
            rows.append(dict(source=k, **{a: v.get(a, np.nan) for a in S.ATTACKS},
                             test_fpr=ref.get("X-SPUR (reported overall FPR)", np.nan) if k.startswith("X-SPUR") else np.nan))
    lines += ["## 4. 참고 비교값 (단위·창·threshold가 달라 직접 비교 아님)", "", "FNR. AERO·X-SPUR 값은 논문 보고값(사용자 제공, `repro/03_simple_baselines/reference_fnr.json`).", "",
              md(pd.DataFrame(rows)), "",
              "## 5. 평가 단위에 들어간 test 패킷", "",
              "X-SPUR 방식(최대 10패킷)에서 10패킷보다 짧은 flow는 그 길이의 창 하나가 된다. 이전 정의(정확히 10패킷)에서는 창을 만들지 않았다.", "",
              md(cov), "",
              "## 5b. X-SPUR 창 정의 비교: 최대 10패킷(현재) vs 정확히 10패킷(이전 정의)", "",
              "AUROC(전체·공격별)와 α = 0.1% union_calibrated FNR. 형식: 최대 10 / 이전 (Δ).", "",
              md(window_compare(m, t)), "",
              "## 6. 관찰 (사실)", "",
              "- 정상 반응: R5(포트별 처음 보는 payload)는 val 정상 패킷의 "
              + f"{t[(t.unit == 'packet') & (t.score == 'R5_can_payload_unseen')].val_normal_rate_score_above_min.iloc[0]:.1%}에서 반응한다. "
              "그래서 α = 0.1%에서는 threshold가 이진 점수의 최댓값이 되어 경보가 없고 FNR이 1이 된다(1절 AUROC는 별도).",
              "- (테스트 라벨을 이용한 진단용 분석, 주 결과 아님) R6·R7(속도) 경보 중 상당수는 공격 기간 근처 정상 패킷에서 나온다: 패킷 단위 α 0.1%에서 R6 test FPR "
              + f"{t[(t.unit == 'packet') & (t.alpha == 0.001) & (t.score == 'R6_protocol_rate')].test_fpr.iloc[0]:.2%}, 공격에서 1초 넘게 떨어진 정상만 보면 "
              + f"{t[(t.unit == 'packet') & (t.alpha == 0.001) & (t.score == 'R6_protocol_rate')].test_fpr_far_from_attacks.iloc[0]:.2%}.",
              "- 이전 정의(정확히 10패킷)에서는 M_F test 패킷 중 "
              + f"{cov_pk(cov, 'xspur_flow_10pkt_window_exact', 'M_F')}가 창에 들어갔다. 최대 10패킷 정의에서는 {cov_pk(cov, 'xspur_flow_upto10pkt_window', 'M_F')}가 들어간다(5절).",
              "- AERO 방식의 val 정상 창은 stride 1로 겹쳐 있어 서로 독립이 아니다(val_n은 창 수이며 val 구간 길이는 dump1 11.1초, dump2 11.9초).",
              "- AERO 방식 test 공격 창 수(C_D 267,383 / C_R 208,669 / M_F 161,105 / F_I 205,689 / P_I 264,811)는 sallysooo/AERO README Table IV의 공격별 `# of features`와 같다(창 정의 교차 확인).",
              "- R6와 R7의 threshold가 같은 것은 VLAN/AVTP 그룹에 스트림이 하나뿐이라 그 그룹에서 두 점수가 같고, val 정상 상위 점수가 이 그룹에서 나오기 때문이다.",
              "", "## 7. 실행 정보", "", "`results/03_simple_baselines/manifest.json` 참고."]
    (O / "BASELINES.md").write_text("\n".join(lines) + "\n")
    git = subprocess.run(["git", "-C", str(S.PROJECT_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    S.write_json(O / "manifest.json", dict(generated_at=pd.Timestamp.now().isoformat(timespec="seconds"), project_git_head_at_run=git,
                                           split_function_sha256=S.C.sha256(S.PROJECT_ROOT / "repro/00_dataset/splits.py"),
                                           derived_packets_parquet_sha256=S.C.sha256(S.DERIVED_DIR / "packets.parquet"),
                                           settings=dict(ALPHAS=S.ALPHAS, RATE_WINDOW_S=S.RATE_WINDOW_S, SEQ_WINDOW_S=S.SEQ_WINDOW_S,
                                                         XSPUR_WIN=S.XSPUR_WIN, AERO_WIN=S.AERO_WIN), python=sys.version.split()[0], platform=platform.platform()))
    print("[done]", O / "BASELINES.md")


if __name__ == "__main__":
    main()
