"""2b-3: THRESHOLD.md + manifest.json from 01_input_checks.csv, 02_thresholds.csv, 02_auroc_check.csv."""
import hashlib
import json
import platform

import numpy as np
import pandas as pd

import tt_common as T


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 24):
            h.update(b)
    return h.hexdigest()


def pct(x):
    return f"{100 * x:.2f}%"


def main():
    O = T.OUT_DIR
    ic = pd.read_csv(O / "01_input_checks.csv")
    th = pd.read_csv(O / "02_thresholds.csv")
    ac = pd.read_csv(O / "02_auroc_check.csv")
    dfn = json.loads((O / "02_definitions.json").read_text())
    L = []
    w = L.append
    w("# THRESHOLD — TOW-IDS netFound kNN 점수의 val 기준 임계값 평가 (2b단계)\n")
    w("> **결과 확인 후 추가한 분석이다.** 2단계(`results/02_shortcut/`)에는 AUROC·AUPRC만 있었다. "
      "α는 CarDS(C2)와 같은 사전 정의 값 (0.1%, 1%)이고(`repro/c2_cards_shortcut/c2_common.py`), "
      "임계값 함수도 C2가 쓰는 C3 `threshold`를 그대로 썼다. α 0.1%와 1%를 같은 비중으로 보고한다.\n")
    w("## 설정\n")
    w("- 입력: 2단계 `subflows.parquet`와 `emb_masked.npy`(masked pooling). **임베딩은 새로 만들지 않았다.**")
    w(f"- 점수: `netFound_masked_kNN_k{dfn['k']}` = 2단계 `04_score.knn_scores`(기억 집합 임베딩 중 가까운 {dfn['k']}개와의 코사인 거리 평균). "
      f"기억 집합 = {dfn['memory']}.")
    w(f"- 임계값: val Normal subflow 점수에 `{dfn['threshold_source']}`의 함수를 적용한다. 점수가 임계값보다 크면 경보다.")
    w("```python\n" + dfn["threshold_def"] + "\n```")
    w("  - 즉 임계값은 val 점수를 내림차순으로 놓았을 때 `floor(α × n) + 1`번째 값이다.")
    w("- 단위: test split의 subflow. 클래스는 2단계 `attack_type`(subflow 안 다수 공격)이다. 2단계 AUROC 과제와 같다.")
    w("- **P_I, F_I, M_F는 netFound `1_filter`에서 모두 제거되어 모델 입력에 도달하지 않는다(1단계). 그래서 FNR 계산에서 뺐다.** "
      "아래 표에서 '입력 미도달'로 표시한다.\n")
    w("## 1. 재현 검사: 다시 계산한 test 점수의 AUROC = 2단계 `04_metrics.csv`\n")
    w(f"{len(ac)}칸(pktcap·fixed12 × pooled·dump1·dump2 × overall·C_D·C_R), 최대 차이 {ac.abs_diff.max():.1e}.\n")
    w("## 2. 임계값과 결과 (test, dump1+dump2 합산)\n")
    w("| method | α | val Normal n | 임계값 = val 상위 몇 번째 | 임계값 | 바로 위 val 값 | val FPR | test Normal FPR (n) | C_D TPR / FNR (n) | C_R TPR / FNR (n) | P_I | F_I | M_F |")
    w("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in th.itertuples():
        w(f"| {r.method} | {r.alpha:.1%} | {r.val_normal_n:,} | {r.threshold_rank_in_val} | {r.threshold:.6f} | {r.val_next_higher:.6f} | "
          f"{pct(r.val_fpr)} | {pct(r.test_normal_fpr_pooled)} ({r.test_normal_n_pooled:,}) | "
          f"{pct(r.C_D_tpr_pooled)} / {pct(r.C_D_fnr_pooled)} ({r.C_D_n_pooled:,}) | {pct(r.C_R_tpr_pooled)} / {pct(r.C_R_fnr_pooled)} ({r.C_R_n_pooled:,}) | "
          "입력 미도달 | 입력 미도달 | 입력 미도달 |")
    w("\n## 3. dump별\n")
    w("| method | α | dump | test Normal FPR (n) | C_D TPR / FNR (n) | C_R TPR / FNR (n) |")
    w("|---|---|---|---|---|---|")
    for r in th.itertuples():
        for d in ("dump1", "dump2"):
            g = lambda c: getattr(r, f"{c}_{d}")
            w(f"| {r.method} | {r.alpha:.1%} | {d} | {pct(g('test_normal_fpr'))} ({g('test_normal_n'):,}) | "
              f"{pct(g('C_D_tpr'))} / {pct(g('C_D_fnr'))} ({g('C_D_n'):,}) | {pct(g('C_R_tpr'))} / {pct(g('C_R_fnr'))} ({g('C_R_n'):,}) |")
    w("\n## 4. 읽는 법과 한계\n")
    a1 = th[th.alpha == 0.001]
    w(f"- α 0.1%의 임계값은 val Normal {', '.join(f'{r.method} {r.val_normal_n:,}개' for r in a1.itertuples())} 중 "
      f"상위 {int(a1.threshold_rank_in_val.iloc[0])}번째 값 하나로 정해진다. 표본이 작아 이 값에 민감하다. "
      "예를 들어 pktcap에서는 바로 위 val 값이 임계값의 약 2배다(2절 '바로 위 val 값').")
    w("- val FPR은 α보다 약간 낮다. 동점이 없을 때 `floor(α n)`개만 임계값을 넘기 때문이다.")
    w("- val(dump1 60.0–71.1 s, dump2 80.0–91.9 s)과 test는 시간 구간이 다르다. test Normal FPR이 val FPR보다 높은 것은 이 차이를 포함한다(원인 분석은 하지 않음).")
    w("- C_D·C_R만 netFound 입력에 들어온다. 이 표의 FNR을 TOW-IDS 전체 공격의 FNR로 읽으면 안 된다.\n")
    w("## 5. 보조: netFound 입력에 주소·포트가 들어가는지 (`01_input_checks.csv`)\n")
    w("C2 `06_input_checks.py` T3과 같은 방식이다. 2단계 추출 파일의 IPv4 주소 필드를 `^ 0x01010101`, TCP/UDP 포트를 `^ 0x5A5A`로 "
      "바꾼 사본(일대일 변환)을 만들어, 수정하지 않은 pktcap tokenizer와 2단계 fixed12 생성기에 넣었다. "
      "모델 입력 열(`flow_duration, burst_tokens, directions, bytes, iats, counts, protocol`)과 start/end time을 행마다 비교했다. "
      "주소 변환 전후의 `INTERNAL_IPS`(127.0.0.1/8) 소속도 확인했다. 방향 판정이 이 소속과 첫 패킷 주소에 의존하기 때문이다.\n")
    w("| dump | test | ok | detail |")
    w("|---|---|---|---|")
    for r in ic.itertuples():
        w(f"| {r.dump} | {r.test} | {'예' if r.ok else '아니오'} | {r.detail} |")
    w("\n- 주소와 포트의 값 자체는 모델 입력에 들어가지 않는다. 주소의 같음·다름(방향 판정)과 flow 분할(5-tuple)에는 쓰인다. 파일 이름(주소·포트 포함)은 `source_file`로만 남고 모델 입력이 아니다(C2 T5).")
    (O / "THRESHOLD.md").write_text("\n".join(L) + "\n")

    code = sorted(p for p in T.HERE.iterdir() if p.suffix in (".py", ".sh", ".md"))
    deps = ["repro/02_shortcut/04_score.py", "repro/02_shortcut/01_build_subflows.py", "repro/02_shortcut/sc_common.py",
            "repro/c3_cards_baselines/03_evaluate.py", "repro/c2_cards_shortcut/c2_common.py", "pre_process_src/Tokenize_subflow_meta_pktcap.py"]
    inputs = ["data/derived/02_shortcut/subflows.parquet", "results/02_shortcut/04_metrics.csv"] + \
             [f"data/derived/02_shortcut/{d}/subflows/{m}/emb_masked.npy" for d in ("dump1", "dump2") for m in ("pktcap", "fixed12")]
    man = dict(code_sha256={p.name: sha(p) for p in code}, dependency_sha256={d: sha(T.PROJECT_ROOT / d) for d in deps},
               input_sha256={i: sha(T.PROJECT_ROOT / i) for i in inputs},
               outputs_sha256={p.name: sha(p) for p in sorted(O.glob("*.csv"))},
               python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__)
    T.write_json(O / "manifest.json", man)
    print("[done] THRESHOLD.md")


if __name__ == "__main__":
    main()
