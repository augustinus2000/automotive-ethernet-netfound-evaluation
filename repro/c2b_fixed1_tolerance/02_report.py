"""C2b-2: TOLERANCE.md + manifest.json from 01_tolerance.csv and 01_sample.csv."""
import hashlib
import json
import platform

import numpy as np
import pandas as pd
import torch

import fc_common as F


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 24):
            h.update(b)
    return h.hexdigest()


def main():
    O = F.OUT_DIR
    r = pd.read_csv(O / "01_tolerance.csv")
    m = pd.read_csv(O / "01_sample.csv")
    c2 = pd.read_csv(F.PROJECT_ROOT / "results/c2_cards_shortcut/04_embedding_checks.csv")
    c2row = c2[(c2.method == "fixed1") & c2.check.str.contains("cos >=")].detail.iloc[0]
    L = []
    w = L.append
    w("# TOLERANCE — C2 fixed1 중복 제거 검사의 cos 0.999976 원인 (C2b단계, 우선순위 낮음)\n")
    w("C2 `04_embed.py`는 fixed1에서 같은 모델 입력을 한 번만 임베딩하고, 표본 4,096행을 직접 임베딩한 값과 비교한다. "
      "처음 정한 기준 cos ≥ 0.99999에 미달해(최솟값 0.999976) 0.9999로 완화했다(METHOD_CHECKS A5 a3). "
      f"C2 기록: {c2row}.\n")
    w("## 방법\n")
    w("- 표본: C2와 같은 4,096행이다(`default_rng(0)`, V2 분할 보정 fixed1 전체 7,816,767행에서 추출).")
    g = m.groupby(["protocol", "width_alone_bf16", "width_pair_long_bf16"]).size().reset_index(name="rows")
    w("- fixed1 행은 burst 1개·패킷 1개다. 배치가 한 행에 바꾸는 것은 burst 폭(배치 안 최대 burst 크기 + 1, "
      "`netFoundDataCollator.py:172`)과 배치 크기뿐이다. 표본의 폭: " +
      ", ".join(f"protocol {x.protocol}: 혼자 {x.width_alone_bf16} → 가장 긴 행과 짝지으면 {x.width_pair_long_bf16} ({x.rows:,}행)" for x in g.itertuples()) + ".")
    w("- 조건: 혼자(배치 1, 두 번), [행, 같은 행 복사](배치 2, 폭 그대로), [행, 가장 긴 행](배치 2, 폭 증가), "
      "C2와 같은 배치 256(표본 순서 / 프로토콜별 정렬). 각각 bf16(C2와 같음)과 fp32(같은 가중치를 float32로)로 실행했다.")
    w("- 모델·pooling·구동 코드는 C2 `04_embed.encode`와 같다(dtype만 인자로 바꿈).\n")
    w("## 결과 (`01_tolerance.csv`)\n")
    w("| dtype | 바꾼 것 | 비교 | 행 | cos 최솟값 | 1 − cos 최댓값 | 최대 절대 차이 | 완전히 같은 행 |")
    w("|---|---|---|---|---|---|---|---|")
    for x in r.itertuples():
        w(f"| {x.dtype} | {x.effect} | {x.comparison} | {x.rows:,} | {x.cos_min:.6f} | {x.one_minus_cos_max:.1e} | {x.max_abs_diff:.1e} | {x.identical_rows:,} |")
    b = r.set_index(["dtype", "comparison"])
    nf = b.loc[("bf16", "batch 256 sample order vs grouped by protocol")]
    w("\n## 해석\n")
    w(f"- C2의 잡음 기준(배치 256, 표본 순서 vs 프로토콜별)을 그대로 재현했다: bf16 cos 최솟값 {nf.cos_min:.6f}.")
    w("- **bf16에서는** 폭(padding)이 커지는 것만으로 cos가 최소 "
      f"{b.loc[('bf16', '[row, copy] vs [row, longest] (rows whose width grows)')].cos_min:.6f}까지 내려간다. "
      "폭이 바뀌지 않는 행(이미 가장 긴 폭)은 완전히 같다. 배치 크기만 바꿔도(폭 그대로) "
      f"최소 {b.loc[('bf16', 'alone vs [row, copy] (same width)')].cos_min:.6f}이다. 같은 조건을 반복하면 완전히 같다(결정적).")
    w("- **fp32에서는** 같은 padding·배치 크기 변화가 1 − cos ≤ "
      f"{r[(r.dtype == 'fp32') & r.effect.isin(['padding', 'batch size', 'C2 noise floor', 'C2 vs alone'])].one_minus_cos_max.max():.1e}"
      "(최대 절대 차이 ≤ "
      f"{r[(r.dtype == 'fp32') & r.effect.isin(['padding', 'batch size', 'C2 noise floor', 'C2 vs alone'])].max_abs_diff.max():.0e})로 "
      "float32 반올림 수준이다.")
    w("- 따라서 C2에서 본 0.999976 차이는 **padding 폭(그리고 배치 크기)이 바뀌어 연산 모양이 달라질 때 bf16 정밀도에서만 드러나는 차이**다. "
      "padding이 계산 결과를 바꾸는 것(마스크 누출)은 아니다. fp32에서는 같은 변화가 결과를 바꾸지 않기 때문이다.")
    pr = r[r.effect == "precision"].cos_min.min()
    w(f"- 참고: 같은 배치에서 bf16과 fp32의 차이(cos 최솟값 {pr:.6f})가 padding 차이보다 크다. 즉 bf16 자체의 오차 범위 안에 있는 차이다.")
    w("- 확인하지 않은 것(**미검증**): GPU 커널 수준의 원인(행렬 곱 분할·누적 순서가 폭과 배치 크기에 따라 바뀌는지). "
      "이 실험은 '정밀도를 올리면 사라진다'까지만 보여준다.")
    w("- C2 주 결과(bf16)는 바꾸지 않았다. 이 단계는 검증 기준 완화의 근거만 보강한다.")
    (O / "TOLERANCE.md").write_text("\n".join(L) + "\n")
    code = sorted(p for p in F.HERE.iterdir() if p.suffix in (".py", ".sh", ".md"))
    deps = ["repro/c2_cards_shortcut/04_embed.py", "repro/c2_cards_shortcut/c2_common.py", "src/modules/netFoundDataCollator.py",
            "src/modules/netFoundTokenizer.py", "src/modules/netFoundModels.py"]
    man = dict(code_sha256={p.name: sha(p) for p in code},
               dependency_sha256={d: sha(F.PROJECT_ROOT / d) for d in deps},
               outputs_sha256={p.name: sha(p) for p in sorted(O.glob("*.csv"))},
               python=platform.python_version(), numpy=np.__version__, pandas=pd.__version__, torch=torch.__version__,
               gpu=torch.cuda.get_device_name(0) if torch.cuda.is_available() else None)
    (O / "manifest.json").write_text(json.dumps(man, indent=2, ensure_ascii=False) + "\n")
    print("[done] TOLERANCE.md")


if __name__ == "__main__":
    main()
