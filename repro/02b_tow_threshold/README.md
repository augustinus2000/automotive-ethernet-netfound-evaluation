# 02b_tow_threshold — TOW-IDS netFound 입력 검사와 val 기준 임계값 (사후 추가 분석)

```bash
bash repro/02b_tow_threshold/run_all.sh     # GPU 1개(CUDA_VISIBLE_DEVICES=0), 약 6분
```

2단계 결과를 확인한 뒤 추가한 분석이다. 2단계의 모델·분할·k·평가 집합은 그대로 두고, 2단계 산출물은 읽기만 한다.
α는 CarDS C2와 같은 사전 정의 값(0.1%, 1%)이고, 임계값 함수는 C2가 쓰는 C3 `03_evaluate.threshold`다(둘 다 소스 파일에서 읽음).

| 스크립트 | 내용 | 출력 |
|---|---|---|
| `01_input_checks.py` | 추출 파일의 주소·포트를 일대일 변환해도 pktcap·fixed12 모델 입력 열이 같은지(C2 T3 방식), INTERNAL_IPS 소속 불변 | `01_input_checks.csv` |
| `02_thresholds.py` | 2단계 masked 임베딩으로 kNN(k = 10) 점수, val Normal 임계값, test Normal FPR, C_D·C_R TPR/FNR. 2단계 AUROC 재현 검사 | `02_thresholds.csv`, `02_auroc_check.csv`, `02_definitions.json` |
| `03_report.py` | 보고서, manifest | `THRESHOLD.md`, `manifest.json` |

작업 파일: `data/derived/02b_tow_threshold/`(변환한 추출 파일 사본, tokenizer 출력, 점수).
