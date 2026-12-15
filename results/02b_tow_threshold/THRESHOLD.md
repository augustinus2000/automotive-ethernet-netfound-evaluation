# THRESHOLD — TOW-IDS netFound kNN 점수의 val 기준 임계값 평가 (2b단계)

> **결과 확인 후 추가한 분석이다.** 2단계(`results/02_shortcut/`)에는 AUROC·AUPRC만 있었다. α는 CarDS(C2)와 같은 사전 정의 값 (0.1%, 1%)이고(`repro/c2_cards_shortcut/c2_common.py`), 임계값 함수도 C2가 쓰는 C3 `threshold`를 그대로 썼다. α 0.1%와 1%를 같은 비중으로 보고한다.

## 설정

- 입력: 2단계 `subflows.parquet`와 `emb_masked.npy`(masked pooling). **임베딩은 새로 만들지 않았다.**
- 점수: `netFound_masked_kNN_k10` = 2단계 `04_score.knn_scores`(기억 집합 임베딩 중 가까운 10개와의 코사인 거리 평균). 기억 집합 = split train & label Normal (step 2 04_score.py:159).
- 임계값: val Normal subflow 점수에 `repro/c3_cards_baselines/03_evaluate.py`의 함수를 적용한다. 점수가 임계값보다 크면 경보다.
```python
def threshold(val, alpha):
    v = np.sort(val)[::-1]
    k = int(np.floor(alpha * len(v)))
    return v[k] if k < len(v) else -np.inf
```
  - 즉 임계값은 val 점수를 내림차순으로 놓았을 때 `floor(α × n) + 1`번째 값이다.
- 단위: test split의 subflow. 클래스는 2단계 `attack_type`(subflow 안 다수 공격)이다. 2단계 AUROC 과제와 같다.
- **P_I, F_I, M_F는 netFound `1_filter`에서 모두 제거되어 모델 입력에 도달하지 않는다(1단계). 그래서 FNR 계산에서 뺐다.** 아래 표에서 '입력 미도달'로 표시한다.

## 1. 재현 검사: 다시 계산한 test 점수의 AUROC = 2단계 `04_metrics.csv`

18칸(pktcap·fixed12 × pooled·dump1·dump2 × overall·C_D·C_R), 최대 차이 1.1e-16.

## 2. 임계값과 결과 (test, dump1+dump2 합산)

| method | α | val Normal n | 임계값 = val 상위 몇 번째 | 임계값 | 바로 위 val 값 | val FPR | test Normal FPR (n) | C_D TPR / FNR (n) | C_R TPR / FNR (n) | P_I | F_I | M_F |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| pktcap | 0.1% | 2,326 | 3 | 0.001689 | 0.003258 | 0.09% | 0.26% (69,424) | 100.00% / 0.00% (1,763) | 30.22% / 69.78% (7,866) | 입력 미도달 | 입력 미도달 | 입력 미도달 |
| pktcap | 1.0% | 2,326 | 24 | 0.000041 | 0.000042 | 0.99% | 2.53% (69,424) | 100.00% / 0.00% (1,763) | 95.80% / 4.20% (7,866) | 입력 미도달 | 입력 미도달 | 입력 미도달 |
| fixed12 | 0.1% | 2,354 | 3 | 0.002056 | 0.002064 | 0.08% | 0.36% (70,177) | 100.00% / 0.00% (10,555) | 24.84% / 75.16% (13,460) | 입력 미도달 | 입력 미도달 | 입력 미도달 |
| fixed12 | 1.0% | 2,354 | 24 | 0.000034 | 0.000034 | 0.93% | 3.03% (70,177) | 100.00% / 0.00% (10,555) | 93.80% / 6.20% (13,460) | 입력 미도달 | 입력 미도달 | 입력 미도달 |

## 3. dump별

| method | α | dump | test Normal FPR (n) | C_D TPR / FNR (n) | C_R TPR / FNR (n) |
|---|---|---|---|---|---|
| pktcap | 0.1% | dump1 | 0.24% (44,614) | 100.00% / 0.00% (1,190) | 31.86% / 68.14% (3,889) |
| pktcap | 0.1% | dump2 | 0.29% (24,810) | 100.00% / 0.00% (573) | 28.61% / 71.39% (3,977) |
| pktcap | 1.0% | dump1 | 2.07% (44,614) | 100.00% / 0.00% (1,190) | 96.48% / 3.52% (3,889) |
| pktcap | 1.0% | dump2 | 3.35% (24,810) | 100.00% / 0.00% (573) | 95.15% / 4.85% (3,977) |
| fixed12 | 0.1% | dump1 | 0.34% (45,069) | 100.00% / 0.00% (7,122) | 25.20% / 74.80% (6,709) |
| fixed12 | 0.1% | dump2 | 0.40% (25,108) | 100.00% / 0.00% (3,433) | 24.47% / 75.53% (6,751) |
| fixed12 | 1.0% | dump1 | 2.37% (45,069) | 100.00% / 0.00% (7,122) | 95.50% / 4.50% (6,709) |
| fixed12 | 1.0% | dump2 | 4.21% (25,108) | 100.00% / 0.00% (3,433) | 92.10% / 7.90% (6,751) |

## 4. 읽는 법과 한계

- α 0.1%의 임계값은 val Normal pktcap 2,326개, fixed12 2,354개 중 상위 3번째 값 하나로 정해진다. 표본이 작아 이 값에 민감하다. 예를 들어 pktcap에서는 바로 위 val 값이 임계값의 약 2배다(2절 '바로 위 val 값').
- val FPR은 α보다 약간 낮다. 동점이 없을 때 `floor(α n)`개만 임계값을 넘기 때문이다.
- val(dump1 60.0–71.1 s, dump2 80.0–91.9 s)과 test는 시간 구간이 다르다. test Normal FPR이 val FPR보다 높은 것은 이 차이를 포함한다(원인 분석은 하지 않음).
- C_D·C_R만 netFound 입력에 들어온다. 이 표의 FNR을 TOW-IDS 전체 공격의 FNR로 읽으면 안 된다.

## 5. 보조: netFound 입력에 주소·포트가 들어가는지 (`01_input_checks.csv`)

C2 `06_input_checks.py` T3과 같은 방식이다. 2단계 추출 파일의 IPv4 주소 필드를 `^ 0x01010101`, TCP/UDP 포트를 `^ 0x5A5A`로 바꾼 사본(일대일 변환)을 만들어, 수정하지 않은 pktcap tokenizer와 2단계 fixed12 생성기에 넣었다. 모델 입력 열(`flow_duration, burst_tokens, directions, bytes, iats, counts, protocol`)과 start/end time을 행마다 비교했다. 주소 변환 전후의 `INTERNAL_IPS`(127.0.0.1/8) 소속도 확인했다. 방향 판정이 이 소속과 첫 패킷 주소에 의존하기 때문이다.

| dump | test | ok | detail |
|---|---|---|---|
| dump1 | reference | 예 | rows 57,830, mismatched 0 |
| dump1 | internalIPs membership | 예 | records 805,528, distinct addresses 7, internal before 0, membership changed (fields) 0, (distinct) 0, files without IP records 0 |
| dump1 | T3 pktcap | 예 | rows 57,830, mismatched 0 |
| dump1 | T3 fixed12 | 예 | rows 67,113, mismatched 0 |
| dump2 | reference | 예 | rows 39,186, mismatched 0 |
| dump2 | internalIPs membership | 예 | records 541,624, distinct addresses 4, internal before 0, membership changed (fields) 0, (distinct) 0, files without IP records 0 |
| dump2 | T3 pktcap | 예 | rows 39,186, mismatched 0 |
| dump2 | T3 fixed12 | 예 | rows 45,121, mismatched 0 |

- 주소와 포트의 값 자체는 모델 입력에 들어가지 않는다. 주소의 같음·다름(방향 판정)과 flow 분할(5-tuple)에는 쓰인다. 파일 이름(주소·포트 포함)은 `source_file`로만 남고 모델 입력이 아니다(C2 T5).
