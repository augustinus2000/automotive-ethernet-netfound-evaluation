# SHORTCUT — subflow 방식에서 netFound 표현과 패킷 수 지름길 비교 (2단계)

이 파일은 `repro/02_shortcut/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

## 설정

- 입력: 1단계 netFound 필터 결과 pcap. ②③은 원본 스크립트로 다시 실행했고 1b의 추출 파일과 sha256이 모두 같음.
- 분할: `repro/00_dataset/splits.assign_split`. subflow는 모든 패킷이 같은 split에 있을 때만 그 split, 아니면 `boundary`(평가에서 제외).
- subflow 방식
  - `pktcap`: `pre_process_src/Tokenize_subflow_meta_pktcap.py`를 **수정 없이** 기본값(12 burst / burst당 6 / stride 12 / 72 cap)으로 실행.
  - `fixed12`(대조): flow의 패킷을 시간순으로 정확히 12개씩 자름(끝에 남는 12개 미만은 버림). burst는 원본 규칙(방향 + 10 ms)으로 나누고 6개를 넘는 burst는 6개 이하 조각으로 나눔.
  - **`fixed12`는 subflow당 패킷 수만 통제한다. 시간 길이(duration)와 burst 구조(burst 수, burst당 패킷 수, IAT) 차이는 그대로 남아 있다** (5절 분포, 6절 단일 특징 baseline).
- 라벨: subflow의 원본 packet_idx에서 다시 만듦. 공격 패킷이 1개 이상이면 공격, 공격 유형은 공격 패킷 다수 유형, 공격 비율 기록.
- 임베딩: netFound-small(frozen), GPU 1개. `masked` = attention_mask 평균(주 결과), `original` = padding 포함 평균(`src/netFoundInference.py:66`). `original`은 같은 subflow라도 배치 구성에 따라 값이 달라지므로(배치 1에서 예전 값과 cosine 최소 0.39) 예전 결과를 그대로 재현하는 배치 128, arrow 순서로 계산.
- 점수: memory = train split의 정상 subflow(dump1+dump2). kNN = cosine 거리 평균, **k = 10 고정**(검증 구간에 공격이 없어 k를 고를 수 없음). 다른 k는 3절 민감도로만 보고. Mahalanobis = LedoitWolf.
- baseline: packet count, burst count, duration, bytes 합(각각 원값과 train 정상 중앙값으로부터의 거리), dport 신규성(1 − train 정상에서의 빈도), 메타데이터 9개(`metadata_all`)와 count 관련 2개를 뺀 7개(`metadata_no_count`) 특징의 kNN·Mahalanobis.
- 지표: AUROC / AUPRC. `overall` = 모든 공격 vs Normal, `C_D_vs_Normal`, `C_R_vs_Normal`. test = 두 dump의 test split 합(per-dump는 4절).

subflow 수 (split별, 주 공격 유형별)

| method | dump | split | C_D | C_R | Normal |
|---|---|---|---|---|---|
| fixed12 | dump1 | boundary | 0 | 0 | 99 |
| fixed12 | dump1 | excluded | 0 | 0 | 1018 |
| fixed12 | dump1 | test | 7122 | 6709 | 45069 |
| fixed12 | dump1 | train | 0 | 0 | 5916 |
| fixed12 | dump1 | val | 0 | 0 | 1180 |
| fixed12 | dump2 | boundary | 0 | 0 | 103 |
| fixed12 | dump2 | excluded | 0 | 0 | 715 |
| fixed12 | dump2 | test | 3433 | 6751 | 25108 |
| fixed12 | dump2 | train | 0 | 0 | 7837 |
| fixed12 | dump2 | val | 0 | 0 | 1174 |
| pktcap | dump1 | boundary | 0 | 0 | 103 |
| pktcap | dump1 | excluded | 0 | 0 | 1038 |
| pktcap | dump1 | test | 1190 | 3889 | 44614 |
| pktcap | dump1 | train | 0 | 0 | 5838 |
| pktcap | dump1 | val | 0 | 0 | 1158 |
| pktcap | dump2 | boundary | 0 | 0 | 104 |
| pktcap | dump2 | excluded | 0 | 0 | 735 |
| pktcap | dump2 | test | 573 | 3977 | 24810 |
| pktcap | dump2 | train | 0 | 0 | 7819 |
| pktcap | dump2 | val | 0 | 0 | 1168 |

## 1. 주 결과 (new 분할, test pooled) — AUROC / AUPRC

| method | score | overall | C_D_vs_Normal | C_R_vs_Normal |
|---|---|---|---|---|
| pktcap | netFound_masked_kNN_k10 | 0.9928 / 0.9333 | 0.9999 / 0.9827 | 0.9912 / 0.8838 |
| pktcap | netFound_masked_Mahalanobis | 0.9923 / 0.9369 | 0.9999 / 0.9838 | 0.9906 / 0.8921 |
| pktcap | netFound_original_kNN_k10 | 0.9860 / 0.9258 | 0.9998 / 0.9779 | 0.9829 / 0.8634 |
| pktcap | netFound_original_Mahalanobis | 0.9815 / 0.9181 | 0.9999 / 0.9823 | 0.9774 / 0.8757 |
| pktcap | packet_count_raw | 0.9915 / 0.9673 | 0.9989 / 0.9989 | 0.9898 / 0.9530 |
| pktcap | packet_count_abs_dev_from_train_median | 0.9916 / 0.9672 | 1.0000 / 0.9998 | 0.9898 / 0.9525 |
| pktcap | burst_count_raw | 0.4997 / 0.1217 | 0.4980 / 0.0247 | 0.5000 / 0.1018 |
| pktcap | burst_count_abs_dev_from_train_median | 0.5003 / 0.1221 | 0.5020 / 0.0269 | 0.5000 / 0.1018 |
| pktcap | duration_raw | 0.6704 / 0.1991 | 0.0000 / 0.0125 | 0.8207 / 0.2187 |
| pktcap | duration_abs_dev_from_train_median | 0.8278 / 0.2623 | 0.8659 / 0.0838 | 0.8192 / 0.2183 |
| pktcap | bytes_sum_raw | 0.9806 / 0.9592 | 0.9988 / 0.9961 | 0.9766 / 0.9412 |
| pktcap | dport_novelty | 0.6098 / 0.3263 | 0.9999 / 0.9955 | 0.5224 / 0.1106 |
| pktcap | metadata_all_Mahalanobis | 0.9936 / 0.9307 | 0.9999 / 0.9791 | 0.9921 / 0.8581 |
| pktcap | metadata_all_kNN_k10 | 0.9857 / 0.8653 | 0.9999 / 0.9774 | 0.9826 / 0.7512 |
| pktcap | metadata_no_count_Mahalanobis | 0.9332 / 0.6348 | 0.9749 / 0.7605 | 0.9239 / 0.4781 |
| pktcap | metadata_no_count_kNN_k10 | 0.9236 / 0.5875 | 0.9938 / 0.7861 | 0.9079 / 0.4115 |
| fixed12 | netFound_masked_kNN_k10 | 0.9936 / 0.9781 | 0.9999 / 0.9968 | 0.9887 / 0.9078 |
| fixed12 | netFound_masked_Mahalanobis | 0.9940 / 0.9799 | 0.9999 / 0.9969 | 0.9894 / 0.9170 |
| fixed12 | netFound_original_kNN_k10 | 0.9737 / 0.9024 | 0.9946 / 0.9541 | 0.9574 / 0.6548 |
| fixed12 | netFound_original_Mahalanobis | 0.9889 / 0.9700 | 0.9995 / 0.9906 | 0.9805 / 0.9041 |
| fixed12 | packet_count_raw | 0.5000 / 0.2550 | 0.5000 / 0.1307 | 0.5000 / 0.1609 |
| fixed12 | packet_count_abs_dev_from_train_median | 0.5000 / 0.2550 | 0.5000 / 0.1307 | 0.5000 / 0.1609 |
| fixed12 | burst_count_raw | 0.0056 / 0.1700 | 0.0001 / 0.1300 | 0.0099 / 0.1037 |
| fixed12 | burst_count_abs_dev_from_train_median | 0.9944 / 0.9842 | 0.9999 / 0.9990 | 0.9901 / 0.9484 |
| fixed12 | duration_raw | 0.0643 / 0.1454 | 0.0000 / 0.0684 | 0.1147 / 0.0950 |
| fixed12 | duration_abs_dev_from_train_median | 0.8547 / 0.4862 | 0.8748 / 0.3410 | 0.8389 / 0.3382 |
| fixed12 | bytes_sum_raw | 0.5133 / 0.2602 | 0.5306 / 0.1381 | 0.4997 / 0.1609 |
| fixed12 | dport_novelty | 0.7184 / 0.6210 | 1.0000 / 0.9993 | 0.4977 / 0.1597 |
| fixed12 | metadata_all_Mahalanobis | 0.9921 / 0.9452 | 0.9971 / 0.9240 | 0.9882 / 0.8660 |
| fixed12 | metadata_all_kNN_k10 | 0.9829 / 0.9090 | 0.9959 / 0.9008 | 0.9727 / 0.7624 |
| fixed12 | metadata_no_count_Mahalanobis | 0.9922 / 0.9454 | 0.9971 / 0.9240 | 0.9883 / 0.8665 |
| fixed12 | metadata_no_count_kNN_k10 | 0.9829 / 0.9087 | 0.9959 / 0.9008 | 0.9726 / 0.7600 |

## 2. 패킷 수를 맞춘 비교 (pktcap, new 분할, test pooled)

같은 packet count를 가진 정상·공격 subflow끼리만 AUROC를 계산. `pair_weighted` = (정상 수 × 공격 수) 가중 평균, `macro` = 클래스별 30개 이상인 count의 단순 평균. `pos_covered/pos_total` = 비교에 들어간 공격 subflow 비율. fixed12는 모든 subflow가 12패킷이므로 1절 AUROC가 곧 패킷 수를 맞춘 결과.

| score | task | unmatched_auroc | pair_weighted_auroc | macro_auroc_counts_ge30 | counts_ge30 | counts_with_both | pos_covered | pos_total | neg_covered | neg_total |
|---|---|---|---|---|---|---|---|---|---|---|
| netFound_masked_kNN_k10 | overall | 0.9928 | 0.9755 | 0.7642 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| netFound_masked_kNN_k10 | C_R_vs_Normal | 0.9912 | 0.9755 | 0.7642 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| netFound_masked_kNN_k10 | C_D_vs_Normal | 0.9999 | 0.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| netFound_original_kNN_k10 | overall | 0.9860 | 0.9472 | 0.7430 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| netFound_original_kNN_k10 | C_R_vs_Normal | 0.9829 | 0.9472 | 0.7430 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| netFound_original_kNN_k10 | C_D_vs_Normal | 0.9998 | 1.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| netFound_masked_Mahalanobis | overall | 0.9923 | 0.9689 | 0.7393 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| netFound_masked_Mahalanobis | C_R_vs_Normal | 0.9906 | 0.9689 | 0.7393 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| netFound_masked_Mahalanobis | C_D_vs_Normal | 0.9999 | 0.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| netFound_original_Mahalanobis | overall | 0.9815 | 0.9133 | 0.6725 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| netFound_original_Mahalanobis | C_R_vs_Normal | 0.9774 | 0.9133 | 0.6725 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| netFound_original_Mahalanobis | C_D_vs_Normal | 0.9999 | 1.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| packet_count_raw | overall | 0.9915 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| packet_count_raw | C_R_vs_Normal | 0.9898 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| packet_count_raw | C_D_vs_Normal | 0.9989 | 0.5000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| metadata_all_Mahalanobis | overall | 0.9936 | 0.9814 | 0.7856 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| metadata_all_Mahalanobis | C_R_vs_Normal | 0.9921 | 0.9814 | 0.7856 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| metadata_all_Mahalanobis | C_D_vs_Normal | 0.9999 | 0.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| metadata_no_count_Mahalanobis | overall | 0.9332 | 0.9730 | 0.5821 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| metadata_no_count_Mahalanobis | C_R_vs_Normal | 0.9239 | 0.9730 | 0.5821 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| metadata_no_count_Mahalanobis | C_D_vs_Normal | 0.9749 | 0.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| metadata_no_count_kNN_k10 | overall | 0.9236 | 0.9701 | 0.5892 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| metadata_no_count_kNN_k10 | C_R_vs_Normal | 0.9079 | 0.9701 | 0.5892 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| metadata_no_count_kNN_k10 | C_D_vs_Normal | 0.9938 | 0.0000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| burst_count_raw | overall | 0.4997 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| burst_count_raw | C_R_vs_Normal | 0.5000 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| burst_count_raw | C_D_vs_Normal | 0.4980 | 0.5000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |
| duration_raw | overall | 0.6704 | 0.9582 | 0.6163 | 12,13,14,15,16,17,18,19,20 | 14 | 7149.0000 | 9629.0000 | 69423.0000 | 69424.0000 |
| duration_raw | C_R_vs_Normal | 0.8207 | 0.9582 | 0.6163 | 12,13,14,15,16,17,18,19,20 | 13 | 7148.0000 | 7866.0000 | 69421.0000 | 69424.0000 |
| duration_raw | C_D_vs_Normal | 0.0000 | 0.5000 |  |  | 1 | 1.0000 | 1763.0000 | 2.0000 | 69424.0000 |

- C_D: 패킷 수가 정상과 겹치는 C_D subflow가 1개뿐이라(`pos_covered` 1/1,763) C_D의 패킷 수 매칭 AUROC는 해석하지 않는다.
- `pair_weighted`는 정상이 가장 많은 count=12 구간의 쌍이 대부분을 차지한다. count별 값은 `04_count_matched.csv`.

## 3. k 민감도 (new 분할, test pooled, AUROC) — 참고용, k는 10으로 고정

| method | score | overall | C_D_vs_Normal | C_R_vs_Normal |
|---|---|---|---|---|
| fixed12 | netFound_masked_kNN_k1 | 0.9925 | 0.9999 | 0.9868 |
| fixed12 | netFound_masked_kNN_k3 | 0.9929 | 0.9999 | 0.9874 |
| fixed12 | netFound_masked_kNN_k5 | 0.9931 | 0.9999 | 0.9878 |
| fixed12 | netFound_masked_kNN_k10 | 0.9936 | 0.9999 | 0.9887 |
| fixed12 | netFound_masked_kNN_k20 | 0.9930 | 0.9999 | 0.9877 |
| fixed12 | netFound_masked_kNN_k50 | 0.9940 | 0.9999 | 0.9893 |
| fixed12 | netFound_masked_kNN_k100 | 0.9951 | 0.9999 | 0.9913 |
| fixed12 | netFound_original_kNN_k1 | 0.9739 | 0.9947 | 0.9575 |
| fixed12 | netFound_original_kNN_k3 | 0.9741 | 0.9947 | 0.9579 |
| fixed12 | netFound_original_kNN_k5 | 0.9741 | 0.9947 | 0.9579 |
| fixed12 | netFound_original_kNN_k10 | 0.9737 | 0.9946 | 0.9574 |
| fixed12 | netFound_original_kNN_k20 | 0.9737 | 0.9937 | 0.9580 |
| fixed12 | netFound_original_kNN_k50 | 0.9768 | 0.9968 | 0.9610 |
| fixed12 | netFound_original_kNN_k100 | 0.9812 | 0.9966 | 0.9690 |
| pktcap | netFound_masked_kNN_k1 | 0.9925 | 0.9999 | 0.9909 |
| pktcap | netFound_masked_kNN_k3 | 0.9925 | 0.9999 | 0.9909 |
| pktcap | netFound_masked_kNN_k5 | 0.9927 | 0.9999 | 0.9911 |
| pktcap | netFound_masked_kNN_k10 | 0.9928 | 0.9999 | 0.9912 |
| pktcap | netFound_masked_kNN_k20 | 0.9923 | 0.9999 | 0.9906 |
| pktcap | netFound_masked_kNN_k50 | 0.9937 | 0.9999 | 0.9923 |
| pktcap | netFound_masked_kNN_k100 | 0.9951 | 0.9999 | 0.9941 |
| pktcap | netFound_original_kNN_k1 | 0.9869 | 0.9999 | 0.9840 |
| pktcap | netFound_original_kNN_k3 | 0.9869 | 0.9999 | 0.9840 |
| pktcap | netFound_original_kNN_k5 | 0.9868 | 0.9999 | 0.9838 |
| pktcap | netFound_original_kNN_k10 | 0.9860 | 0.9998 | 0.9829 |
| pktcap | netFound_original_kNN_k20 | 0.9846 | 0.9998 | 0.9812 |
| pktcap | netFound_original_kNN_k50 | 0.9833 | 0.9991 | 0.9797 |
| pktcap | netFound_original_kNN_k100 | 0.9831 | 0.9987 | 0.9796 |

## 4. dump별 결과 (new 분할) — AUROC / AUPRC

### dump1 test

| method | score | overall | C_D_vs_Normal | C_R_vs_Normal |
|---|---|---|---|---|
| pktcap | netFound_masked_kNN_k10 | 0.9945 / 0.9365 | 0.9999 / 0.9792 | 0.9929 / 0.8718 |
| pktcap | netFound_masked_Mahalanobis | 0.9940 / 0.9381 | 0.9999 / 0.9803 | 0.9922 / 0.8779 |
| pktcap | netFound_original_kNN_k10 | 0.9856 / 0.9304 | 0.9997 / 0.9700 | 0.9813 / 0.8933 |
| pktcap | netFound_original_Mahalanobis | 0.9809 / 0.9210 | 0.9999 / 0.9804 | 0.9750 / 0.8817 |
| pktcap | packet_count_raw | 0.9920 / 0.9664 | 0.9983 / 0.9984 | 0.9900 / 0.9463 |
| pktcap | packet_count_abs_dev_from_train_median | 0.9923 / 0.9663 | 1.0000 / 0.9997 | 0.9900 / 0.9453 |
| pktcap | dport_novelty | 0.6346 / 0.3553 | 0.9999 / 0.9950 | 0.5228 / 0.0876 |
| pktcap | metadata_no_count_Mahalanobis | 0.9424 / 0.6430 | 0.9783 / 0.7366 | 0.9315 / 0.4554 |
| fixed12 | netFound_masked_kNN_k10 | 0.9958 / 0.9838 | 0.9999 / 0.9976 | 0.9915 / 0.9062 |
| fixed12 | netFound_masked_Mahalanobis | 0.9958 / 0.9843 | 0.9999 / 0.9977 | 0.9914 / 0.9118 |
| fixed12 | netFound_original_kNN_k10 | 0.9809 / 0.9282 | 0.9966 / 0.9754 | 0.9642 / 0.6512 |
| fixed12 | netFound_original_Mahalanobis | 0.9890 / 0.9717 | 0.9997 / 0.9954 | 0.9777 / 0.8852 |
| fixed12 | packet_count_raw | 0.5000 / 0.2348 | 0.5000 / 0.1365 | 0.5000 / 0.1296 |
| fixed12 | packet_count_abs_dev_from_train_median | 0.5000 / 0.2348 | 0.5000 / 0.1365 | 0.5000 / 0.1296 |
| fixed12 | dport_novelty | 0.7563 / 0.6647 | 1.0000 / 0.9994 | 0.4977 / 0.1285 |
| fixed12 | metadata_no_count_Mahalanobis | 0.9943 / 0.9528 | 0.9977 / 0.9386 | 0.9907 / 0.8620 |

### dump2 test

| method | score | overall | C_D_vs_Normal | C_R_vs_Normal |
|---|---|---|---|---|
| pktcap | netFound_masked_kNN_k10 | 0.9897 / 0.9301 | 0.9999 / 0.9895 | 0.9882 / 0.8969 |
| pktcap | netFound_masked_Mahalanobis | 0.9894 / 0.9365 | 0.9999 / 0.9908 | 0.9878 / 0.9074 |
| pktcap | netFound_original_kNN_k10 | 0.9861 / 0.9134 | 0.9999 / 0.9882 | 0.9841 / 0.8479 |
| pktcap | netFound_original_Mahalanobis | 0.9814 / 0.9109 | 0.9999 / 0.9901 | 0.9787 / 0.8705 |
| pktcap | packet_count_raw | 0.9909 / 0.9700 | 1.0000 / 1.0000 | 0.9896 / 0.9616 |
| pktcap | packet_count_abs_dev_from_train_median | 0.9909 / 0.9700 | 1.0000 / 1.0000 | 0.9896 / 0.9616 |
| pktcap | dport_novelty | 0.5821 / 0.3046 | 1.0000 / 0.9965 | 0.5218 / 0.1492 |
| pktcap | metadata_no_count_Mahalanobis | 0.9165 / 0.6266 | 0.9726 / 0.8393 | 0.9084 / 0.5032 |
| fixed12 | netFound_masked_kNN_k10 | 0.9892 / 0.9689 | 0.9998 / 0.9953 | 0.9838 / 0.9094 |
| fixed12 | netFound_masked_Mahalanobis | 0.9905 / 0.9729 | 0.9998 / 0.9956 | 0.9858 / 0.9218 |
| fixed12 | netFound_original_kNN_k10 | 0.9601 / 0.8643 | 0.9923 / 0.9266 | 0.9438 / 0.6567 |
| fixed12 | netFound_original_Mahalanobis | 0.9883 / 0.9670 | 0.9991 / 0.9827 | 0.9827 / 0.9200 |
| fixed12 | packet_count_raw | 0.5000 / 0.2886 | 0.5000 / 0.1203 | 0.5000 / 0.2119 |
| fixed12 | packet_count_abs_dev_from_train_median | 0.5000 / 0.2886 | 0.5000 / 0.1203 | 0.5000 / 0.2119 |
| fixed12 | dport_novelty | 0.6669 / 0.5682 | 0.9999 / 0.9991 | 0.4976 / 0.2103 |
| fixed12 | metadata_no_count_Mahalanobis | 0.9881 / 0.9344 | 0.9961 / 0.8970 | 0.9841 / 0.8715 |

## 5. 클래스별 분포 (test split, 중앙값 [Q1, Q3])

| method | cls | bytes_sum | duration_s | n_bursts | n_packets | subflows |
|---|---|---|---|---|---|---|
| fixed12 | C_D | 444 [444, 444] | 0.007168 [0.006404, 0.008369] | 2 [2, 2] | 12 [12, 12] | 10555 |
| fixed12 | C_R | 444 [444, 444] | 0.1182 [0.1117, 0.1301] | 7 [7, 8] | 12 [12, 12] | 13460 |
| fixed12 | Normal | 444 [444, 444] | 0.1708 [0.1665, 0.1879] | 12 [12, 12] | 12 [12, 12] | 70177 |
| pktcap | C_D | 2664 [2664, 2664] | 0.04701 [0.04396, 0.05317] | 12 [12, 12] | 72 [72, 72] | 1763 |
| pktcap | C_R | 777 [703, 851] | 0.223 [0.2056, 0.2499] | 12 [12, 12] | 21 [19, 23] | 7866 |
| pktcap | Normal | 444 [444, 444] | 0.1712 [0.1668, 0.1904] | 12 [12, 12] | 12 [12, 12] | 69424 |

## 6. fixed12에서 단일 특징 baseline (new 분할, test pooled) — AUROC / AUPRC

fixed12에서 packet count는 모두 12라 AUROC 0.5. burst 수·duration·dport는 남아 있는 구조 차이를 보여줌.

| method | score | overall | C_D_vs_Normal | C_R_vs_Normal |
|---|---|---|---|---|
| fixed12 | packet_count_raw | 0.5000 / 0.2550 | 0.5000 / 0.1307 | 0.5000 / 0.1609 |
| fixed12 | burst_count_raw | 0.0056 / 0.1700 | 0.0001 / 0.1300 | 0.0099 / 0.1037 |
| fixed12 | burst_count_abs_dev_from_train_median | 0.9944 / 0.9842 | 0.9999 / 0.9990 | 0.9901 / 0.9484 |
| fixed12 | duration_raw | 0.0643 / 0.1454 | 0.0000 / 0.0684 | 0.1147 / 0.0950 |
| fixed12 | duration_abs_dev_from_train_median | 0.8547 / 0.4862 | 0.8748 / 0.3410 | 0.8389 / 0.3382 |
| fixed12 | dport_novelty | 0.7184 / 0.6210 | 1.0000 / 0.9993 | 0.4977 / 0.1597 |

- fixed12에서 subflow당 burst 수 중앙값은 Normal 12, C_R 7, C_D 2이고(5절), `burst_count_abs_dev_from_train_median` 하나로 overall AUROC가 계산된다(위 표). 즉 fixed12에서는 패킷 수 대신 burst 수가 클래스와 함께 달라진다.
- `*_raw` 점수는 값이 클수록 이상으로 본다. burst 수·duration처럼 공격 쪽 값이 더 작은 특징은 `*_raw` AUROC가 0에 가깝고, `*_abs_dev_from_train_median`이 방향과 무관한 점수다.

## 7. 경계로 제외된 subflow

### 클래스별

| method | dump | attack_type | subflows | boundary | boundary_ratio |
|---|---|---|---|---|---|
| fixed12 | dump1 | C_D | 7122 | 0 | 0.0000 |
| fixed12 | dump1 | C_R | 6709 | 0 | 0.0000 |
| fixed12 | dump1 | Normal | 53282 | 99 | 0.0019 |
| fixed12 | dump2 | C_D | 3433 | 0 | 0.0000 |
| fixed12 | dump2 | C_R | 6751 | 0 | 0.0000 |
| fixed12 | dump2 | Normal | 34937 | 103 | 0.0029 |
| pktcap | dump1 | C_D | 1190 | 0 | 0.0000 |
| pktcap | dump1 | C_R | 3889 | 0 | 0.0000 |
| pktcap | dump1 | Normal | 52751 | 103 | 0.0020 |
| pktcap | dump2 | C_D | 573 | 0 | 0.0000 |
| pktcap | dump2 | C_R | 3977 | 0 | 0.0000 |
| pktcap | dump2 | Normal | 34636 | 104 | 0.0030 |

### flow별 (flow 패킷률 오름차순; 저속 flow가 위)

flow 하나에서 경계로 제외되는 subflow는 최대 4개로 관찰됐다(split 경계마다 걸치는 subflow가 많아야 1개씩). 그래서 subflow가 적은 저속 flow일수록 제외 비율이 높다(아래 표 위쪽).

| method | dump | dport | flow_pkt_per_s | subflows | boundary | boundary_ratio | median_duration_s |
|---|---|---|---|---|---|---|---|
| fixed12 | dump1 | 67 | 0.1293 | 5 | 1 | 0.2 | 83.78 |
| fixed12 | dump1 | 60025 | 0.6722 | 30 | 2 | 0.06667 | 16.7 |
| fixed12 | dump1 | 60024 | 0.6722 | 30 | 2 | 0.06667 | 16.7 |
| fixed12 | dump1 | 60027 | 6.683 | 307 | 4 | 0.01303 | 1.671 |
| fixed12 | dump1 | 60002 | 6.688 | 307 | 4 | 0.01303 | 1.67 |
| fixed12 | dump1 | 60003 | 6.688 | 307 | 4 | 0.01303 | 1.67 |
| fixed12 | dump1 | 60026 | 13.36 | 614 | 4 | 0.006515 | 0.8341 |
| fixed12 | dump1 | 60021 | 33.38 | 1535 | 4 | 0.002606 | 0.3331 |
| fixed12 | dump1 | 60009 | 33.38 | 1536 | 4 | 0.002604 | 0.3332 |
| fixed12 | dump1 | 60018 | 33.4 | 1536 | 4 | 0.002604 | 0.3331 |
| fixed12 | dump1 | 60022 | 33.4 | 1536 | 4 | 0.002604 | 0.3331 |
| fixed12 | dump1 | 60012 | 66.75 | 3071 | 3 | 0.0009769 | 0.1665 |
| fixed12 | dump1 | 60005 | 66.77 | 3072 | 4 | 0.001302 | 0.1682 |
| fixed12 | dump1 | 60007 | 66.78 | 3072 | 4 | 0.001302 | 0.1661 |
| fixed12 | dump1 | 60020 | 66.79 | 3072 | 4 | 0.001302 | 0.1663 |
| fixed12 | dump1 | 60001 | 66.79 | 3072 | 4 | 0.001302 | 0.1652 |
| fixed12 | dump1 | 60004 | 66.79 | 3072 | 4 | 0.001302 | 0.1655 |
| fixed12 | dump1 | 60006 | 66.79 | 3073 | 4 | 0.001302 | 0.1684 |
| fixed12 | dump1 | 60019 | 66.8 | 3073 | 4 | 0.001302 | 0.1665 |
| fixed12 | dump1 | 60017 | 66.8 | 3073 | 4 | 0.001302 | 0.1664 |
| fixed12 | dump1 | 60016 | 66.8 | 3073 | 3 | 0.0009762 | 0.1664 |
| fixed12 | dump1 | 60015 | 66.83 | 3074 | 4 | 0.001301 | 0.1663 |
| fixed12 | dump1 | 60010 | 66.83 | 3075 | 3 | 0.0009756 | 0.1663 |
| fixed12 | dump1 | 60008 | 66.83 | 3075 | 3 | 0.0009756 | 0.1662 |
| fixed12 | dump1 | 60014 | 66.84 | 3075 | 3 | 0.0009756 | 0.1664 |
| fixed12 | dump1 | 60011 | 66.84 | 3075 | 3 | 0.0009756 | 0.1662 |
| fixed12 | dump1 | 60023 | 66.85 | 3075 | 4 | 0.001301 | 0.1664 |
| fixed12 | dump1 | 60013 | 66.86 | 3076 | 4 | 0.0013 | 0.1663 |
| fixed12 | dump1 | 60000 | 1465 | 7122 | 0 | 0 | 0.007071 |
| fixed12 | dump2 | 67 | 0.1339 | 4 | 1 | 0.25 | 75.05 |
| fixed12 | dump2 | 60025 | 0.6565 | 21 | 2 | 0.09524 | 17.52 |
| fixed12 | dump2 | 60024 | 0.6565 | 21 | 2 | 0.09524 | 17.52 |
| fixed12 | dump2 | 60002 | 6.516 | 213 | 4 | 0.01878 | 1.74 |
| fixed12 | dump2 | 60003 | 6.516 | 213 | 4 | 0.01878 | 1.739 |
| fixed12 | dump2 | 60027 | 6.516 | 213 | 4 | 0.01878 | 1.746 |
| fixed12 | dump2 | 60026 | 13.03 | 427 | 4 | 0.009368 | 0.8693 |
| fixed12 | dump2 | 60009 | 32.53 | 1067 | 4 | 0.003749 | 0.3441 |
| fixed12 | dump2 | 60021 | 32.53 | 1067 | 4 | 0.003749 | 0.3441 |
| fixed12 | dump2 | 60022 | 32.54 | 1067 | 4 | 0.003749 | 0.3441 |
| fixed12 | dump2 | 60018 | 32.55 | 1068 | 4 | 0.003745 | 0.3441 |
| fixed12 | dump2 | 60012 | 65.03 | 2134 | 4 | 0.001874 | 0.1714 |
| fixed12 | dump2 | 60019 | 65.05 | 2134 | 4 | 0.001874 | 0.1714 |
| fixed12 | dump2 | 60006 | 65.05 | 2134 | 4 | 0.001874 | 0.172 |
| fixed12 | dump2 | 60005 | 65.05 | 2134 | 4 | 0.001874 | 0.172 |
| fixed12 | dump2 | 60007 | 65.06 | 2135 | 4 | 0.001874 | 0.1714 |
| fixed12 | dump2 | 60017 | 65.06 | 2135 | 4 | 0.001874 | 0.1716 |
| fixed12 | dump2 | 60020 | 65.06 | 2135 | 4 | 0.001874 | 0.1711 |
| fixed12 | dump2 | 60004 | 65.07 | 2135 | 4 | 0.001874 | 0.1696 |
| fixed12 | dump2 | 60001 | 65.08 | 2135 | 4 | 0.001874 | 0.1723 |
| fixed12 | dump2 | 60011 | 65.11 | 2136 | 4 | 0.001873 | 0.1712 |
| fixed12 | dump2 | 60014 | 65.12 | 2137 | 3 | 0.001404 | 0.1713 |
| fixed12 | dump2 | 60015 | 65.12 | 2137 | 4 | 0.001872 | 0.1713 |
| fixed12 | dump2 | 60010 | 65.13 | 2137 | 4 | 0.001872 | 0.1711 |
| fixed12 | dump2 | 60023 | 65.13 | 2137 | 4 | 0.001872 | 0.1715 |
| fixed12 | dump2 | 60008 | 65.13 | 2137 | 4 | 0.001872 | 0.1713 |
| fixed12 | dump2 | 60016 | 65.13 | 2137 | 3 | 0.001404 | 0.1714 |
| fixed12 | dump2 | 60013 | 65.14 | 2138 | 4 | 0.001871 | 0.1712 |
| fixed12 | dump2 | 60000 | 1383 | 3433 | 0 | 0 | 0.007434 |
| pktcap | dump1 | 67 | 0.1289 | 5 | 1 | 0.2 | 106.1 |
| pktcap | dump1 | 60024 | 0.6716 | 31 | 3 | 0.09677 | 16.7 |
| pktcap | dump1 | 60025 | 0.6716 | 31 | 3 | 0.09677 | 16.69 |
| pktcap | dump1 | 60027 | 6.682 | 306 | 4 | 0.01307 | 1.671 |
| pktcap | dump1 | 60003 | 6.688 | 306 | 4 | 0.01307 | 1.67 |
| pktcap | dump1 | 60002 | 6.688 | 306 | 4 | 0.01307 | 1.67 |
| pktcap | dump1 | 60026 | 13.36 | 608 | 4 | 0.006579 | 0.835 |
| pktcap | dump1 | 60021 | 33.38 | 1499 | 4 | 0.002668 | 0.3333 |
| pktcap | dump1 | 60009 | 33.38 | 1498 | 4 | 0.00267 | 0.3332 |
| pktcap | dump1 | 60018 | 33.4 | 1498 | 4 | 0.00267 | 0.3333 |
| pktcap | dump1 | 60022 | 33.4 | 1499 | 4 | 0.002668 | 0.3333 |
| pktcap | dump1 | 60012 | 66.74 | 2895 | 4 | 0.001382 | 0.1673 |
| pktcap | dump1 | 60005 | 66.76 | 2886 | 4 | 0.001386 | 0.1679 |
| pktcap | dump1 | 60007 | 66.77 | 2901 | 4 | 0.001379 | 0.167 |
| pktcap | dump1 | 60020 | 66.78 | 2873 | 4 | 0.001392 | 0.1672 |
| pktcap | dump1 | 60006 | 66.78 | 2796 | 4 | 0.001431 | 0.1685 |
| pktcap | dump1 | 60004 | 66.78 | 2886 | 4 | 0.001386 | 0.1678 |
| pktcap | dump1 | 60001 | 66.78 | 2884 | 4 | 0.001387 | 0.1687 |
| pktcap | dump1 | 60019 | 66.79 | 2895 | 4 | 0.001382 | 0.1667 |
| pktcap | dump1 | 60017 | 66.79 | 2897 | 3 | 0.001036 | 0.1671 |
| pktcap | dump1 | 60016 | 66.8 | 2894 | 4 | 0.001382 | 0.167 |
| pktcap | dump1 | 60015 | 66.82 | 2900 | 4 | 0.001379 | 0.167 |
| pktcap | dump1 | 60008 | 66.83 | 2904 | 4 | 0.001377 | 0.1669 |
| pktcap | dump1 | 60010 | 66.83 | 2903 | 4 | 0.001378 | 0.1671 |
| pktcap | dump1 | 60014 | 66.83 | 2894 | 4 | 0.001382 | 0.1671 |
| pktcap | dump1 | 60023 | 66.83 | 2841 | 2 | 0.000704 | 0.1675 |
| pktcap | dump1 | 60011 | 66.84 | 2902 | 3 | 0.001034 | 0.1668 |
| pktcap | dump1 | 60013 | 66.85 | 2900 | 4 | 0.001379 | 0.167 |
| pktcap | dump1 | 60000 | 1465 | 1190 | 0 | 0 | 0.0466 |
| pktcap | dump1 | 5353 | 1e+09 | 1 | 0 | 0 | 0 |
| pktcap | dump1 | 5353 | 1e+09 | 1 | 0 | 0 | 0 |
| pktcap | dump2 | 67 | 0.1321 | 4 | 2 | 0.5 | 105 |
| pktcap | dump2 | 60025 | 0.6559 | 22 | 3 | 0.1364 | 17.51 |
| pktcap | dump2 | 60024 | 0.6559 | 22 | 3 | 0.1364 | 17.51 |
| pktcap | dump2 | 60002 | 6.515 | 212 | 4 | 0.01887 | 1.741 |
| pktcap | dump2 | 60003 | 6.515 | 212 | 4 | 0.01887 | 1.741 |
| pktcap | dump2 | 60027 | 6.515 | 213 | 4 | 0.01878 | 1.743 |
| pktcap | dump2 | 60026 | 13.03 | 421 | 4 | 0.009501 | 0.8707 |
| pktcap | dump2 | 60009 | 32.53 | 1030 | 4 | 0.003883 | 0.3449 |
| pktcap | dump2 | 60021 | 32.53 | 1030 | 4 | 0.003883 | 0.345 |
| pktcap | dump2 | 60022 | 32.54 | 1031 | 4 | 0.00388 | 0.3458 |
| pktcap | dump2 | 60018 | 32.55 | 1031 | 4 | 0.00388 | 0.345 |
| pktcap | dump2 | 60005 | 64.97 | 1955 | 3 | 0.001535 | 0.174 |
| pktcap | dump2 | 60006 | 64.97 | 1942 | 3 | 0.001545 | 0.1742 |
| pktcap | dump2 | 60019 | 64.98 | 1966 | 4 | 0.002035 | 0.1735 |
| pktcap | dump2 | 60007 | 64.98 | 1969 | 4 | 0.002031 | 0.1738 |
| pktcap | dump2 | 60012 | 64.99 | 1972 | 4 | 0.002028 | 0.1737 |
| pktcap | dump2 | 60004 | 64.99 | 1956 | 4 | 0.002045 | 0.1747 |
| pktcap | dump2 | 60017 | 65 | 1965 | 4 | 0.002036 | 0.1735 |
| pktcap | dump2 | 60001 | 65.01 | 1959 | 4 | 0.002042 | 0.1735 |
| pktcap | dump2 | 60011 | 65.02 | 1969 | 4 | 0.002031 | 0.1735 |
| pktcap | dump2 | 60020 | 65.03 | 1963 | 3 | 0.001528 | 0.1746 |
| pktcap | dump2 | 60010 | 65.04 | 1971 | 3 | 0.001522 | 0.1734 |
| pktcap | dump2 | 60015 | 65.06 | 1968 | 4 | 0.002033 | 0.1736 |
| pktcap | dump2 | 60008 | 65.06 | 1971 | 4 | 0.002029 | 0.1733 |
| pktcap | dump2 | 60016 | 65.06 | 1966 | 4 | 0.002035 | 0.1739 |
| pktcap | dump2 | 60014 | 65.07 | 1962 | 4 | 0.002039 | 0.1746 |
| pktcap | dump2 | 60023 | 65.08 | 1959 | 4 | 0.002042 | 0.1746 |
| pktcap | dump2 | 60013 | 65.08 | 1972 | 4 | 0.002028 | 0.1737 |
| pktcap | dump2 | 60000 | 1383 | 573 | 0 | 0 | 0.04847 |

## 8. 예전 감사 수치와 비교

`this_pipeline_old_split` = 예전 분할(memory = dump1 전체 정상, test = dump2 전체)로 이 파이프라인을 돌린 값. 예전 값과 같으면 파이프라인 차이는 없고, `this_pipeline_new_split`과의 차이는 분할 차이에서 온 것.

| item | old_audit | old_audit_source | this_pipeline_old_split | this_pipeline_new_split | note |
|---|---|---|---|---|---|
| netFound original pooling kNN k=50, overall | 0.9883 | original_knn_k50_aligned.csv | 0.9928 | 0.9833 |  |
| netFound original pooling kNN k=50, C_R | 0.9867 | original_knn_k50_aligned.csv | 0.9918 | 0.9797 |  |
| netFound original pooling kNN k=50, C_D | 0.9992 | original_knn_k50_aligned.csv | 0.9992 | 0.9991 |  |
| netFound masked pooling kNN k=50, overall | 0.9953 | masked_knn_k50_aligned.csv | 0.9953 | 0.9937 |  |
| netFound masked pooling kNN k=50, C_R | 0.9946 | masked_knn_k50_aligned.csv | 0.9946 | 0.9923 |  |
| netFound masked pooling kNN k=50, C_D | 0.9999 | masked_knn_k50_aligned.csv | 0.9999 | 0.9999 |  |
| packet_count only, overall | 0.9913 | aligned labels subflow_packet_count | 0.9916 | 0.9915 |  |
| packet_count only, C_R | 0.9900 | aligned labels subflow_packet_count | 0.9903 | 0.9898 |  |
| metadata Mahalanobis, overall | 0.9950 | metadata_mahalanobis_aligned.csv | 0.9944 | 0.9936 | old metadata = 12 bursts x 4 (counts, bytes/1000, IAT, direction) = 48-d; this pipeline uses 9 subflow statistics, so the numbers are not directly comparable |
| masked kNN k=50, C_R, pair-weighted over all counts | 0.9810 | count_matched_cr_summary.csv | 0.9797 |  |  |
| masked kNN k=50, C_R, macro over counts with >=30 per class | 0.7540 | count_matched_cr_summary.csv | 0.7367 |  |  |

- masked pooling: 예전 분할에서 예전 값과 같음(kNN k=50 0.9953 / 0.9946 / 0.9999) → 이 파이프라인과 예전 계산은 같은 결과를 낸다. new 분할과의 차이는 분할 차이.
- original pooling: 예전 분할에서도 예전 값과 다름. original pooling은 배치 구성에 따라 값이 바뀌고, 이 파이프라인의 arrow 행 순서(source_file, start_time, subflow_index 정렬)는 예전 arrow 순서와 달라 같은 배치 크기(128)에서도 배치 구성이 다르다. 예전 arrow 순서로 돌리면 예전 임베딩이 그대로 재현된다(9절 driver 검증). 따라서 original pooling의 차이는 분할이 아니라 행 순서(배치 구성) 차이에서 온다.
- 패킷 수 매칭 값(0.9797 / 0.7367 vs 예전 0.981 / 0.754): 같은 임베딩이지만 예전 라벨의 packet count는 6개 제한으로 잘린 패킷까지 셌기 때문에(9절) count 그룹이 일부 다르다.
- metadata Mahalanobis는 특징 정의가 달라 직접 비교하지 않는다(note 열).

예전 분할에서의 패킷 수 매칭 비교 (pktcap)

| score | task | unmatched_auroc | pair_weighted_auroc | macro_auroc_counts_ge30 | counts_ge30 | pos_covered | pos_total |
|---|---|---|---|---|---|---|---|
| netFound_masked_kNN_k10 | overall | 0.9973 | 0.9844 | 0.7944 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_masked_kNN_k10 | C_R_vs_Normal | 0.9969 | 0.9844 | 0.7944 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_masked_kNN_k10 | C_D_vs_Normal |  |  |  |  |  |  |
| netFound_original_kNN_k10 | overall | 0.9930 | 0.9748 | 0.7630 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_original_kNN_k10 | C_R_vs_Normal | 0.9920 | 0.9748 | 0.7630 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_original_kNN_k10 | C_D_vs_Normal |  |  |  |  |  |  |
| netFound_masked_Mahalanobis | overall | 0.9910 | 0.9711 | 0.7258 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_masked_Mahalanobis | C_R_vs_Normal | 0.9897 | 0.9711 | 0.7258 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_masked_Mahalanobis | C_D_vs_Normal |  |  |  |  |  |  |
| netFound_original_Mahalanobis | overall | 0.9888 | 0.9601 | 0.7051 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_original_Mahalanobis | C_R_vs_Normal | 0.9872 | 0.9601 | 0.7051 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_original_Mahalanobis | C_D_vs_Normal |  |  |  |  |  |  |
| packet_count_raw | overall | 0.9916 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| packet_count_raw | C_R_vs_Normal | 0.9903 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| packet_count_raw | C_D_vs_Normal |  |  |  |  |  |  |
| metadata_all_Mahalanobis | overall | 0.9944 | 0.8733 | 0.5236 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| metadata_all_Mahalanobis | C_R_vs_Normal | 0.9936 | 0.8733 | 0.5236 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| metadata_all_Mahalanobis | C_D_vs_Normal |  |  |  |  |  |  |
| metadata_no_count_Mahalanobis | overall | 0.4158 | 0.8803 | 0.5862 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| metadata_no_count_Mahalanobis | C_R_vs_Normal | 0.3334 | 0.8803 | 0.5862 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| metadata_no_count_Mahalanobis | C_D_vs_Normal |  |  |  |  |  |  |
| metadata_no_count_kNN_k10 | overall | 0.9113 | 0.9768 | 0.7309 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| metadata_no_count_kNN_k10 | C_R_vs_Normal | 0.8987 | 0.9768 | 0.7309 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| metadata_no_count_kNN_k10 | C_D_vs_Normal |  |  |  |  |  |  |
| burst_count_raw | overall | 0.5002 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| burst_count_raw | C_R_vs_Normal | 0.5004 | 0.5000 | 0.5000 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| burst_count_raw | C_D_vs_Normal |  |  |  |  |  |  |
| duration_raw | overall | 0.7145 | 0.9631 | 0.7521 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| duration_raw | C_R_vs_Normal | 0.8174 | 0.9631 | 0.7521 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| duration_raw | C_D_vs_Normal |  |  |  |  |  |  |
| netFound_masked_kNN_k50 | overall | 0.9953 | 0.9797 | 0.7367 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_masked_kNN_k50 | C_R_vs_Normal | 0.9946 | 0.9797 | 0.7367 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_masked_kNN_k50 | C_D_vs_Normal |  |  |  |  |  |  |
| netFound_original_kNN_k50 | overall | 0.9928 | 0.9739 | 0.7900 | 12,13,14,15,16,17,18 | 3646.0000 | 4550.0000 |
| netFound_original_kNN_k50 | C_R_vs_Normal | 0.9918 | 0.9739 | 0.7900 | 12,13,14,15,16,17,18 | 3646.0000 | 3977.0000 |
| netFound_original_kNN_k50 | C_D_vs_Normal |  |  |  |  |  |  |

## 9. 검증

### subflow 생성

| dump | extracted_files_identical_to_1b | pktcap_rows | pktcap_equals_old_arrow | old_rows | fixed12_rows | pktcap_stdout_errors |
|---|---|---|---|---|---|---|
| dump1 | 31 | 57830 | True | 57830 | 67113 | [] |
| dump2 | 29 | 39186 | True | 39186 | 45121 | [] |

### packet_idx 매핑

| dump | method | check | ok | detail |
|---|---|---|---|---|
| dump1 | pktcap | re-derived windows equal every arrow row | True | rows 57,830, re-derived 57,830, mismatched 0 |
| dump1 | pktcap | each packet in at most one subflow; n_packets == mapped packets | True | duplicated packets 0 |
| dump1 | fixed12 | every row has exactly 12 recorded packets matching counts/start/end | True | rows 67,113, mismatched 0 |
| dump1 | fixed12 | each packet in at most one subflow; n_packets == mapped packets | True | duplicated packets 0 |
| dump2 | pktcap | re-derived windows equal every arrow row | True | rows 39,186, re-derived 39,186, mismatched 0 |
| dump2 | pktcap | each packet in at most one subflow; n_packets == mapped packets | True | duplicated packets 0 |
| dump2 | fixed12 | every row has exactly 12 recorded packets matching counts/start/end | True | rows 45,121, mismatched 0 |
| dump2 | fixed12 | each packet in at most one subflow; n_packets == mapped packets | True | duplicated packets 0 |

### 1단계 필터 패킷 중 subflow에 들어가지 않은 패킷

pktcap은 12-burst 창이 72패킷 이하일 때 burst마다 앞 6개만 남기므로 일부 패킷이 빠짐. fixed12는 flow 끝의 12개 미만 나머지가 빠짐.

| dump | method | cls | stage1_packets | in_subflows | dropped |
|---|---|---|---|---|---|
| dump1 | pktcap | Normal | 690215 | 690162 | 53 |
| dump1 | pktcap | C_D | 85466 | 85466 | 0 |
| dump1 | pktcap | C_R | 29847 | 29826 | 21 |
| dump1 | fixed12 | Normal | 690215 | 690045 | 170 |
| dump1 | fixed12 | C_D | 85466 | 85464 | 2 |
| dump1 | fixed12 | C_R | 29847 | 29847 | 0 |
| dump2 | pktcap | Normal | 470574 | 470247 | 327 |
| dump2 | pktcap | C_D | 41203 | 41203 | 0 |
| dump2 | pktcap | C_R | 29847 | 29743 | 104 |
| dump2 | fixed12 | Normal | 470574 | 470409 | 165 |
| dump2 | fixed12 | C_D | 41203 | 41196 | 7 |
| dump2 | fixed12 | C_R | 29847 | 29847 | 0 |

### 예전 aligned_labels와 비교 (pktcap, 비교용)

packet count·공격 패킷 수가 다른 행은 예전 라벨이 6개 제한으로 잘린 패킷까지 센 경우(이 파이프라인 값이 1~11 작음).

| dump | new_rows | old_rows | matched_keys | binary_label_equal | attack_type_equal | attack_count_equal | packet_count_equal |
|---|---|---|---|---|---|---|---|
| dump1 | 57830 | 57830 | 57830 | 57830 | 57830 | 57810 | 57796 |
| dump2 | 39186 | 39186 | 39186 | 39186 | 39186 | 39128 | 39101 |

### 임베딩 행 순서 검증

| dump | method | rows | ids_match_arrow_and_labels |
|---|---|---|---|
| dump1 | pktcap | 57830 | True |
| dump1 | fixed12 | 67113 | True |
| dump2 | pktcap | 39186 | True |
| dump2 | fixed12 | 45121 | True |

### 임베딩 driver 검증 (예전 arrow로 예전 pickle 재현)

| dump | pooling | rows | old_rows | cos_min | cos_median | frac_cos_ge_0_99999 |
|---|---|---|---|---|---|---|
| dump1 | masked | 57830 | 57830 | 0.999994 | 1.000000 | 1.000000 |
| dump1 | original | 57830 | 57830 | 1.000000 | 1.000000 | 1.000000 |
| dump2 | masked | 39186 | 39186 | 0.999994 | 1.000000 | 1.000000 |
| dump2 | original | 39186 | 39186 | 1.000000 | 1.000000 | 1.000000 |

## 10. 실행 정보

`results/02_shortcut/manifest.json` 참고.
