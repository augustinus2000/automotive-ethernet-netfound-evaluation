# BASELINES — TOW-IDS 다섯 공격의 단순 규칙 baseline (3단계)

이 파일은 `repro/03_simple_baselines/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

## 설정

- 분할: `repro/00_dataset/splits.assign_split`. 규칙의 정상 범위는 **train split의 정상 패킷**(dump1+dump2)에서만 배우고, threshold는 **val split의 정상 단위**에서만 정한다. test 라벨은 평가에만 쓴다. 특정 공격의 값을 미리 넣은 규칙은 없다.
- 학습 정상 패킷 228,329개. UDP 목적지 포트 28개, (포트, payload) 쌍 50,667개, 주소 수 {'src_mac': 5, 'dst_mac': 7, 'ip_src': 2, 'ip_dst': 2}, 스트림 키 68개(R7 통계).
- 모든 규칙은 과거 패킷 또는 train 통계만 쓴다(causal).
- **주 지표는 AUROC / AUPRC.** threshold 표는 보조이며, α는 val 정상에서의 목표 FPR(0.1% 기본, 1% 보조). threshold = val 정상 점수 중 `score > t`의 비율이 α 이하가 되는 가장 작은 t.
- 평가 단위: 패킷 / X-SPUR 방식(flow 키 = 출발지·목적지 MAC, 출발지·목적지 IP, 전송 계층 포트, 없는 필드는 빈 값; X-SPUR §III-A대로 flow 안 시간순 최대 10개의 연속 패킷 창, stride 1; 10패킷 미만 flow는 그 길이의 창 하나) / AERO 방식(dump·split별 keep_length 패킷 시간순 2048 창, stride 1). 창 점수 = 창 안 패킷 점수의 최댓값, 공격 패킷이 하나라도 있으면 공격 창, 공격 유형 X가 하나라도 있으면 'X 포함'. split 경계를 넘는 창은 쓰지 않는다.
- 이전 정의(정확히 10패킷 창만, 10패킷 미만 flow는 빠짐)는 '정확히 10패킷 윈도우(이전 정의)'로 모든 표에 남겨 비교한다(비교 요약은 5b절).
- 합친 규칙: `union_each_alpha` = 각 규칙을 α로 맞춘 뒤 하나라도 넘으면 경보(합집합의 val FPR은 α보다 클 수 있음). `union_calibrated` = 각 규칙의 val 정상 초과 확률 p의 최솟값으로 만든 점수 −log10(min p)를 합집합의 val FPR이 α가 되도록 맞춤(AUROC도 계산).

### 규칙

| rule | definition |
|---|---|
| R1_udp_dport_unseen | UDP destination port not seen in train Normal (1/0) |
| R2_address_unseen | number of {src MAC, dst MAC, src IP, dst IP} not seen in train Normal (0-4) |
| R3a_gptp_sync_interval | -log10(seconds since the previous gPTP Sync from the same source MAC) |
| R3b_gptp_seq_repeat | number of gPTP Syncs with the same (source MAC, sequenceId) in the last 1 s |
| R4_avtp_pdu_repeat | number of earlier packets in the capture with an identical AVTP PDU |
| R5_can_payload_unseen | (UDP destination port, payload) not seen in train Normal (1/0), for UDP packets whose port was seen in train Normal |
| R6_protocol_rate | z-score of packets of the same protocol group in the last 100 ms vs train Normal |
| R7_stream_rate | z-score of packets of the same stream key in the last 100 ms vs train Normal (per key; unseen key -> its protocol group) |

## 1. AUROC / AUPRC (test split, 두 dump 합산)

### 패킷 단위

test 양성 단위 수: overall 377,306, C_D_vs_Normal 126,669, C_R_vs_Normal 59,694, P_I_vs_Normal 88,295, F_I_vs_Normal 52,074, M_F_vs_Normal 50,574; 음성(정상) 단위 수 1,316,305

| score | overall | C_D_vs_Normal | C_R_vs_Normal | P_I_vs_Normal | F_I_vs_Normal | M_F_vs_Normal |
|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.6679 / 0.4837 | 1.0000 / 1.0000 | 0.5000 / 0.0434 | 0.5000 / 0.0629 | 0.5000 / 0.0381 | 0.5000 / 0.0370 |
| R2_address_unseen | 0.5670 / 0.3270 | 0.5000 / 0.0878 | 0.5000 / 0.0434 | 0.5000 / 0.0629 | 0.5000 / 0.0381 | 1.0000 / 1.0000 |
| R3a_gptp_sync_interval | 0.6151 / 0.3956 | 0.4976 / 0.0878 | 0.4976 / 0.0434 | 0.9994 / 0.9613 | 0.4976 / 0.0381 | 0.4976 / 0.0370 |
| R3b_gptp_seq_repeat | 0.6170 / 0.4047 | 0.5000 / 0.0878 | 0.5000 / 0.0434 | 1.0000 / 1.0000 | 0.5000 / 0.0381 | 0.5000 / 0.0370 |
| R4_avtp_pdu_repeat | 0.5688 / 0.3298 | 0.5000 / 0.0878 | 0.5000 / 0.0434 | 0.5000 / 0.0629 | 0.9987 / 0.9976 | 0.5000 / 0.0370 |
| R5_can_payload_unseen | 0.4080 / 0.2060 | 0.3289 / 0.0878 | 0.8289 / 0.1170 | 0.3289 / 0.0629 | 0.3289 / 0.0381 | 0.3289 / 0.0370 |
| R6_protocol_rate | 0.9287 / 0.8109 | 0.9560 / 0.5299 | 0.8813 / 0.1529 | 0.9993 / 0.9847 | 0.7293 / 0.0664 | 0.9986 / 0.9346 |
| R7_stream_rate | 0.9466 / 0.8680 | 0.9998 / 0.9982 | 0.9157 / 0.2182 | 0.9995 / 0.9859 | 0.8403 / 0.1374 | 0.8675 / 0.2248 |
| union_calibrated | 0.9217 / 0.6480 | 0.9229 / 0.3841 | 0.9157 / 0.2185 | 0.9229 / 0.3030 | 0.9224 / 0.2035 | 0.9229 / 0.1994 |

### X-SPUR 방식 (flow 안 최대 10패킷 창, stride 1)

test 양성 단위 수: overall 449,000, C_D_vs_Normal 126,651, C_R_vs_Normal 161,370, P_I_vs_Normal 90,085, F_I_vs_Normal 61,894, M_F_vs_Normal 9,000; 음성(정상) 단위 수 1,202,267

| score | overall | C_D_vs_Normal | C_R_vs_Normal | P_I_vs_Normal | F_I_vs_Normal | M_F_vs_Normal |
|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.6410 / 0.4773 | 1.0000 / 1.0000 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.5000 / 0.0490 | 0.5000 / 0.0074 |
| R2_address_unseen | 0.5100 / 0.2865 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.5000 / 0.0490 | 1.0000 / 1.0000 |
| R3a_gptp_sync_interval | 0.5963 / 0.4180 | 0.4950 / 0.0953 | 0.4950 / 0.1183 | 1.0000 / 1.0000 | 0.4950 / 0.0490 | 0.4950 / 0.0074 |
| R3b_gptp_seq_repeat | 0.6003 / 0.4180 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 1.0000 / 1.0000 | 0.5000 / 0.0490 | 0.5000 / 0.0074 |
| R4_avtp_pdu_repeat | 0.5688 / 0.3720 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.9988 / 0.9977 | 0.5000 / 0.0074 |
| R5_can_payload_unseen | 0.4995 / 0.2717 | 0.3198 / 0.0953 | 0.8198 / 0.2714 | 0.3198 / 0.0697 | 0.3198 / 0.0490 | 0.3198 / 0.0074 |
| R6_protocol_rate | 0.9260 / 0.7872 | 0.9417 / 0.4452 | 0.9189 / 0.4166 | 0.9998 / 0.9987 | 0.7947 / 0.1194 | 1.0000 / 1.0000 |
| R7_stream_rate | 0.9818 / 0.9548 | 1.0000 / 1.0000 | 0.9780 / 0.7736 | 1.0000 / 0.9999 | 0.9370 / 0.3644 | 0.9210 / 0.0866 |
| union_calibrated | 0.9563 / 0.8105 | 0.9564 / 0.5474 | 0.9561 / 0.6053 | 0.9564 / 0.4624 | 0.9561 / 0.3706 | 0.9564 / 0.0791 |

### 정확히 10패킷 윈도우(이전 정의)

test 양성 단위 수: overall 440,000, C_D_vs_Normal 126,651, C_R_vs_Normal 161,370, P_I_vs_Normal 90,085, F_I_vs_Normal 61,894, M_F_vs_Normal 0; 음성(정상) 단위 수 1,202,264

| score | overall | C_D_vs_Normal | C_R_vs_Normal | P_I_vs_Normal | F_I_vs_Normal | M_F_vs_Normal |
|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.6439 / 0.4786 | 1.0000 / 1.0000 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.5000 / 0.0490 | - |
| R2_address_unseen | 0.5000 / 0.2679 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.5000 / 0.0490 | - |
| R3a_gptp_sync_interval | 0.5984 / 0.4178 | 0.4950 / 0.0953 | 0.4950 / 0.1183 | 1.0000 / 1.0000 | 0.4950 / 0.0490 | - |
| R3b_gptp_seq_repeat | 0.6024 / 0.4178 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 1.0000 / 1.0000 | 0.5000 / 0.0490 | - |
| R4_avtp_pdu_repeat | 0.5702 / 0.3707 | 0.5000 / 0.0953 | 0.5000 / 0.1183 | 0.5000 / 0.0697 | 0.9988 / 0.9977 | - |
| R5_can_payload_unseen | 0.5032 / 0.2692 | 0.3198 / 0.0953 | 0.8198 / 0.2714 | 0.3198 / 0.0697 | 0.3198 / 0.0490 | - |
| R6_protocol_rate | 0.9245 / 0.7769 | 0.9417 / 0.4452 | 0.9189 / 0.4166 | 0.9998 / 0.9987 | 0.7947 / 0.1194 | - |
| R7_stream_rate | 0.9831 / 0.9574 | 1.0000 / 1.0000 | 0.9780 / 0.7736 | 1.0000 / 0.9999 | 0.9370 / 0.3644 | - |
| union_calibrated | 0.9563 / 0.8074 | 0.9564 / 0.5474 | 0.9561 / 0.6053 | 0.9564 / 0.4624 | 0.9561 / 0.3706 | - |

### AERO 방식 (keep_length 패킷 2048 창, stride 1)

test 양성 단위 수: overall 1,107,657, C_D_vs_Normal 267,383, C_R_vs_Normal 208,669, P_I_vs_Normal 264,811, F_I_vs_Normal 205,689, M_F_vs_Normal 161,105; 음성(정상) 단위 수 581,292

| score | overall | C_D_vs_Normal | C_R_vs_Normal | P_I_vs_Normal | F_I_vs_Normal | M_F_vs_Normal |
|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.6207 / 0.7389 | 1.0000 / 1.0000 | 0.5000 / 0.2642 | 0.5000 / 0.3130 | 0.5000 / 0.2614 | 0.5000 / 0.2170 |
| R2_address_unseen | 0.5727 / 0.7059 | 0.5000 / 0.3151 | 0.5000 / 0.2642 | 0.5000 / 0.3130 | 0.5000 / 0.2614 | 1.0000 / 1.0000 |
| R3a_gptp_sync_interval | 0.5520 / 0.7714 | 0.3505 / 0.2782 | 0.4198 / 0.2426 | 1.0000 / 1.0000 | 0.5092 / 0.3538 | 0.3755 / 0.1881 |
| R3b_gptp_seq_repeat | 0.6195 / 0.7381 | 0.5000 / 0.3151 | 0.5000 / 0.2642 | 1.0000 / 1.0000 | 0.5000 / 0.2614 | 0.5000 / 0.2170 |
| R4_avtp_pdu_repeat | 0.5926 / 0.7196 | 0.5000 / 0.3151 | 0.5000 / 0.2642 | 0.5000 / 0.3130 | 0.9989 / 0.9983 | 0.5000 / 0.2170 |
| R5_can_payload_unseen | 0.5000 / 0.6558 | 0.5000 / 0.3151 | 0.5000 / 0.2642 | 0.5000 / 0.3130 | 0.5000 / 0.2614 | 0.5000 / 0.2170 |
| R6_protocol_rate | 0.9987 / 0.9992 | 0.9998 / 0.9996 | 0.9988 / 0.9904 | 0.9999 / 0.9999 | 0.9944 / 0.9694 | 0.9999 / 0.9999 |
| R7_stream_rate | 0.9419 / 0.9726 | 1.0000 / 1.0000 | 0.9885 / 0.9538 | 0.9999 / 0.9999 | 0.9964 / 0.9814 | 0.6203 / 0.2610 |
| union_calibrated | 0.9832 / 0.9827 | 0.9832 / 0.9321 | 0.9831 / 0.9144 | 0.9832 / 0.9315 | 0.9829 / 0.9128 | 0.9832 / 0.8922 |

## 2. val 정상 기준 threshold (α = 0.1%) — FNR / FPR

`val_n` = threshold를 정한 val 정상 단위 수. `val_pos_rate` = val 정상에서 점수가 최솟값보다 큰(규칙이 반응한) 비율. `test_fpr_far` = 공격 패킷으로부터 1초 넘게 떨어진 test 정상 단위만의 FPR — **테스트 라벨을 이용한 진단용 분석, 주 결과 아님.**

### 패킷 단위

test 정상 단위 1,316,305 (공격에서 1초 넘게 떨어진 것 566,672), test 공격 단위: C_D 126,669, C_R 59,694, P_I 88,295, F_I 52,074, M_F 50,574

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.9027 | 39563 | 0.0047 | 0.0010 | 0.0015 | 0.0010 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R3b_gptp_seq_repeat | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0025 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 39563 | 0.2057 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 3.7873 | 39563 | 1.0000 | 0.0010 | 0.1578 | 0.0003 | 0.0040 | 0.0295 | 0.0002 | 0.9366 | 0.0002 |
| R7_stream_rate | 3.7873 | 39563 | 1.0000 | 0.0010 | 0.0276 | 0.0002 | 0.0002 | 0.8514 | 0.0002 | 0.9366 | 1.0000 |
| union_calibrated | 3.2751 | 39563 | 1.0000 | 0.0010 | 0.1558 | 0.0009 | 0.0000 | 0.0336 | 0.0000 | 0.0025 | 0.0000 |
| union_each_alpha |  | 39563 |  | 0.0019 | 0.1587 | 0.0013 | 0.0000 | 0.0295 | 0.0000 | 0.0025 | 0.0000 |

### X-SPUR 방식 (flow 안 최대 10패킷 창, stride 1)

test 정상 단위 1,202,267 (공격에서 1초 넘게 떨어진 것 566,290), test 공격 단위: C_D 126,651, C_R 161,370, P_I 90,085, F_I 61,894, M_F 9,000

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.9031 | 38949 | 0.0100 | 0.0005 | 0.0012 | 0.0011 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R3b_gptp_seq_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0024 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 38949 | 0.2382 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 3.9593 | 38949 | 1.0000 | 0.0008 | 0.0890 | 0.0014 | 0.0032 | 0.0026 | 0.0001 | 0.9131 | 0.0000 |
| R7_stream_rate | 3.9593 | 38949 | 1.0000 | 0.0008 | 0.0080 | 0.0002 | 0.0000 | 0.4852 | 0.0001 | 0.9131 | 1.0000 |
| union_calibrated | 3.1591 | 38949 | 1.0000 | 0.0010 | 0.0883 | 0.0018 | 0.0000 | 0.0029 | 0.0000 | 0.0024 | 0.0000 |
| union_each_alpha |  | 38949 |  | 0.0013 | 0.0902 | 0.0025 | 0.0000 | 0.0026 | 0.0000 | 0.0024 | 0.0000 |

### 정확히 10패킷 윈도우(이전 정의)

test 정상 단위 1,202,264 (공격에서 1초 넘게 떨어진 것 566,287), test 공격 단위: C_D 126,651, C_R 161,370, P_I 90,085, F_I 61,894, M_F 0

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R2_address_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R3a_gptp_sync_interval | 0.9031 | 38949 | 0.0100 | 0.0005 | 0.0012 | 0.0011 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |  |
| R3b_gptp_seq_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |  |
| R4_avtp_pdu_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0024 |  |
| R5_can_payload_unseen | 1.0000 | 38949 | 0.2382 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R6_protocol_rate | 3.9593 | 38949 | 1.0000 | 0.0008 | 0.0890 | 0.0014 | 0.0032 | 0.0026 | 0.0001 | 0.9131 |  |
| R7_stream_rate | 3.9593 | 38949 | 1.0000 | 0.0008 | 0.0080 | 0.0002 | 0.0000 | 0.4852 | 0.0001 | 0.9131 |  |
| union_calibrated | 3.1591 | 38949 | 1.0000 | 0.0010 | 0.0883 | 0.0018 | 0.0000 | 0.0029 | 0.0000 | 0.0024 |  |
| union_each_alpha |  | 38949 |  | 0.0013 | 0.0902 | 0.0025 | 0.0000 | 0.0026 | 0.0000 | 0.0024 |  |

### AERO 방식 (keep_length 패킷 2048 창, stride 1)

test 정상 단위 581,292 (공격에서 1초 넘게 떨어진 것 560,733), test 공격 단위: C_D 267,383, C_R 208,669, P_I 264,811, F_I 205,689, M_F 161,105

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.9031 | 35455 | 1.0000 | 0.0000 | 0.0106 | 0.0078 | 0.9770 | 0.9902 | 0.0000 | 0.9250 | 0.9865 |
| R3b_gptp_seq_repeat | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0023 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 35455 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 4.3607 | 35455 | 1.0000 | 0.0000 | 0.0231 | 0.0213 | 0.0003 | 0.0011 | 0.0002 | 0.0150 | 0.0002 |
| R7_stream_rate | 4.3607 | 35455 | 1.0000 | 0.0000 | 0.0110 | 0.0087 | 0.0001 | 0.5531 | 0.0002 | 0.0150 | 0.9944 |
| union_calibrated | 1.2381 | 35455 | 1.0000 | 0.0000 | 0.0335 | 0.0289 | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 |
| union_each_alpha |  | 35455 |  | 0.0000 | 0.0335 | 0.0289 | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 |

## 3. val 정상 기준 threshold (α = 1.0%) — FNR / FPR

`val_n` = threshold를 정한 val 정상 단위 수. `val_pos_rate` = val 정상에서 점수가 최솟값보다 큰(규칙이 반응한) 비율. `test_fpr_far` = 공격 패킷으로부터 1초 넘게 떨어진 test 정상 단위만의 FPR — **테스트 라벨을 이용한 진단용 분석, 주 결과 아님.**

### 패킷 단위

test 정상 단위 1,316,305 (공격에서 1초 넘게 떨어진 것 566,672), test 공격 단위: C_D 126,669, C_R 59,694, P_I 88,295, F_I 52,074, M_F 50,574

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.0000 | 39563 | 0.0047 | 0.0047 | 0.0047 | 0.0047 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R3b_gptp_seq_repeat | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 39563 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0025 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 39563 | 0.2057 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 2.2373 | 39563 | 1.0000 | 0.0086 | 0.1878 | 0.0089 | 0.0024 | 0.0196 | 0.0001 | 0.6198 | 0.0001 |
| R7_stream_rate | 1.9523 | 39563 | 1.0000 | 0.0095 | 0.1052 | 0.0094 | 0.0001 | 0.1853 | 0.0001 | 0.5610 | 1.0000 |
| union_calibrated | 2.2608 | 39563 | 1.0000 | 0.0100 | 0.1894 | 0.0112 | 0.0000 | 0.0208 | 0.0000 | 0.0018 | 0.0000 |
| union_each_alpha |  | 39563 |  | 0.0158 | 0.1945 | 0.0156 | 0.0000 | 0.0195 | 0.0000 | 0.0015 | 0.0000 |

### X-SPUR 방식 (flow 안 최대 10패킷 창, stride 1)

test 정상 단위 1,202,267 (공격에서 1초 넘게 떨어진 것 566,290), test 공격 단위: C_D 126,651, C_R 161,370, P_I 90,085, F_I 61,894, M_F 9,000

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.9017 | 38949 | 0.0100 | 0.0100 | 0.0100 | 0.0104 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R3b_gptp_seq_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0024 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 38949 | 0.2382 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 2.4625 | 38949 | 1.0000 | 0.0099 | 0.1194 | 0.0134 | 0.0018 | 0.0016 | 0.0001 | 0.5115 | 0.0000 |
| R7_stream_rate | 2.1243 | 38949 | 1.0000 | 0.0097 | 0.0394 | 0.0099 | 0.0000 | 0.1487 | 0.0001 | 0.4447 | 1.0000 |
| union_calibrated | 2.3575 | 38949 | 1.0000 | 0.0100 | 0.1186 | 0.0127 | 0.0000 | 0.0019 | 0.0000 | 0.0017 | 0.0000 |
| union_each_alpha |  | 38949 |  | 0.0237 | 0.1328 | 0.0269 | 0.0000 | 0.0016 | 0.0000 | 0.0014 | 0.0000 |

### 정확히 10패킷 윈도우(이전 정의)

test 정상 단위 1,202,264 (공격에서 1초 넘게 떨어진 것 566,287), test 공격 단위: C_D 126,651, C_R 161,370, P_I 90,085, F_I 61,894, M_F 0

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R2_address_unseen | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R3a_gptp_sync_interval | 0.9017 | 38949 | 0.0100 | 0.0100 | 0.0100 | 0.0104 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |  |
| R3b_gptp_seq_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |  |
| R4_avtp_pdu_repeat | 0.0000 | 38949 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0024 |  |
| R5_can_payload_unseen | 1.0000 | 38949 | 0.2382 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |  |
| R6_protocol_rate | 2.4625 | 38949 | 1.0000 | 0.0099 | 0.1194 | 0.0134 | 0.0018 | 0.0016 | 0.0001 | 0.5115 |  |
| R7_stream_rate | 2.1243 | 38949 | 1.0000 | 0.0097 | 0.0394 | 0.0099 | 0.0000 | 0.1487 | 0.0001 | 0.4447 |  |
| union_calibrated | 2.3575 | 38949 | 1.0000 | 0.0100 | 0.1186 | 0.0127 | 0.0000 | 0.0019 | 0.0000 | 0.0017 |  |
| union_each_alpha |  | 38949 |  | 0.0237 | 0.1328 | 0.0269 | 0.0000 | 0.0016 | 0.0000 | 0.0014 |  |

### AERO 방식 (keep_length 패킷 2048 창, stride 1)

test 정상 단위 581,292 (공격에서 1초 넘게 떨어진 것 560,733), test 공격 단위: C_D 267,383, C_R 208,669, P_I 264,811, F_I 205,689, M_F 161,105

| score | threshold | val_n | val_pos_rate | val_fpr | test_fpr | test_fpr_far | C_D_fnr | C_R_fnr | P_I_fnr | F_I_fnr | M_F_fnr |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R2_address_unseen | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| R3a_gptp_sync_interval | 0.9031 | 35455 | 1.0000 | 0.0000 | 0.0106 | 0.0078 | 0.9770 | 0.9902 | 0.0000 | 0.9250 | 0.9865 |
| R3b_gptp_seq_repeat | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 |
| R4_avtp_pdu_repeat | 0.0000 | 35455 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0023 | 1.0000 |
| R5_can_payload_unseen | 1.0000 | 35455 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| R6_protocol_rate | 4.3607 | 35455 | 1.0000 | 0.0000 | 0.0231 | 0.0213 | 0.0003 | 0.0011 | 0.0002 | 0.0150 | 0.0002 |
| R7_stream_rate | 4.3607 | 35455 | 1.0000 | 0.0000 | 0.0110 | 0.0087 | 0.0001 | 0.5531 | 0.0002 | 0.0150 | 0.9944 |
| union_calibrated | 1.2381 | 35455 | 1.0000 | 0.0000 | 0.0335 | 0.0289 | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 |
| union_each_alpha |  | 35455 |  | 0.0000 | 0.0335 | 0.0289 | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 |

## 3b. 규칙별 단독 성능 (각 규칙을 α로 단독 보정)

`target` = 규칙을 설계할 때 겨냥한 공격(R6·R7은 속도 규칙이라 다섯 공격 모두 표시). FNR은 test의 해당 공격 단위, FPR은 test 정상 단위.

| unit | alpha | rule | target | target_fnr | test_fpr | val_n |
|---|---|---|---|---|---|---|
| packet | 0.1% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 39563 |
| packet | 0.1% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 39563 |
| packet | 0.1% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0015 | 39563 |
| packet | 0.1% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 39563 |
| packet | 0.1% | R4_avtp_pdu_repeat | F_I | F_I 0.0025 | 0.0000 | 39563 |
| packet | 0.1% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 39563 |
| packet | 0.1% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0040 / C_R 0.0295 / P_I 0.0002 / F_I 0.9366 / M_F 0.0002 | 0.1578 | 39563 |
| packet | 0.1% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0002 / C_R 0.8514 / P_I 0.0002 / F_I 0.9366 / M_F 1.0000 | 0.0276 | 39563 |
| packet | 1.0% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 39563 |
| packet | 1.0% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 39563 |
| packet | 1.0% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0047 | 39563 |
| packet | 1.0% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 39563 |
| packet | 1.0% | R4_avtp_pdu_repeat | F_I | F_I 0.0025 | 0.0000 | 39563 |
| packet | 1.0% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 39563 |
| packet | 1.0% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0024 / C_R 0.0196 / P_I 0.0001 / F_I 0.6198 / M_F 0.0001 | 0.1878 | 39563 |
| packet | 1.0% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0001 / C_R 0.1853 / P_I 0.0001 / F_I 0.5610 / M_F 1.0000 | 0.1052 | 39563 |
| xspur_flow_upto10pkt_window | 0.1% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0012 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R4_avtp_pdu_repeat | F_I | F_I 0.0024 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0032 / C_R 0.0026 / P_I 0.0001 / F_I 0.9131 / M_F 0.0000 | 0.0890 | 38949 |
| xspur_flow_upto10pkt_window | 0.1% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0000 / C_R 0.4852 / P_I 0.0001 / F_I 0.9131 / M_F 1.0000 | 0.0080 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0100 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R4_avtp_pdu_repeat | F_I | F_I 0.0024 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0018 / C_R 0.0016 / P_I 0.0001 / F_I 0.5115 / M_F 0.0000 | 0.1194 | 38949 |
| xspur_flow_upto10pkt_window | 1.0% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0000 / C_R 0.1487 / P_I 0.0001 / F_I 0.4447 / M_F 1.0000 | 0.0394 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R2_address_unseen | M_F | M_F - | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0012 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R4_avtp_pdu_repeat | F_I | F_I 0.0024 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0032 / C_R 0.0026 / P_I 0.0001 / F_I 0.9131 / M_F - | 0.0890 | 38949 |
| xspur_flow_10pkt_window_exact | 0.1% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0000 / C_R 0.4852 / P_I 0.0001 / F_I 0.9131 / M_F - | 0.0080 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R2_address_unseen | M_F | M_F - | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0100 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R4_avtp_pdu_repeat | F_I | F_I 0.0024 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0018 / C_R 0.0016 / P_I 0.0001 / F_I 0.5115 / M_F - | 0.1194 | 38949 |
| xspur_flow_10pkt_window_exact | 1.0% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0000 / C_R 0.1487 / P_I 0.0001 / F_I 0.4447 / M_F - | 0.0394 | 38949 |
| aero_keep_length_2048pkt_window | 0.1% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0106 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R4_avtp_pdu_repeat | F_I | F_I 0.0023 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0003 / C_R 0.0011 / P_I 0.0002 / F_I 0.0150 / M_F 0.0002 | 0.0231 | 35455 |
| aero_keep_length_2048pkt_window | 0.1% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0001 / C_R 0.5531 / P_I 0.0002 / F_I 0.0150 / M_F 0.9944 | 0.0110 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R1_udp_dport_unseen | C_D | C_D 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R2_address_unseen | M_F | M_F 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R3a_gptp_sync_interval | P_I | P_I 0.0000 | 0.0106 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R3b_gptp_seq_repeat | P_I | P_I 0.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R4_avtp_pdu_repeat | F_I | F_I 0.0023 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R5_can_payload_unseen | C_R | C_R 1.0000 | 0.0000 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R6_protocol_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0003 / C_R 0.0011 / P_I 0.0002 / F_I 0.0150 / M_F 0.0002 | 0.0231 | 35455 |
| aero_keep_length_2048pkt_window | 1.0% | R7_stream_rate | C_D,C_R,P_I,F_I,M_F | C_D 0.0001 / C_R 0.5531 / P_I 0.0002 / F_I 0.0150 / M_F 0.9944 | 0.0110 | 35455 |

### F_I: R4 단독 vs X-SPUR

**X-SPUR 전체 FPR은 0.81%(보고값), 단위와 threshold 선택 방식이 달라 직접 비교 아님.**

| source | F_I_fnr | test_fpr | val_n |
|---|---|---|---|
| 이 단계 R4 단독, packet, α 0.1% | 0.0025 | 0.0000 | 39563.0000 |
| 이 단계 R4 단독, packet, α 1.0% | 0.0025 | 0.0000 | 39563.0000 |
| 이 단계 R4 단독, xspur_flow_upto10pkt_window, α 0.1% | 0.0024 | 0.0000 | 38949.0000 |
| 이 단계 R4 단독, xspur_flow_upto10pkt_window, α 1.0% | 0.0024 | 0.0000 | 38949.0000 |
| 이 단계 R4 단독, xspur_flow_10pkt_window_exact, α 0.1% | 0.0024 | 0.0000 | 38949.0000 |
| 이 단계 R4 단독, xspur_flow_10pkt_window_exact, α 1.0% | 0.0024 | 0.0000 | 38949.0000 |
| 이 단계 R4 단독, aero_keep_length_2048pkt_window, α 0.1% | 0.0023 | 0.0000 | 35455.0000 |
| 이 단계 R4 단독, aero_keep_length_2048pkt_window, α 1.0% | 0.0023 | 0.0000 | 35455.0000 |
| X-SPUR (보고값) | 0.1577 | 0.0081 |  |

## 4. 참고 비교값 (단위·창·threshold가 달라 직접 비교 아님)

FNR. AERO·X-SPUR 값은 논문 보고값(사용자 제공, `repro/03_simple_baselines/reference_fnr.json`).

| source | C_D | C_R | P_I | F_I | M_F | test_fpr |
|---|---|---|---|---|---|---|
| 이 단계 packet union_each_alpha (α 0.1%) | 0.0000 | 0.0295 | 0.0000 | 0.0025 | 0.0000 | 0.1587 |
| 이 단계 packet union_calibrated (α 0.1%) | 0.0000 | 0.0336 | 0.0000 | 0.0025 | 0.0000 | 0.1558 |
| 이 단계 xspur_flow_upto10pkt_window union_each_alpha (α 0.1%) | 0.0000 | 0.0026 | 0.0000 | 0.0024 | 0.0000 | 0.0902 |
| 이 단계 xspur_flow_upto10pkt_window union_calibrated (α 0.1%) | 0.0000 | 0.0029 | 0.0000 | 0.0024 | 0.0000 | 0.0883 |
| 이 단계 xspur_flow_10pkt_window_exact union_each_alpha (α 0.1%) | 0.0000 | 0.0026 | 0.0000 | 0.0024 |  | 0.0902 |
| 이 단계 xspur_flow_10pkt_window_exact union_calibrated (α 0.1%) | 0.0000 | 0.0029 | 0.0000 | 0.0024 |  | 0.0883 |
| 이 단계 aero_keep_length_2048pkt_window union_each_alpha (α 0.1%) | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 | 0.0335 |
| 이 단계 aero_keep_length_2048pkt_window union_calibrated (α 0.1%) | 0.0000 | 0.0011 | 0.0000 | 0.0023 | 0.0000 | 0.0335 |
| AERO (reported FNR) | 0.0086 | 0.0425 | 0.0004 | 0.0243 | 0.0330 |  |
| X-SPUR (reported FNR) | 0.0000 | 0.0014 | 0.0013 | 0.1577 | 0.0000 | 0.0081 |

## 5. 평가 단위에 들어간 test 패킷

X-SPUR 방식(최대 10패킷)에서 10패킷보다 짧은 flow는 그 길이의 창 하나가 된다. 이전 정의(정확히 10패킷)에서는 창을 만들지 않았다.

| unit | split | cls | packets | packets_in_some_unit |
|---|---|---|---|---|
| packet | test | Normal | 1316305 | 1316305 |
| packet | test | C_D | 126669 | 126669 |
| packet | test | C_R | 59694 | 59694 |
| packet | test | P_I | 88295 | 88295 |
| packet | test | F_I | 52074 | 52074 |
| packet | test | M_F | 50574 | 50574 |
| xspur_flow_upto10pkt_window | test | Normal | 1316305 | 1316291 |
| xspur_flow_upto10pkt_window | test | C_D | 126669 | 126669 |
| xspur_flow_upto10pkt_window | test | C_R | 59694 | 59694 |
| xspur_flow_upto10pkt_window | test | P_I | 88295 | 88295 |
| xspur_flow_upto10pkt_window | test | F_I | 52074 | 52074 |
| xspur_flow_upto10pkt_window | test | M_F | 50574 | 50574 |
| xspur_flow_10pkt_window_exact | test | Normal | 1316305 | 1316288 |
| xspur_flow_10pkt_window_exact | test | C_D | 126669 | 126669 |
| xspur_flow_10pkt_window_exact | test | C_R | 59694 | 59694 |
| xspur_flow_10pkt_window_exact | test | P_I | 88295 | 88295 |
| xspur_flow_10pkt_window_exact | test | F_I | 52074 | 52074 |
| xspur_flow_10pkt_window_exact | test | M_F | 50574 | 0 |
| aero_keep_length_2048pkt_window | test | Normal | 1316305 | 1315737 |
| aero_keep_length_2048pkt_window | test | C_D | 126669 | 126669 |
| aero_keep_length_2048pkt_window | test | C_R | 59694 | 59694 |
| aero_keep_length_2048pkt_window | test | P_I | 88295 | 88295 |
| aero_keep_length_2048pkt_window | test | F_I | 52074 | 52074 |
| aero_keep_length_2048pkt_window | test | M_F | 50574 | 50574 |

## 5b. X-SPUR 창 정의 비교: 최대 10패킷(현재) vs 정확히 10패킷(이전 정의)

AUROC(전체·공격별)와 α = 0.1% union_calibrated FNR. 형식: 최대 10 / 이전 (Δ).

| score | overall | C_D_vs_Normal | C_R_vs_Normal | P_I_vs_Normal | F_I_vs_Normal | M_F_vs_Normal |
|---|---|---|---|---|---|---|
| R1_udp_dport_unseen | 0.6410 / 0.6439 (-0.0029) | 1.0000 / 1.0000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / - |
| R2_address_unseen | 0.5100 / 0.5000 (+0.0100) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 0.5000 / 0.5000 (-0.0000) | 1.0000 / - |
| R3a_gptp_sync_interval | 0.5963 / 0.5984 (-0.0021) | 0.4950 / 0.4950 (+0.0000) | 0.4950 / 0.4950 (+0.0000) | 1.0000 / 1.0000 (+0.0000) | 0.4950 / 0.4950 (+0.0000) | 0.4950 / - |
| R3b_gptp_seq_repeat | 0.6003 / 0.6024 (-0.0021) | 0.5000 / 0.5000 (+0.0000) | 0.5000 / 0.5000 (+0.0000) | 1.0000 / 1.0000 (+0.0000) | 0.5000 / 0.5000 (+0.0000) | 0.5000 / - |
| R4_avtp_pdu_repeat | 0.5688 / 0.5702 (-0.0014) | 0.5000 / 0.5000 (+0.0000) | 0.5000 / 0.5000 (+0.0000) | 0.5000 / 0.5000 (+0.0000) | 0.9988 / 0.9988 (+0.0000) | 0.5000 / - |
| R5_can_payload_unseen | 0.4995 / 0.5032 (-0.0037) | 0.3198 / 0.3198 (+0.0000) | 0.8198 / 0.8198 (+0.0000) | 0.3198 / 0.3198 (+0.0000) | 0.3198 / 0.3198 (+0.0000) | 0.3198 / - |
| R6_protocol_rate | 0.9260 / 0.9245 (+0.0015) | 0.9417 / 0.9417 (+0.0000) | 0.9189 / 0.9189 (+0.0000) | 0.9998 / 0.9998 (+0.0000) | 0.7947 / 0.7947 (+0.0000) | 1.0000 / - |
| R7_stream_rate | 0.9818 / 0.9831 (-0.0012) | 1.0000 / 1.0000 (+0.0000) | 0.9780 / 0.9780 (+0.0000) | 1.0000 / 1.0000 (-0.0000) | 0.9370 / 0.9370 (-0.0000) | 0.9210 / - |
| union_calibrated | 0.9563 / 0.9563 (+0.0000) | 0.9564 / 0.9564 (-0.0000) | 0.9561 / 0.9561 (-0.0000) | 0.9564 / 0.9564 (-0.0000) | 0.9561 / 0.9561 (-0.0000) | 0.9564 / - |
| union_calibrated FNR α 0.1% (최대 10) | - | 0.0000 | 0.0029 | 0.0000 | 0.0024 | 0.0000 |
| union_calibrated FNR α 0.1% (이전) | - | 0.0000 | 0.0029 | 0.0000 | 0.0024 | - |

## 6. 관찰 (사실)

- 정상 반응: R5(포트별 처음 보는 payload)는 val 정상 패킷의 20.6%에서 반응한다. 그래서 α = 0.1%에서는 threshold가 이진 점수의 최댓값이 되어 경보가 없고 FNR이 1이 된다(1절 AUROC는 별도).
- (테스트 라벨을 이용한 진단용 분석, 주 결과 아님) R6·R7(속도) 경보 중 상당수는 공격 기간 근처 정상 패킷에서 나온다: 패킷 단위 α 0.1%에서 R6 test FPR 15.78%, 공격에서 1초 넘게 떨어진 정상만 보면 0.03%.
- 이전 정의(정확히 10패킷)에서는 M_F test 패킷 중 0/50,574가 창에 들어갔다. 최대 10패킷 정의에서는 50,574/50,574가 들어간다(5절).
- AERO 방식의 val 정상 창은 stride 1로 겹쳐 있어 서로 독립이 아니다(val_n은 창 수이며 val 구간 길이는 dump1 11.1초, dump2 11.9초).
- AERO 방식 test 공격 창 수(C_D 267,383 / C_R 208,669 / M_F 161,105 / F_I 205,689 / P_I 264,811)는 sallysooo/AERO README Table IV의 공격별 `# of features`와 같다(창 정의 교차 확인).
- R6와 R7의 threshold가 같은 것은 VLAN/AVTP 그룹에 스트림이 하나뿐이라 그 그룹에서 두 점수가 같고, val 정상 상위 점수가 이 그룹에서 나오기 때문이다.

## 7. 실행 정보

`results/03_simple_baselines/manifest.json` 참고.
