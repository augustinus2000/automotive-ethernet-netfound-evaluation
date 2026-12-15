# PAPER_SUMMARY — 세 질문별 TOW-IDS·CarDS 핵심 수치

이 문서는 아래 보고서의 수치를 옮겨 적은 요약이다. 새로 계산한 값은 없다. 출처 약어는 다음과 같다.

| 약어 | 파일 |
|---|---|
| [COV] | `results/01_coverage/COVERAGE.md` |
| [FUN] | `results/01b_netfound_funnel/FUNNEL.md` |
| [FM] | `results/01c_fm_coverage/FM_COVERAGE.md` |
| [SC] | `results/02_shortcut/SHORTCUT.md` |
| [BL] | `results/03_simple_baselines/BASELINES.md` |
| [CC] | `results/c1_cards_coverage/CARDS_COVERAGE.md` |
| [CS] | `results/c2_cards_shortcut/CARDS_SHORTCUT.md` |
| [CB] | `results/c3_cards_baselines/CARDS_BASELINES.md` |
| [PR] | `PROGRESS.md` |

평가 기준: TOW-IDS는 test split이고 생존율은 dump1 / dump2로 적는다. CarDS는 V2 view, P1 test의 (a) `eval_a_xspur`와 (b) `eval_b_session`을 쓴다. CarDS의 공격별 malicious 생존율은 (a)와 (b)에서 같다. CarDS C2는 subflow 단위로 평가하며, malicious 패킷이 1개 이상인 subflow를 양성으로 본다. [CS] 설정

## 질문 1. 전처리 후 공격이 얼마나 남는가

**TOW-IDS (공격별 test 패킷 생존율, dump1 / dump2)**

| 모델·단계 | C_D | C_R | P_I | F_I | M_F | 출처 |
|---|---|---|---|---|---|---|
| netFound ① `1_filter` | 100% / 100% | 100% / 100% | 0 | 0 | 0 | [COV] §2 |
| netFound ④ Tokenize default | 72 pkt (0.08%) / 72 pkt (0.17%) | 0 / 0 | 0 | 0 | 0 | [FUN] §1 |
| netFound ④ larger (64/8) | 456 (0.53%) / 120 (0.29%) | 0 / 0 | 0 | 0 | 0 | [FUN] §1 |
| YaTC·NetMamba: 앞 5패킷 | 5 pkt / 5 pkt | 0 | 0 | 0 | 0 | [FM] §1 |
| ET-BERT 패킷 단위 정리 필터 | 0 | 0 | 0 | 100% / 100% | 0 | [FM] §1 |
| ET-BERT flow 단위 | 0 | 0 | 0 | 0 | 0 | [FM] §1 |

- netFound `1_filter`는 P_I·F_I·M_F를 모두 제거한다(IP가 아닌 프레임). [COV] §1
- ET-BERT 정리 필터에서 걸리는 `frame.len ≤ 80` 패킷은 dump1 912,167개, dump2 590,378개다. [FM] §3

**CarDS (V2 test malicious 생존율)**

| 모델·단계 | 전체 | Nmap sS | Nmap sA | Nmap sF | ReplaceRTP | RestAPI | 출처 |
|---|---|---|---|---|---|---|---|
| netFound 원본 ① filter | 99.97% | 99.80% | 99.98% | 100% | 99.88% | 100% | [CC] §1.1 |
| netFound 원본 ② split | 15.58% | 99.80% | 0.37% | 12.87% | 99.88% | 100% | [CC] §1.1 |
| netFound 원본 ④ default | 1.76% | 99.80% | 0.37% | 12.87% | 0.14% | 100% | [CC] §1.1 |
| netFound 분할 보정 ④ default [원본 동작 아님] | 86.15% | 99.80% | 99.98% | 100% | 0.14% | 100% | [CC] §1.2 |
| YaTC·NetMamba 원본 | 0% | 0 | 0 | 0 | 0 | 0 | [CC] §1.2 |
| YaTC·NetMamba IPv6 처리 가정 상한 [원본 동작 아님] | 86.13% | 99.80% | 99.98% | 100% | 0.04% | 80% | [CC] §1.2 |
| ET-BERT 패킷 단위 | 15.11% | 99.80% | 0 | 0 | 99.75% | 100% | [CC] §1.2 |
| ET-BERT flow 단위 앞 5패킷 | 0.00% (7 pkt) | 0 | 0 | 0 | 0.02% | 60% | [CC] §1.2 |

**flow 앞부분 제한의 영향 (netFound default)**

| 데이터셋 | 공격 | malicious가 속한 flow | ①→④ default 생존 | 출처 |
|---|---|---|---|---|
| TOW-IDS | C_D | 공격만 있는 flow 1개(dump별) | 85,466 → 72 / 41,203 → 72 | [FUN] §4, [CC] §8 |
| TOW-IDS | C_R | Normal과 섞인 flow 26개 | 29,847 → 0 (두 dump 모두) | [FUN] §4, [CC] §8 |
| CarDS | Nmap sS | 공격만 있는 1패킷 flow 2,002개 | 2,002 → 2,002 | [CC] §7.1, §8 |
| CarDS | ReplaceRTP | benign과 섞인 flow 1개(333,294 pkt 중 malicious 21,568) | 21,594 → 31 | [CC] §7.1, §8 |

- 공통 양상: 공격이 새 flow를 만들면 앞부분 제한 안에 들어가고, 긴 정상 flow에 섞이면 거의 사라진다. CarDS connection flow의 앞 5 / 12 / 72 / 512패킷만 남기면 ReplaceRTP는 각각 0.04% / 0.08% / 0.15% / 0.15%가 남는다. [CC] §7
- 단계별 원인(TOW-IDS ③→④, default): flow 앞 12 burst를 넘어 버려진 패킷이 dump1 799,454개, dump2 504,707개다. [FUN] §3

**netFound IPv6 정보 손실 (CarDS)** [CC] §5
- ③ 필드 추출은 IPv6 주소를 앞 32비트만 남긴다. 그래서 (a)의 IPv6 주소 57개가 33개로 줄어든다.
- 그 결과 원본 실행 (a)에서 추출된 5,011개 flow 중 4,221개는 방향을 구분할 수 없다(TCP 3,974개, 308,729패킷).
- Tokenize까지 남은 malicious 2,737개도 모두 방향 정보를 잃는다(`dir_lost_malicious_tokenized`).
- ① 필터는 ICMPv6를 제거한다. (a)에서 4,101패킷이 제거되며 그중 malicious는 18개다.

**PcapSplitter 결함 (CarDS)** [CC] §1.3, §4.3
- 원인: PcapPlusPlus 24.09는 열린 flow 파일을 250개까지만 유지한다. 닫힌 flow에 반대 방향 패킷이 오면 파일을 다시 열지 못하고, 그 뒤 입력을 쓰지 않은 채 종료 코드 0으로 끝난다.
- 이 결함으로 잃는 malicious는 84.39%(131,670개)다. Nmap sA에서 99.61%, sF에서 87.13%가 사라진다.
- TOW-IDS는 dump당 flow 파일이 31개와 29개라 이 결함의 영향을 받지 않았다. [CC] §4.3

## 질문 2. 탐지 성능이 단순 지름길로 설명되는가

**TOW-IDS: netFound(frozen) vs 단일 통계량** (test pooled AUROC, C_D / C_R) [SC] §1, §2, §5, §6

| subflow 방식 | 점수 | overall | C_D | C_R |
|---|---|---|---|---|
| pktcap(원본 subflow) | netFound masked kNN k10 | 0.9928 | 0.9999 | 0.9912 |
| pktcap | 패킷 수(원값) | 0.9915 | 0.9989 | 0.9898 |
| pktcap | burst 수(원값) | 0.4997 | 0.4980 | 0.5000 |
| pktcap | dport 신규성 | 0.6098 | 0.9999 | 0.5224 |
| fixed12(패킷 수 고정) | netFound masked kNN k10 | 0.9936 | 0.9999 | 0.9887 |
| fixed12 | 패킷 수 | 0.5000 | 0.5000 | 0.5000 |
| fixed12 | burst 수(train 중앙값과의 거리) | 0.9944 | 0.9999 | 0.9901 |
| fixed12 | dport 신규성 | 0.7184 | 1.0000 | 0.4977 |

- pktcap에서 subflow 패킷 수 중앙값은 Normal 12, C_R 21, C_D 72다. fixed12에서 burst 수 중앙값은 Normal 12, C_R 7, C_D 2다. [SC] §5
- 패킷 수를 맞춘 비교(pktcap, overall)에서 netFound masked kNN은 pair_weighted 0.9755, macro 0.7642다. 같은 비교에서 패킷 수는 0.5000이다. C_D는 패킷 수가 Normal과 겹치는 subflow가 1/1,763개뿐이라 해석하지 않는다. [SC] §2

**CarDS: netFound(frozen) vs 단일 통계량 (C2)** (V2 분할 보정, subflow AUROC, 칸은 (a) / (b)) [CS] §1, §2

| subflow 방식 | 점수 | macro | Nmap sS | Nmap sA | Nmap sF | ReplaceRTP | RestAPI crash |
|---|---|---|---|---|---|---|---|
| pktcap(원본 subflow) | netFound masked kNN k10 | 0.9384 / 0.9067 | 0.9997 / 1.0000 | 0.9996 / 0.9993 | 0.9996 / 0.9997 | 0.6950 / 0.5427 | 0.9983 / 0.9918 |
| pktcap | 패킷 수(train 중앙값과의 거리) | 0.7507 / 0.8194 | 0.7206 / 0.8368 | 0.7205 / 0.8308 | 0.7199 / 0.8701 | 0.8893 / 0.7485 | 0.7031 / 0.8106 |
| pktcap | burst 수(train 중앙값과의 거리) | 0.8915 / 0.8891 | 0.9957 / 0.9994 | 0.9957 / 0.9942 | 0.9957 / 0.9732 | 0.4789 / 0.4868 | 0.9917 / 0.9919 |
| pktcap | dport 신규성 | 0.9594 / 0.9254 | 0.9935 / 0.9969 | 0.9935 / 0.9964 | 0.9935 / 0.9313 | 0.8226 / 0.7145 | 0.9936 / 0.9881 |
| pktcap | 메타데이터 9개 Mahalanobis | 0.9821 / 0.9866 | 0.9978 / 0.9989 | 0.9980 / 0.9986 | 0.9979 / 0.9873 | 0.9187 / 0.9502 | 0.9981 / 0.9979 |
| fixed12(패킷 수 고정) | netFound masked kNN k10 | 0.6887 / 0.7436 | — | — | — | 0.6887 / 0.7436 | — |
| fixed12 | 패킷 수 | 0.5000 / 0.5000 | — | — | — | 0.5000 / 0.5000 | — |
| fixed12 | bytes 합(train 중앙값과의 거리) | 0.8463 / 0.6509 | — | — | — | 0.8463 / 0.6509 | — |
| fixed12 | dport 신규성 | 0.6584 / 0.5798 | — | — | — | 0.6584 / 0.5798 | — |
| fixed12 | 메타데이터 9개 Mahalanobis | 0.8607 / 0.7907 | — | — | — | 0.8607 / 0.7907 | — |
| fixed1(1패킷 = 1 subflow) | netFound masked kNN k10 | 0.9302 / 0.9418 | 0.9999 / 1.0000 | 0.9997 / 0.9998 | 1.0000 / 1.0000 | 0.6514 / 0.7093 | 1.0000 / 0.9999 |
| fixed1 | 패킷 수·burst 수·duration | 0.5000 / 0.5000 | 0.5000 / 0.5000 | 0.5000 / 0.5000 | 0.5000 / 0.5000 | 0.5000 / 0.5000 | 0.5000 / 0.5000 |
| fixed1 | dport 신규성 | 0.9271 / 0.9047 | 0.9958 / 0.9965 | 0.9958 / 0.9961 | 0.9958 / 0.9687 | 0.6522 / 0.5703 | 0.9958 / 0.9921 |
| fixed1 | 메타데이터 9개 Mahalanobis | 0.5837 / 0.7414 | 0.5512 / 0.7916 | 0.5797 / 0.8516 | 0.5797 / 0.8463 | 0.7961 / 0.6168 | 0.4118 / 0.6008 |

- 입력은 'V2 분할 보정'이다. ②만 C1의 5-tuple 분할기로 바꿨으므로 원본 동작이 아니다. PcapSplitter를 쓴 원본 실행에서 pktcap netFound kNN의 macro는 0.9381 / 0.9062다. [CS] 설정, §10
- macro는 공격 5개 AUROC의 단순 평균이며 결과를 보기 전에 정했다. fixed12에는 12패킷 미만 flow가 들어가지 않으므로 Nmap과 RestAPI가 빠지고, macro는 ReplaceRTP 값 하나다. 그래서 방식끼리 macro를 직접 비교하지 않는다. [CS] §1
- RestAPI crash는 양성 subflow가 pktcap 2개, fixed1 5개뿐이라 해석하지 않는다. [CS] §2
- **Nmap은 1패킷 subflow다.** pktcap에서 1패킷 subflow 비율은 다음과 같다. [CS] §4
  - malicious: Nmap sS 100%, sA 99.69%, sF 82.86%
  - train benign: 0.10%
  - 그래서 단순 통계량도 Nmap에서 netFound와 같은 수준이다. (a) 기준으로 burst 수 거리는 0.9957, 메타데이터 9개 Mahalanobis는 0.9978–0.9980다. [CS] §2
- **fixed1에서도 netFound는 Nmap을 잡는다.** fixed1에서는 패킷 수·burst 수·duration이 모두 상수다(AUROC 0.5000). 그래도 netFound kNN의 Nmap AUROC는 (a) 0.9997–1.0000, (b) 0.9998–1.0000이다. 같은 조건에서 포트를 쓰는 dport 신규성은 (a) 0.9958, (b) 0.9687–0.9965다. 메타데이터 Mahalanobis는 (a) 0.5512–0.5797로 떨어진다. [CS] §2
  - 어느 헤더 필드가 이 결과에 기여했는지는 분석하지 않았다.
  - pktcap의 1패킷 subflow끼리만 비교하면((a), 음성 121개) netFound kNN은 sS 0.9008, sA 0.8430, sF 0.8595다. 같은 비교에서 dport 신규성은 0.9461–0.9463, `D_unpaired`는 0.9835다. [CS] §5
- **ReplaceRTP에서는 netFound가 약하고 view에 따라 결과가 크게 다르다.** [CS] §2, §9
  - netFound kNN, V2 / V1 순:
    - pktcap: (a) 0.6950 / 0.9848, (b) 0.5427 / 0.8891
    - fixed12: (a) 0.6887 / 0.6960, (b) 0.7436 / 0.7870
  - V2 pktcap에서는 단순 통계량이 netFound보다 높다. 패킷 수 원값은 0.8896 / 0.7487, 메타데이터 9개 Mahalanobis는 0.9187 / 0.9502다. [CS] §2
  - V2의 해당 connection flow에는 333,294패킷이 있다. 그중 malicious는 21,568개이고, 공격 장치가 중계하지 않은 짝 없는 Rx(인터페이스 8)가 28,822개다. V1에서는 이 Rx가 빠진다. [CS] §8
  - view에 따라 결과가 달라지는 원인은 분석하지 않았다. [PR] 미해결 사항
- **정상끼리 비교 진단** (test 공격 trace의 benign vs benign trace의 benign). malicious 라벨은 쓰지 않는다. 주 결과가 아니다. [CS] §7
  - netFound kNN: V2 pktcap 0.5731, V2 fixed12 0.6736, V2 fixed1 0.5097, V1 pktcap 0.5930, V1 fixed12 0.7001
  - 패킷 수·burst 수·duration·bytes·dport·메타데이터 점수 11개는 같은 5개 조건에서 0.4001–0.5681이다.
  - 즉 netFound는 공격 세션의 정상 트래픽을 더 이상하다고 본다. 그래서 (a)의 netFound 점수에는 세션 차이가 섞일 수 있다(특히 fixed12).
- **netFound 입력에는 IP 주소·MAC·포트가 없다.** [CS] 설정, §8
  - 직접 경로 시험(T1–T5)은 모두 통과했다. 예를 들어 주소와 포트를 바꿔도(T3) 모델 입력 열이 같고, MAC·VLAN을 바꿔도(T2) 추출 파일이 바이트 단위로 같다. comment 필드와 절대 시각도 들어가지 않는다(T1, T4).
  - 주소는 flow 분할과 방향 판정에만 간접적으로 쓰인다. 방향 토큰은 모든 subflow에서 한 값이다(`frac_all_same_direction` 1.0000).
  - 그래서 C3에서 Nmap을 잡은 R1 '처음 보는 주소' 신호를 netFound는 쓸 수 없다.

**CarDS: 세션 지름길 진단**
- C2 subflow에서 `D_unpaired`의 macro AUROC는 (a) / (b) 순으로 pktcap 0.9756 / 0.9943, fixed12 0.9733 / 0.9649, fixed1 0.9798 / 0.9921이다. [CS] §1
- 아래 C3 진단은 탐지 특징에서 뺀 열만으로 만든 점수의 AUROC다. 평가 교란을 확인하려는 것이고 주 결과가 아니다. 값은 (a) / (b) overall 순이다. [CB] §7
  - 짝 없음(`D_unpaired`): 0.9570 / 0.9607
  - Rx→Tx 지연(`D_rxtx_delay_recent`): 0.9201 / 0.8730
  - 캡처 날짜(`D_capture_day`): 0.8611 / 0.7694. 공격별 (b)는 모두 0.5000이다.
- 배경: malicious 50만 개는 전부 짝 없는 Tx이고, 공격 trace만 2025-09에 캡처되었다. [PR] C0 행
- (a)−(b) AUROC 차이가 0.05 이상이면 '세션 교란 의존 가능'으로 표시했다. 패킷 단위에서 표시된 칸은 다음과 같다. [CB] §3
  - R6 새 flow 속도: Nmap sS +0.409, sA +0.301
  - R7 RTP: +0.074
  - R8 RTP: +0.084
  - union_calibrated: sA +0.336, sF +0.117

## 질문 3. 학습 없는 단순 규칙으로 충분한가

- 표의 각 칸은 '규칙 AUROC (FNR / test FPR)' 형식이다.
- AUROC가 가장 높은 단일 규칙을 골랐다. 소수 넷째 자리까지 같으면 α 0.1% FNR, 그다음 FPR이 낮은 규칙을 골랐다.
- FNR과 FPR은 각 규칙을 val 정상으로 α 0.1%에 단독 보정한 값이다.

**TOW-IDS** (test, 두 dump 합산) [BL] §1, §3b

| 공격 | 패킷 | X-SPUR 창(최대 10패킷) | AERO 창(2048패킷) |
|---|---|---|---|
| C_D | R1 처음 보는 UDP 포트 1.0000 (0 / 0) | R1 1.0000 (0 / 0) | R1 1.0000 (0 / 0) |
| C_R | R7 스트림 속도 0.9157 (0.8514 / 0.0276) | R7 0.9780 (0.4852 / 0.0080) | R6 프로토콜 속도 0.9988 (0.0011 / 0.0231) |
| P_I | R3b gPTP seq 반복 1.0000 (0 / 0) | R3b 1.0000 (0 / 0) | R3b 1.0000 (0 / 0) |
| F_I | R4 AVTP PDU 반복 0.9987 (0.0025 / 0) | R4 0.9988 (0.0024 / 0) | R4 0.9989 (0.0023 / 0) |
| M_F | R2 처음 보는 주소 1.0000 (0 / 0) | R2 1.0000 (0 / 0) | R2 1.0000 (0 / 0) |

- 동률이라 고르지 않은 규칙은 다음과 같다. [BL] §1
  - X-SPUR 창: C_D의 R7, P_I의 R3a·R7, M_F의 R6(모두 1.0000)
  - AERO 창: C_D의 R7, P_I의 R3a(모두 1.0000)
- **C_R은 창 단위 결과를 주 근거로 본다.** 패킷 하나만으로는 속도 이상을 드러내기 어렵다. 패킷 단위 값은 참고로만 쓴다.
  - AERO 창에서 R6은 AUROC 0.9988, FNR 0.0011, test FPR 0.0231이다. [BL] §1, §3b
  - X-SPUR 창에서 AUROC 최고는 R7(0.9780)이지만 FNR이 0.4852다. R6은 AUROC 0.9189, FNR 0.0026, test FPR 0.0890이다. [BL] §1, §3b
  - AERO 창은 stride 1로 겹친다. 그래서 val 정상 창도 서로 독립이 아니다(val 구간 dump1 11.1초, dump2 11.9초). [BL] §6
- 패킷 단위 R6의 test FPR 15.78%는 대부분 공격 기간 근처에서 나온다. 공격에서 1초 넘게 떨어진 정상만 보면 0.03%다(테스트 라벨을 쓴 진단). [BL] §6
- 합집합(union_each_alpha, α 0.1%)의 FNR과 test FPR은 다음과 같다. [BL] §4
  - 패킷: C_R 0.0295, F_I 0.0025, 나머지 공격 0, test FPR 0.1587
  - X-SPUR 창: C_R 0.0026, F_I 0.0024, test FPR 0.0902
  - AERO 창: C_R 0.0011, F_I 0.0023, test FPR 0.0335
- X-SPUR 보고값은 F_I FNR 0.1577, FPR 0.0081이다. 단위가 달라 직접 비교할 수 없으므로 참고만 한다. [BL] §3b

**CarDS** (V2, (a) `eval_a_xspur`, FPR은 (a) benign) [CB] §2, §4. C3에서는 AERO 창 평가를 하지 않았다.

| 공격 | 패킷 | X-SPUR 창(최대 10패킷) | AERO 창 |
|---|---|---|---|
| Nmap sS | R1 처음 보는 주소 0.9997 (0 / 0.0003) | R1 0.9998 (0 / 0.0003) | 평가 없음 |
| Nmap sA | R1 0.9999 (0 / 0.0003) | R1 0.9999 (0 / 0.0003) | 평가 없음 |
| Nmap sF | R4 TCP 플래그 1.0000 (0 / 0) | R4 1.0000 (0 / 0) | 평가 없음 |
| ReplaceRTP | R9 RTP 연속성 0.9968 (0.0029 / 0.0096) | R9 0.9988 (0.0005 / 0.0221) | 평가 없음 |
| RestAPI crash | R1 0.9999 (0 / 0.0003) | R1 0.9999 (0 / 0.0003) | 평가 없음 |

- 같은 규칙의 (b) AUROC는 다음과 같다. [CB] §2
  - 패킷: sS 0.9999, sA 0.9990, sF 1.0000, ReplaceRTP 0.9903, RestAPI 1.0000
  - X-SPUR 창: sS 1.0000, sA 0.9991, sF 1.0000, ReplaceRTP 0.9952, RestAPI 1.0000
- RestAPI crash는 양성이 적다. 패킷 단위 5개, X-SPUR 창 2개다. [CB] §2
- R10 헤더 지문은 AUROC가 약 0.50이라 쓸모가 없다. [CB] §2
- 합집합(union_calibrated, 패킷)의 (a) AUROC는 0.9285다. α 0.1% FNR은 공격 5개 값의 범위로 0 ~ 0.0003이다. 그러나 test benign FPR이 0.5051로 R8에 끌려간다(한계 참고). [CB] §2, §4
- X-SPUR 보고값은 CarDS AUC 0.9923, AERO 재구현은 0.6239다. trace 목록과 단위가 달라 직접 비교할 수 없다. [CB] §12

## 한계

- **R8 시나리오 문제(CarDS)**: R8은 val FPR 0.1%로 맞췄지만 결과가 크게 벗어난다. [CB] §13
  - test benign FPR은 50.4%, 다른 세션 trace FPR은 최대 95.9%다.
  - 원인은 val 2개 trace(저속 주행, 시동 꺼짐)에 후진 주행과 카메라 트래픽이 없는 것이다.
  - 합집합 FPR이 약 47 ~ 51%인 것도 이 때문이다. 이 범위는 패킷 단위 α 0.1%에서 union_calibrated와 union_each_alpha의 (a)·(b)·test benign FPR 6개 값(0.4699–0.5103)을 묶은 것이다. [CB] §4
  - 민감도 분석(P1+, val 구성 변경)은 하지 않았다.
- **C2 임베딩 검증 기준 완화(CarDS fixed1)**: fixed1은 같은 모델 입력을 한 번만 임베딩한다. 행 7,816,767개를 고유 입력 2,325,279개로 줄였다. [CS] §14
  - 이 중복 제거를 검사하는 cos 기준을 0.99999로 정했지만 결과(최솟값 0.999976)가 미달했다. 결과를 본 뒤 기준을 0.9999로 완화했다. [PR] 주요 결정, `repro/c2_cards_shortcut/04_embed.py` 주석
  - 근거 1: 표본 4,096행의 모델 입력 열이 대응하는 고유 행과 정확히 같다(불일치 0). [CS] §14
  - 근거 2: 같은 행을 batch 구성(padding 길이)만 바꿔 다시 임베딩해도 cos가 최솟값 0.999976, 중앙값 0.999994로 같다. masked pooling은 정확한 연산에서는 batch와 무관하다. 그래서 이 차이를 bf16 padding 잡음으로 판단했다. [CS] §14, [PR] 주요 결정
  - TOW-IDS 2단계 재현 검사는 0.99999 기준을 그대로 썼고 통과했다(cos 최솟값 1.000000). [CS] §14
- **R9**: 결과를 본 뒤 한 번 고쳤다. 원인은 dev trace로만 확인했다. val에 RTP가 없어 threshold를 보정할 수 없었다. [CB] §1, §13
- **(b) 평가의 음성**: 공격 trace 안의 benign이라 공격의 영향을 받는다. (a)−(b) 차이는 세션 교란의 상한 신호로만 읽어야 한다. [CB] §13
- **근사 처리** [FM] 범위와 방법, [CC] §6, §10, [PR] 미해결 사항
  - 1c는 다른 FM의 분할기를 PcapSplitter로 대체했다. C1은 Python 5-tuple 분할기를 썼다.
  - ET-BERT는 tshark·SplitCap 없이 규칙으로 재현했고, flowcontainer의 IPv6 지원은 가정했다.
  - '분할 보정', 'IPv6 처리 가정 상한', 'augment' 행은 원본 동작이 아니다.
- **확인하지 못한 것** [PR], [CC] §10, [FUN] 서두
  - PcapSplitter 결함은 바이너리 실측과 합성 재현으로만 확인했다. 소스나 최신 버전에서는 확인하지 않았다.
  - `tow_test_larger` 설정(64/8)은 출력에서 추정했다. 실행 명령 기록이 없다.
  - X-SPUR의 trace 목록과 짧은 flow 처리 방식은 공개되지 않았다.
  - AERO 논문 본문에 길이 기반 판별이 있는지 확인하지 못했다.
