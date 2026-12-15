# METHOD_CHECKS — 논문 3~4장 방법 기술 확인 (코드·결과 파일 기준)

- 작성: 2026-10-21, HEAD `4846dcc`.
- A절(확인)은 코드와 결과 파일을 읽기만 했다. B절(누출 검증)의 새 수치는 `repro/x1_leakage_checks/`를 실행해 `results/x1_leakage_checks/`에 쓴 것이다.
- 확인하지 못한 항목은 **미검증**으로 표시한다.
- A절 수치는 기존 결과 파일에서 읽었다. A2의 단계별 차이는 표의 두 열을 뺀 값이다.
- 줄 번호는 이 커밋 기준이다.

# A. 확인 (읽기만)

## A1. masked pooling: 평균하는 위치와 CLS 포함 여부

**평균하는 코드**
- 2단계: `repro/02_shortcut/03_embed.py:64-65`
  - `mk = attention_mask.float().unsqueeze(-1)`
  - `e = (h.float() * mk).sum(1) / mk.sum(1).clamp(min=1)`
  - `h`는 `model.base_transformer(...).last_hidden_state`(L56-60)이고 모양은 (배치, 최대 burst 수 × 배치 최대 burst 길이, 512)다. 평균은 이 축(dim 1) 전체에서 마스크가 1인 위치만 대상으로 한다.
- C2: `repro/c2_cards_shortcut/04_embed.py:68-69`. 식이 2단계와 같다.
  - 2단계 구동 코드를 복사했다(docstring L3-6).
  - 2단계 `emb_masked` 앞 4,096행을 cos 최솟값 1.000000으로 재현했다(`results/c2_cards_shortcut/04_embedding_checks.csv` 첫 행).
- 비교: `original`은 `torch.mean(h, dim=1)`이다. padding 위치까지 평균한다.
  - 2단계: `03_embed.py:61-62`
  - 원본 추론 코드: `src/netFoundInference.py:66`

**CLS 위치는 포함된다(burst마다 1개).**
- 토크나이저 `src/modules/netFoundTokenizer.py`
  - L199-201: `input_ids`는 burst마다 앞에 `bos_token_id = 65537`(CLS, L22)을 붙인다.
  - L156-170: `attention_mask`도 같은 방식으로 만든다.
    - 패킷 토큰 위치는 1이다(`convert_to_attn`, L89-91).
    - burst 앞 위치에는 `ATTN_PRESENCE_TOKEN = 1`(L27)을 붙인다(L165, `prepend_to_list` L74-80).
    - 따라서 **CLS 위치의 attention_mask는 1이다.**
  - 자르기(`truncate_flow` L67-72)는 CLS를 붙인 뒤에 한다. 상한은 burst 12개, burst 길이 `6 × 12 + 1 = 73`이다(`src/modules/netFoundConfigBase.py:104-109`. small은 `netFoundNoPayloadConfig`를 상속하므로 `strip_payload = True`).
- collator `src/modules/netFoundDataCollator.py`
  - L172: 배치 최대 burst 길이를 `max(burst 크기) + 1`(CLS)로 정한다.
  - L195: 모든 필드를 `pad_token_id = 0`으로 채운다(`_pad_batch_field_and_flatten` L11-).
  - 따라서 padding 위치와 없는 burst의 위치는 mask가 0이다.
- CLS 위치의 은닉 상태: `src/modules/netFoundLayers.py:156-172`
  - 층마다 burst 대표 위치 `outputs[:, ::batch_max_burst_length]`(= CLS 위치)를 flow encoder에 넣는다.
  - 그 출력으로 같은 위치를 바꾼다(L172 `outputs[:, ::batch_max_burst_length] = flow_outputs[0]`).
  - 그래서 masked 평균에 들어가는 CLS 벡터는 flow 수준 문맥을 담은 burst 대표 벡터다.
- 논문에 쓸 정의: masked pooling = (패킷 헤더 토큰 위치 + burst마다 CLS 1개)의 마지막 층 은닉 상태를 산술 평균한 것이다. padding은 제외한다.
  - CLS의 비중은 burst당 1/(패킷 수 × 패킷당 토큰 수 + 1)이다.
  - 패킷당 토큰 수는 strip_payload 후 TCP 12, UDP 6, ICMP 7이다(`netFoundTokenizer.py:13-17`).
  - 예: 1패킷 UDP burst에서는 7개 위치 중 1개가 CLS다.

---

## A2. subflow 커버리지: 버려지는 패킷

### 코드상 탈락 경로
- **pktcap** (`pre_process_src/Tokenize_subflow_meta_pktcap.py`, 수정 없이 실행)
  - 12-burst 창(stride 12, L69-73)이 **72패킷을 넘으면** 시간순 72패킷 묶음으로 자르고 6패킷마다 pseudo-burst를 만든다(L80-120). 이 경우 탈락은 없다.
  - **72패킷 이하이면** `groupby("burstID").head(BURST_SIZE_LIMIT = 6)`(L123-131, 상수 L33)를 적용한다. burst마다 7번째 이후 패킷이 버려진다.
  - 그 밖의 탈락 경로는 파일 단위 예외(L230, 출력 후 파일 전체 skip)와 IP가 3개 이상인 flow(L376-382 → 예외)다. 두 실행 모두 이 오류는 0건이다.
    - 2단계: `results/02_shortcut/01_build_log.json`의 `pktcap_stdout_errors: []`
    - C2: `results/c2_cards_shortcut/02_tokenizer_log.json`의 `stdout_error_lines` 84행이 모두 0
- **fixed12** (2단계 `repro/02_shortcut/01_build_subflows.py:74-83`, C2 `repro/c2_cards_shortcut/02_build_subflows.py:115-118`)
  - flow를 시간순으로 12개씩 자르고 마지막 12개 미만 나머지를 버린다.
  - 12패킷 미만 flow는 전체가 나머지가 된다.
  - 6패킷을 넘는 burst는 나눠서 12개를 모두 남긴다.

### TOW-IDS (`results/02_shortcut/02_packet_coverage.csv`)
- 기준은 netFound `1_filter` 통과 패킷이다(train·val·test·boundary·excluded 합산, split별 분리는 파일에 없다).
- 1b에서 filter = split = extract임을 확인했다(`results/01b_netfound_funnel/FUNNEL.md:17-30, 38-79`). 토크나이저 오류도 0이다. 따라서 `dropped`는 pktcap에서는 **burst당 앞 6패킷 제한분**, fixed12에서는 **12개 미만 나머지분**이다.

| 클래스 | 1_filter 통과 (dump1 / dump2) | pktcap: burst당 6 제한으로 탈락 (dump1 / dump2 / 합) | fixed12: 나머지로 탈락 (dump1 / dump2 / 합) |
|---|---|---|---|
| Normal | 690,215 / 470,574 | 53 / 327 / **380** | 170 / 165 / **335** |
| C_D | 85,466 / 41,203 | 0 / 0 / **0** | 2 / 7 / **9** |
| C_R | 29,847 / 29,847 | 21 / 104 / **125** | 0 / 0 / **0** |
| P_I, F_I, M_F | 0 / 0 | 해당 없음 | 해당 없음 |

**다른 이유: `1_filter`.**
- P_I·F_I·M_F는 `1_filter`에서 100% 제거된다. 그래서 subflow 단계까지 오지 않는다.
- test split 기준 수치(`FUNNEL.md:17-29`):

| 클래스 | dump1 원본 → 필터 후 | dump2 원본 → 필터 후 |
|---|---|---|
| P_I | 63,890 → 0 | 24,405 → 0 |
| F_I | 35,112 → 0 | 16,962 → 0 |
| M_F | 33,765 → 0 | 16,809 → 0 |
| Normal | 819,936 → 591,807 | 496,369 → 352,721 |

- 공격별(Normal 외)로는 C_D와 C_R만 subflow에 들어간다.

### CarDS V2 분할 보정(주) (`results/c2_cards_shortcut/CARDS_SHORTCUT.md:644-656`, 원자료 `03_coverage.csv`)
- 단계: `0 input(view)` → `1_filter`·② 분할 → `3 extract` → subflow
- 모든 그룹에서 split = extract이다(추출 손실 0).
- **fixed1은 extract의 모든 패킷을 덮는다(손실 0).** fixed1·pktcap·fixed12는 같은 `bursts_of`(`02_build_subflows.py:69-80, 181-198`)를 거친다. 따라서 extract → pktcap 차이는 전부 **burst당 6 제한분**이다.
- 값은 malicious / benign 패킷 수다.

| 그룹 | input | ① 1_filter·분할에서 탈락 (input − split) | ② pktcap: burst당 6 제한 (extract − pktcap) | ③ fixed12: 나머지 (extract − fixed12) |
|---|---|---|---|---|
| test Nmap sS | 2,006 / 436,943 | 4 / 32,818 | **0** / 3,778 | **2,002** / 1,057 |
| test Nmap sA | 130,686 / 239,123 | 21 / 16,169 | **0** / 2,681 | **130,665** / 2,118 |
| test Nmap sF | 1,709 / 27,670 | 0 / 1,850 | **0** / 255 | **1,709** / 2,000 |
| test ReplaceRTP | 21,621 / 435,988 | 27 / 9,098 | **0** / 692 | **2** / 798 |
| test RestAPI crash | 5 / 124,855 | 0 / 9,449 | **0** / 1,046 | **5** / 1,442 |
| test benign trace(5) | 0 / 834,131 | 0 / 34,848 | 0 / 5,792 | 0 / 4,619 |
| train benign trace(10) | 0 / 3,776,769 | 0 / 284,362 | 0 / 25,708 | 0 / 9,947 |
| val benign trace(2) | 0 / 413,249 | 0 / 33,530 | 0 / 2,442 | 0 / 1,503 |
| attack_extra Nmap sS | 201,546 / 816,684 | 20 / 58,518 | 0 / 5,121 | 201,526 / 4,830 |
| attack_extra Nmap sA | 132,390 / 308,843 | 23 / 20,793 | 0 / 2,715 | 132,367 / 2,546 |
| attack_extra ReplaceRTP | 10,963 / 412,492 | 48 / 9,328 | 0 / 523 | 6 / 745 |

- pktcap의 burst당 6 제한으로 버려진 malicious는 **모든 공격에서 0**이다. 버려진 것은 benign뿐이다.
- 열 ①은 V2 분할 보정에서 `1_filter` 제거분이다. 분할기는 기록을 모두 쓴다(`01_flow_checks` "flow files map 1:1 to filtered records" 28/28).
  - C1이 따로 센 것은 ICMPv6뿐이다. malicious 기준으로 Nmap sS 4, sA 3, ReplaceRTP 11이다(`results/c1_cards_coverage/CARDS_COVERAGE.md:256-260`).
  - 나머지(sA 18, ReplaceRTP 16, benign 대부분)의 세부 원인은 결과 파일에 나뉘어 있지 않다.
- **V2 원본 실행(PcapSplitter, 보조)**: 열 ①에 PcapSplitter가 쓰지 않은 패킷이 더해진다(`CARDS_SHORTCUT.md:676-688`).
  - malicious 탈락: test Nmap sA 130,202, sF 1,489, sS 4, ReplaceRTP 27. attack_extra sS 194,055, sA 131,320.
  - pktcap burst당 6 제한분(benign만): test sA 871, sF 124, sS 3,778, ReplaceRTP 692, RestAPI 1,046, test benign 5,792, train 25,266, val 2,442.
- 보고서 문구 주의: `CARDS_SHORTCUT.md:13`의 "pktcap … flow 전체를 덮는다"는 정확하지 않다. benign 패킷은 위 열 ②만큼 빠진다. 72패킷 초과 창만 전부 덮는다.

---

## A3. CarDS V2 병합 규칙 (C0)

코드는 `repro/c0_cards_dataset/02_packets.py`와 `cards_common.py`다.

- **짝 키**: `(link, 전파 방향, h_frame)`(`02_packets.py:101-104`)
  - `link`: 인터페이스 번호다. 공격 trace의 분할 인터페이스는 `{8:2, 11:5, 12:6}`로 같은 링크로 묶는다(`cards_common.py:35-37`, `link_of` L43-44).
  - 전파 방향: comment `Propagation`에서 `" ("` 앞부분이다(예: `ECU --> GWE`).
  - `h_frame`: 캡처된 프레임 바이트 전체의 **blake2b 64비트 해시**다(`h64` L39-40, L72).
  - 즉 "바이트 일치"는 바이트를 직접 비교하는 것이 아니라 64비트 해시가 같은지로 판정한다. 충돌 검사는 따로 없다. 다만 쌍 안의 라벨 불일치가 0건이다(아래).
- **시간 조건**: `ts_Tx − ts_Rx ≤ PAIR_WIN_NS = 10 ms`(`cards_common.py:31-33`, `pair` L53-54)
  - 시각은 보정 전 `ts_ns_raw`를 쓴다(L93, L106, `CARDS_DATASET.md:149`).
  - 하한 조건은 없다. 파일 순서상 Rx가 Tx보다 앞이어야 대기열에 들어간다.
  - Tx 시각이 Rx보다 이르면 `negative_delay_pairs`로 센다. 실제로는 0건이다.
- **여러 후보가 있을 때: FIFO.**
  - 파일 순서로 훑으면서 Rx는 키별 대기열에 넣는다(L48-52).
  - Tx가 오면 같은 키 대기열 앞에서 10 ms보다 오래된 Rx를 버린다(L53-54). 그다음 **가장 오래된(먼저 기록된) Rx 하나**와 짝짓는다(L55-60).
  - 짝은 1:1이다. 한 번 짝지어진 Rx는 대기열에서 빠진다.
- **짝 없는 기록**: 버리지 않는다.
  - `frame_id = obs_idx`(자기 자신)가 되어 V2에 그대로 1행으로 남는다(L116-117).
  - 짝 없는 Rx는 자기 Rx 시각을, 짝 없는 Tx는 자기 Tx 시각을 갖는다.
  - malicious는 모두 짝 없는 Tx다(`CARDS_DATASET.md:80`).
- **병합 시각**: 쌍은 **Tx 관측 1행**으로 남는다. `frame_id`가 Rx를 짝 Tx의 `obs_idx`로 보내고, `v2 = frame_id == obs_idx`라서 Rx 행이 빠진다(L116-117).
  - V2 pcap에는 대표 행의 `ts_ns`(DoIP 이상 시각은 파일 순서상 앞 패킷 시각으로 보정한 값, L93-99)와 원래 프레임 바이트를 파일 순서대로 쓴다(`repro/c1_cards_coverage/01_write_inputs.py:53-59, 69`).
- **결과**(`results/c0_cards_dataset/CARDS_DATASET.md:63-68`)
  - 쌍 23,219,131개
  - 창을 50 ms로 넓혀도 같다(진단용 `PAIR_WIN_DIAG_NS`, L107).
  - 쌍 안 라벨 불일치 0건, Tx가 Rx보다 앞선 쌍 0건

---

## A4. 평가 집합 (a)·(b)의 음성 정의 (C2·C3 코드)

**집합 플래그는 trace 단위다.** `repro/c0_cards_dataset/splits.py`
- L55: `eval_a_xspur = test & (benign trace | 공격 trace)`
- L56: `eval_b_session = test & 공격 trace`
- `eval_masks`(L64-74)는 trace의 모든 패킷에 같은 값을 준다.

**C2 (subflow 단위)**
- 라벨: `n_mal > 0`(subflow에 malicious 패킷이 1개라도 있으면 양성, `03_label.py:123`). `attack` = 그 trace의 공격(L126). 플래그는 패킷 값의 최댓값이다(L113-114).
- 과제 정의(`05_score.py:130-138`)
  - (a) 공격 a: `eval_a & (~label | attack == a)`
    - 음성 = **10개 trace의 benign subflow 전체**다. 공격 5개 trace 안의 benign subflow도 포함된다.
    - 양성 = 공격 a trace의 malicious subflow다.
  - (b) 공격 a: `eval_b & attack == a`. 그 공격 trace 안의 benign과 malicious subflow만 쓴다.
- threshold 표의 `fpr_a_benign`도 같은 음성 집합이다(L198-200).
- 수치 확인(V2 분할 보정, pktcap, `05_metrics.csv`)
  - (a)의 음성은 공격마다 58,221개로 같다.
  - (b)의 음성은 sS 15,189 + sA 8,057 + sF 1,136 + ReplaceRTP 7,542 + RestAPI 4,280 = 36,204개다.
  - 따라서 (a)의 음성 58,221 = **공격 trace 안의 benign 36,204** + benign trace 22,017이다.
- 주의: malicious가 섞인 subflow 안의 benign 패킷은 음성에 들어가지 않는다(그 subflow가 양성이 되기 때문).

**C3 (패킷·X-SPUR 창 단위)** `repro/c3_cards_baselines/03_evaluate.py`
- 단위 라벨
  - 패킷: `bk_malicious`(L43-44)
  - 창: 창 안 malicious가 1개라도 있으면 양성(`any`, L68-71)
- 과제(L86-88)는 C2와 같다. (a) 공격 t = `A & (~lab | typ == t)`, (b) = `B & typ == t`.
- FPR(L108-109)
  - `a_fpr` = `A & ~lab`이다. 공격 trace의 benign을 포함한다.
  - `test_benign_trace_fpr` = `A & ~B`이다. benign trace만 본다.
- 수치 확인(V2 패킷, R1, `03_metrics.csv`)
  - (a)의 음성 2,098,710 = test benign trace 834,131 + 공격 trace 안 benign 1,264,579((b) pooled 음성)이다. 정확히 일치한다.
- 보고서 문구도 같다: "음성은 10개 trace의 benign 전체"(`CARDS_BASELINES.md:14`, `CARDS_SHORTCUT.md:20`).

**답: (a)의 음성에는 공격 녹화 안의 정상 subflow(C2)·정상 패킷과 창(C3)이 포함된다.**

---

## A5. 결과를 본 뒤 바꾼 결정

출처: `PROGRESS.md`, 각 보고서, `results/PAPER_SUMMARY.md`, 커밋 메시지.

### A5-a. 탐지·평가 결과를 본 뒤 바꾼 것 (기록으로 확인됨)

| # | 단계 | 변경 | 계기 | 근거 |
|---|---|---|---|---|
| a1 | C3 | **R9 RTP 연속성 재정의**: SSRC는 trace 안 첫 SSRC와 비교, timestamp는 역행만, RTCP 제외. 첫 정의는 `R9orig`로 보고만 하고 합집합에서 뺐다 | 첫 실행에서 test benign과 다른 세션 trace에서 크게 반응했다. 원인 확인은 dev trace(curated train CAN 분류)로만 했다 | `CARDS_BASELINES.md:36-52`, `02b_dev_rtp_check.csv`, PROGRESS 주요 결정, 커밋 b5efc56 |
| a2 | 3, C3 | **X-SPUR 창 정의**: 정확히 10패킷 → 최대 10패킷(10 미만 flow는 그 길이의 창 1개). 이전 정의는 `xspur_flow_10pkt_window_exact`로 모든 표에 남겼다 | 이전 정의에서는 M_F(0/50,574)와 Nmap sS·sF·RestAPI malicious가 평가에서 빠졌다. 근거로 X-SPUR §III-A를 다시 읽었다 | `BASELINES.md:12, 373-395`, `CARDS_BASELINES.md:13, 344-363`, 커밋 0af674b |
| a3 | C2 | **fixed1 중복 제거 검증 기준 완화**: cos ≥ 0.99999 → 0.9999 | 결과 최솟값이 0.999976으로 미달했다. 같은 행을 padding만 바꿔 다시 임베딩해도 같은 값이 나와 bf16 padding 잡음으로 판단했다 | `04_embed.py:211-217`, `04_embedding_checks.csv`, PROGRESS, `PAPER_SUMMARY.md:199-206` |
| a4 | 3 | **±1 s 분석을 진단으로 재분류**: `test_fpr_far`(공격 패킷에서 1초 넘게 떨어진 정상만의 FPR)를 "테스트 라벨을 이용한 진단용 분석, 주 결과 아님"으로 표시했다. 같은 커밋에서 규칙 단독 보정 표(3b)도 추가했다 | 결과 해석(R6·R7 경보가 공격 근처 정상에서 나옴)을 정리하는 과정에서 test 라벨 사용을 명시했다 | `BASELINES.md:96, 394`, 커밋 e2e1bea |
| a5 | 2b | **TOW-IDS netFound 점수의 val α 임계값 평가 추가**. α·임계값 함수는 CarDS와 같은 사전 정의 값이고, 모델·분할·k·평가 집합은 그대로다 | 2단계 결과(AUROC만 있음)를 본 뒤 논문 작성을 위해 추가했다 | C절, `results/02b_tow_threshold/THRESHOLD.md` |
| a6 | C2b | **fixed1 허용오차 원인 실험 추가**(결과·기준은 바꾸지 않음) | a3의 완화 근거를 보강하려고 추가했다 | D절, `results/c2b_fixed1_tolerance/TOLERANCE.md` |

- a2의 날짜: PROGRESS에는 처음에 "2026-10-16 수정"으로 적혀 있었으나 실제 커밋(0af674b) 날짜인 2026-10-20으로 고쳤다.

### A5-b. 결과를 본 뒤 하지 않기로 한 것

| # | 단계 | 내용 | 근거 |
|---|---|---|---|
| b1 | C3 | R8 test benign FPR 약 50%(val 구성 문제)를 확인한 뒤, 민감도 분석(P1+, val 구성 변경)은 하지 않고 기록만 했다 | PROGRESS 미해결, `CARDS_BASELINES.md:461` |
| b2 | C2 | ReplaceRTP의 V2와 V1 차이(0.695 vs 0.985)의 원인 분석은 하지 않았다 | PROGRESS C2 한계 |
| b3 | C2 | `eval_other_fp`(CAN 분류 18 trace)를 평가하지 않았다. PROGRESS 주요 결정에는 보조 평가로 쓴다고 되어 있다. 결정 시점 기록은 없다 | PROGRESS C2 한계 |
| b4 | C2 | 커밋 후 `run_all.sh` 재실행을 하지 않았다(3–4시간). 개발 실행과 최종 전체 실행을 비교하는 것으로 대신했다. CLAUDE.md의 재현성 규칙에서 벗어난 예외다 | PROGRESS 재현성 |

### A5-c. 앞 단계 결과(커버리지·데이터·예전 산출물)를 보고 정한 설계 (탐지 결과 이전)

| # | 단계 | 내용 | 근거 |
|---|---|---|---|
| c1 | 2 | masked pooling을 주 결과로 했다. 예전 산출물 감사(E7)에서 original pooling이 배치에 따라 달라진다는 것을 확인했기 때문이다 | `PROJECT_AUDIT.md:117`, `SHORTCUT.md:14`, PROGRESS |
| c2 | C2 | 주 입력을 "V2 분할 보정"(②만 5-tuple 분할기)으로 했다. C1에서 PcapSplitter 결함이 Nmap sA·sF malicious를 대부분 지운 것을 확인했기 때문이다 | `CARDS_SHORTCUT.md:9`, PROGRESS |
| c3 | C2 | subflow 행 대조 키에 `start_burst`·`start_time`을 추가했다. pktcap `subflow_index`가 겹치는 것(533행)을 발견했기 때문이다(구현 수정) | PROGRESS C2 한계, `02_build_subflows.py:84-86` |
| c4 | C0 | DoIP 이상 timestamp를 앞 패킷 시각으로 보정했다. Rx만 쓰는 view는 제외했다(malicious가 0이 됨). 둘 다 데이터 확인 결과에 따른 것이다 | `CARDS_DATASET.md:145-150`, PROGRESS |

### A5-d. 결과 전에 정했다고 기록된 것 (대조용)

- kNN k = 10 고정(2단계, C2)
- C2 주 요약 = 공격별 AUROC의 macro(`CARDS_SHORTCUT.md:21`)
- (a)−(b) ≥ 0.05 표시 기준(`CARDS_BASELINES.md:128`)
- threshold는 val Normal(benign)로만 정함
- CarDS val 2개는 sha256 순으로 선택

### A5-e. 확인할 수 없는 것

- C2 보고서의 일부 분석은 한 커밋(bbc6d15)에 함께 들어갔다. 결과 전에 계획한 것인지는 기록이 없다.
  - 5절 "1·2패킷 subflow 안의 AUROC"
  - 7절 "정상끼리 비교" 진단
  - 9절 V2_noimp
- 커밋 4846dcc는 Nmap 1패킷 비율을 공격별 값으로 바꾼 보고 문구 수정이다. 결정 변경은 아니다.

---

# B. 데이터 누출 검증

- 실행: `bash repro/x1_leakage_checks/run_all.sh`(CPU, 약 95초, 종료 코드 0).
- 재현성: 두 번 실행해 CSV 15개와 `manifest.json`의 sha256이 같았다.
- 출력: `results/x1_leakage_checks/`. 아래에서 `[X1] 파일명`으로 인용한다.
- 자체 검사(`01_preboundary_checks.csv`, 10/10 통과): 아래 B1 수치를 내기 위해 다시 만든 subflow가 2단계 행과 패킷 집합·split까지 모두 같다.

| dump | pktcap 행 | fixed12 행 | 불일치 |
|---|---|---|---|
| dump1 | 57,830 | 67,113 | 0 |
| dump2 | 39,186 | 45,121 | 0 |

## B1. 실제 실행 순서와, 분할 전에 계산되어 경계를 넘을 수 있는 값

### TOW-IDS (2단계, `repro/02_shortcut/run_all.sh`)

| 순서 | 처리 | 범위 | 근거 |
|---|---|---|---|
| 1 | 원본 pcap → netFound `1_filter` | pcap 전체(패킷 단위, 상태 없음) | 1단계 출력, `01_build_subflows.py:9` |
| 2 | `2_pcap_splitting.sh`(PcapSplitter)로 flow 분할 | **pcap 전체, 분할 전** | `01_build_subflows.py:149` |
| 3 | `3_extract_fields.sh` | flow 파일 단위 | `01_build_subflows.py:150` |
| 4 | subflow 생성: pktcap 토크나이저 / fixed12 | **flow 전체, 분할 전** | `01_build_subflows.py:161`, `:74-123` |
| 5 | 라벨과 split 부여: 패킷이 모두 한 split에 있으면 그 split, 아니면 `boundary` | subflow 단위, 여기서 처음 분할 | `02_map_label.py:62-90`(split L87) |
| 6 | frozen netFound 임베딩. 학습 없음, 라벨 사용 없음 | 모든 행 | `03_embed.py:93-104` |
| 7 | kNN: 기억 집합 = `split == train & label == Normal`, 평가 = `split == test` | | `04_score.py:159` |

**분할 전에 계산되는 값** (`[X1] 01_tow_preboundary.py` docstring에 코드 위치 정리)

| 값 | 무엇으로 정해지나 | pktcap | fixed12 |
|---|---|---|---|
| flow 소속 | 5-tuple, pcap 전체 | 해당 | 해당 |
| 방향 부호 | flow 첫 패킷의 출발지 주소가 forward(`Tokenize_subflow_meta_pktcap.py:376-396`; 주소가 `INTERNAL_IPS`에 없음을 확인, 60/60 flow) | 해당 | 해당(전체 flow의 방향을 그대로 씀) |
| subflow 경계 정렬 | flow 첫 burst부터 12 burst씩(pktcap L69), flow 첫 패킷부터 12패킷씩(fixed12 `01_build_subflows.py:83`) | 해당 | 해당 |
| burst IAT | **같은 방향의 직전 burst** 첫 패킷까지의 시간(L431-458). subflow 밖 패킷을 참조할 수 있음 | 해당 | 없음(chunk 안에서 다시 계산, `01_build_subflows.py:85-101`) |
| burst 구분(10 ms 간격) | 이웃 패킷 | burst는 창 안에 통째로 들어감. 걸치면 `boundary` | chunk 안에서 다시 계산 |
| flow_duration·패킷 필드 | 창·chunk 안 패킷만 | 없음 | 없음 |

- 방향 부호와 경계 정렬은 flow의 첫 패킷(아래 "기준 패킷")과 그 이후 모든 이전 패킷에 의존한다. 기준 패킷이 다른 split에 있으면 경계를 넘는 것으로 셌다.

**경계를 넘는 subflow 수** (`[X1] 01_preboundary_values.csv`, dump1+dump2 합산)

| method | subflow split | 클래스 | subflow | 기준 패킷이 다른 split | └ excluded(처음 5 s 등) | └ **train** | IAT가 다른 split 참조 | └ **train** | └ val | └ excluded |
|---|---|---|---|---|---|---|---|---|---|---|
| pktcap | train (기억 집합) | Normal | 13,657 | 13,657 | 13,657 | — | 1 | — | 0 | 1 |
| pktcap | val | Normal | 2,326 | 2,326 | 2,326 | 0 | 1 | 1 | — | 0 |
| pktcap | test | Normal | 69,424 | 69,422 | 69,416 | **6** | 5 | **0** | 3 | 2 |
| pktcap | test | C_D | 1,763 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| pktcap | test | C_R | 7,866 | 7,866 | 7,866 | 0 | 0 | 0 | 0 | 0 |
| fixed12 | train (기억 집합) | Normal | 13,753 | 13,753 | 13,753 | — | 해당 없음 | | | |
| fixed12 | val | Normal | 2,354 | 2,354 | 2,354 | 0 | 해당 없음 | | | |
| fixed12 | test | Normal | 70,177 | 70,177 | 70,170 | **7** | 해당 없음 | | | |
| fixed12 | test | C_D | 10,555 | 0 | 0 | 0 | 해당 없음 | | | |
| fixed12 | test | C_R | 13,460 | 13,460 | 13,460 | 0 | 해당 없음 | | | |

- **학습↔시험 경계를 넘는 subflow**
  - test subflow 중 기준 패킷(방향·정렬)이 train에 있는 것: pktcap 6개, fixed12 7개. 모두 Normal이다(pktcap dump1 4·dump2 2, fixed12 dump1 4·dump2 3).
  - test subflow 중 IAT가 train 패킷을 참조하는 것: 0개.
  - 기억 집합(train) subflow가 test 패킷을 참조하는 것: 0개. 참조는 시간상 앞쪽만 가리키므로 구조적으로도 0이다.
- 대부분의 기준 패킷은 `excluded`(캡처 처음 5 s)에 있다. TOW-IDS는 flow가 dump당 31·29개뿐이고 캡처 시작부터 끝까지 이어진다.
- pktcap에서 IAT가 subflow 밖을 참조하는 subflow는 기억 집합 13,657개 전부, test Normal 69,422개, C_R 7,866개, C_D 1,750개다. 대부분 같은 split 안의 패킷을 참조한다.
- 이 값들은 라벨을 쓰지 않는다. 학습되는 모델도 없다(frozen + kNN). 따라서 라벨 누출 경로는 아니다. 기여하는 정보는 방향 부호와 경계 위치, 그리고 IAT 1개다.

### CarDS (C0 → C1 → C2·C3)

| 순서 | 처리 | 범위 | 근거 |
|---|---|---|---|
| 1 | zip의 pcapng 파싱, Rx/Tx 짝짓기, V2 행 선택 | **trace 단위** | `c0_cards_dataset/02_packets.py:64-117` |
| 2 | 분할: P1 역할을 trace에 부여(val은 sha256 순) | trace 단위 | `c0_cards_dataset/splits.py:35-61` |
| 3 | V2 pcap 쓰기 | trace 단위 | `c1_cards_coverage/01_write_inputs.py:53-69` |
| 4 | `1_filter`, flow 분할(5-tuple, 분할 보정), extract | trace(stem) 단위 | `c2_cards_shortcut/01_build_flows.py:47, 55` |
| 5 | subflow 생성(pktcap / fixed12 / fixed1) | flow 단위 | `02_build_subflows.py:181-198` |
| 6 | 라벨(`n_mal > 0`), 역할 = trace의 역할 | | `03_label.py:123-126` |
| 7 | frozen 임베딩 | 모든 행 | `04_embed.py` |
| 8 | 기억 집합 = `role == train` 행, 질의 = 나머지, 임계값 = `role == val` | | `05_score.py:227-228, 238-239` |
| C3 | 규칙의 집합·통계는 P1 train trace에서만 배우고, 임계값은 val benign에서 정함 | | `c3_cards_baselines/02_scores.py:301-314`, `03_evaluate.py:81` |

- 분할 단위가 trace이고 1–6단계가 모두 trace 안에서 일어난다. 그래서 **경계를 넘는 subflow는 구조상 0개**다.
- 실제 확인
  - C2 표에서 stem마다 역할이 하나이고 trace 역할과 같다(`[X1] 03_c2_roles.csv`, 3개 method × 28 stem).
  - train이 아닌 trace에서 나온 기억 집합 행은 0개다.

## B2. 같은 원본 패킷이 train/val/test에 중복되는가

**TOW-IDS** (`[X1] 02_split_overlap.csv`)
- dump × method 4조합 모두에서 train∩val, train∩test, val∩test, 기억 집합∩test의 공유 패킷이 **0**이다.
- 한 패킷은 subflow 하나에만 들어간다(2단계 `02_mapping_checks.csv`).

**CarDS**
- 패킷(관측)은 trace 하나에만 속하고 분할은 trace 단위다.
- 서로 다른 trace 사이의 중복은 B4에서 확인한다(같은 프레임+시각 0).

**TOW-IDS dump1↔dump2 (사실 기록)** (`[X1] 02_dump_ranges.csv`, `02_dump_frames.csv`, `02_dump_cr.csv`)

캡처 시간은 겹치지 않는다.

| dump | 캡처 시간(UTC) |
|---|---|
| dump1 | 2020-09-12 09:51:04 – 10:00:17 |
| dump2 | 2020-09-12 10:02:59 – 10:09:36 |

프레임 바이트가 상대 dump에도 있는 패킷 수:

| 클래스 | dump1 → dump2 | dump2 → dump1 |
|---|---|---|
| Normal | 3,334 / 954,912 | 2,415 / 660,777 |
| C_D | 0 | 0 |
| C_R | 0 | 0 |
| M_F | 0 | 0 |
| P_I | 64,635 / 64,635 (고유 프레임 1개) | 26,013 / 26,013 |
| F_I | 35,112 / 35,112 (고유 프레임 66개) | 16,962 / 16,962 |

- 바이트와 상대 시각이 모두 같은 패킷은 모든 클래스에서 0이다. 바이트와 절대 시각이 같은 패킷도 0이다.
- **C_R**
  - 두 dump 모두 정확히 29,847패킷이다.
  - 구간(상대 시각): dump1 170.4–214.1 s, dump2 154.5–200.0 s
  - 고유 프레임 29,828 / 29,840개 중 공유 0개. 같은 순번에 같은 프레임 0개. 같은 순번에 같은 간격 30 / 29,846개
  - 즉 같은 패킷 수를 가진 서로 다른 녹화다. 수가 같은 이유는 확인하지 않았다(**미검증**, 공격 도구가 고정 개수를 보냈을 가능성).
- **누출 판단과의 관계**: 이번 실험은 학습(기억 집합, 규칙 학습)에 정상만 쓴다. dump 사이의 공격 패킷 관계(C_R, P_I·F_I의 같은 바이트)는 누출 여부 판단에 영향이 없다. P_I·F_I·M_F는 netFound 입력에 도달하지도 않는다(A2).
- Normal의 같은 바이트(약 0.35%)는 시각이 모두 달라 같은 패킷의 중복이 아니다. 주기 메시지의 같은 내용으로 보이지만 내용은 확인하지 않았다(**미검증**).

## B3. TOW-IDS 분할 경계를 가로지르는 subflow

(`[X1] 02_boundary_sameflow.csv`, 2단계 `04_boundary_by_class.csv`와 같은 값)

| method | dump | boundary subflow (모두 Normal) | excluded | 사용처 |
|---|---|---|---|---|
| pktcap | dump1 / dump2 | 103 / 104 | 1,038 / 735 | 기억 집합·평가 어디에도 안 씀(`04_score.py:4-5, 159`) |
| fixed12 | dump1 / dump2 | 99 / 103 | 1,018 / 715 | 같음 |

- 경계를 걸친 subflow는 버리므로 패킷 공유는 없다(B2).
- **같은 flow에서 나온 기억 집합과 test subflow**(패킷은 다름)
  - test Normal subflow 중 기억 집합 subflow를 낸 flow에서 나온 것: pktcap 44,608 / 44,614(dump1), 24,808 / 24,810(dump2). fixed12도 거의 전부다.
  - C_R test subflow는 전부(3,889, 3,977 / 6,709, 6,751) 기억 집합을 낸 flow(26개)에서 나온다. C_R은 정상 UDP flow 안에 주입된다.
  - C_D는 0개다(별도 flow 1개).
  - 원인은 TOW-IDS의 flow가 캡처 전체에 걸친 소수(dump당 29–31개)라는 데 있다. 패킷은 겹치지 않는다.
  - **netFound 입력에 주소·포트 값이 들어가지 않는다(TOW-IDS에서도 확인, 2b단계 `results/02b_tow_threshold/01_input_checks.csv`, 8/8 통과).**
    - 방법: C2 T3과 같다. 2단계 추출 파일의 IPv4 주소 필드를 `^ 0x01010101`, TCP/UDP 포트를 `^ 0x5A5A`로 바꾼 사본을 만들었다(일대일 변환, 파일 이름은 그대로). 이 사본을 수정하지 않은 pktcap tokenizer와 2단계 fixed12 생성기에 넣어, 모델 입력 열과 start/end time을 행마다 비교했다(`repro/02b_tow_threshold/01_input_checks.py`).
    - 결과: 불일치 0행
      - pktcap: dump1 57,830행, dump2 39,186행
      - fixed12: dump1 67,113행, dump2 45,121행
      - 기준 실행(원본 파일로 tokenizer를 다시 돌린 결과)은 2단계 `combined.arrow`와 같다.
    - internalIPs 소속: 레코드 805,528개(dump1, 고유 주소 7개)와 541,624개(dump2, 4개)에서 변환 전 내부 주소가 0개, 변환 후 소속이 바뀐 주소도 0개다. 따라서 방향 판정 규칙(내부 주소가 없으면 첫 패킷 출발지)이 시험 중 그대로 유지된다.
    - 남는 경로: 주소의 같음·다름은 방향 판정과 flow 분할(5-tuple)에 쓰인다. 같은 flow 안의 subflow는 같은 방향 기준을 공유한다(B1).

## B4. CarDS: 서로 다른 녹화 파일이 같은 캡처를 담고 있는가

(`[X1] 03_summary.csv`, `03_trace_files.csv`, `03_time_overlap.csv`, `03_frame_time_dups.csv`, `03_bytes_sharing_top.csv`)

| 검사 | P1 22개 + eval_attack_extra 6개 (28) | 전체 76개 |
|---|---|---|
| pcapng sha256(zip 멤버 스트리밍) | 28개 모두 다름 | 76개 모두 다름 |
| 로컬 추출 pcapng와 sha256 대조 | 28/28 일치 | (CAN 분류 48개는 로컬 추출본 없음) |
| 캡처 시간 구간(보정 행 제외 `ts_ns_raw` 최소–최대) 겹치는 쌍 | 0 / 378 | 0 / 2,850 |
| 같은 (프레임 해시, `ts_ns_raw`)가 두 trace 이상에 나옴 | 0 | 0(보정 DoIP 행 포함) |
| 고유 프레임 바이트 공유율 최댓값(작은 쪽 기준) | 0.179 | 0.179 |
| └ 역할이 다른 쌍의 최댓값 | 0.043 | 0.115(test RestAPI ↔ 쓰지 않는 CAN 분류 trace) |
| 공유율 ≥ 0.5인 쌍 | 0 | 0 |

- 공유율 0.179 쌍은 train benign 두 개다(BusSilenceWakeUp ↔ IgnitionOff_FailedUpdate).
- 공유율 상위 20쌍에서 공유 프레임의 시각 차이가 최빈값과 같은 비율은 최대 0.0047이다. 같은 캡처를 시간만 옮긴 복사라면 1에 가까워야 한다.
- 결론: 같은 캡처를 담은 파일은 찾지 못했다. 프레임 바이트 공유는 가명 처리된 같은 장치의 반복 메시지로 보인다(**미검증**).

## B5. 기억 집합과 설정 선택

**기억 집합에 val·test가 들어가지 않는다.**
- TOW-IDS: `split == train & Normal`(`04_score.py:159`). 패킷 수준에서도 test와 공유 0(B2).
- CarDS C2: `role == train`(`05_score.py:227`). 비 train trace 행 0(B4·`03_c2_roles.csv`).
- C3: P1 train trace만으로 학습한다(`02_scores.py:301-314`).

**임계값 외의 설정을 고를 때 val·test 라벨(또는 test 결과)을 본 경우**

| 설정 | 무엇을 봤나 | 근거 |
|---|---|---|
| **C2 주 입력 = V2 분할 보정** | C1 커버리지 결과다. PcapSplitter가 쓰지 않은 패킷이 test 공격 trace의 malicious 131,670개(Nmap sA·sF 대부분)였다. **정상 패킷에서도 결함이 일어났다**(아래 표). test malicious 라벨을 본 선택이다 | `CARDS_SHORTCUT.md:9`, `[X1] 04_splitter_loss.csv` |
| X-SPUR 창 정의 수정(3단계·C3) | test malicious가 창에 들어가지 않는 것을 확인한 뒤 원 논문 §III-A 정의로 고쳤다. 이전 정의도 함께 보고한다 | A5 a2 |
| C3 R9 재정의 | test benign·다른 세션 trace의 오탐을 본 뒤 고쳤다. 원인 확인은 dev trace로만 했다 | A5 a1 |
| fixed1 검증 기준 완화 | 라벨과 무관하다(임베딩 수치 검사) | A5 a3 |
| kNN k, pooling, CarDS val 선택, macro 요약, (a)−(b) 기준 | 결과 전에 정했고 라벨을 쓰지 않았다 | A5 d |

PcapSplitter 결함의 P1 역할별 손실 (`[X1] 04_splitter_loss.csv` = C2 `03_coverage.csv`에서 원본 실행 − 분할 보정. 1단계 출력은 두 실행에서 바이트 동일):

| 그룹 | trace | 정상 입력 | PcapSplitter가 쓰지 않은 정상 패킷 | malicious 손실 |
|---|---|---|---|---|
| train benign | 10 | 3,776,769 | **76,842 (2.03%)** | — |
| val benign | 2 | 413,249 | **0** | — |
| test benign | 5 | 834,131 | **0** | — |
| test 공격 trace | 5 | 1,264,579 | **202,310 (16.0%)** | 131,670 / 156,027 |
| attack_extra | 6 | 1,538,019 | 529,883 (34.5%) | 325,332 / 344,899 |

- C1 보고서의 `split_not_written`과 같은 값이다: train 76,842, (a) 333,980 = 202,310 + 131,670, extra 855,215(`CARDS_COVERAGE.md:253-257`).
- 원본 실행을 주 입력으로 썼다면 기억 집합(train benign)에서도 정상 패킷 76,842개가 빠졌을 것이다.

---

# C. TOW-IDS netFound 임계값 평가 (사후 추가 분석)

상세: `results/02b_tow_threshold/THRESHOLD.md`. 코드: `repro/02b_tow_threshold/`(GPU 1개, 약 6분). 두 번 실행해 출력과 manifest가 같았다.

- **결과 확인 후 추가한 분석이다.** 2단계에는 netFound 점수에 대한 val α 임계값 결과가 없었다(`04_metrics.csv`에는 AUROC·AUPRC만 있음, `04_score.py`에 threshold 계산 없음).
- α는 CarDS와 같은 사전 정의 값 (0.1%, 1%)이다(`c2_common.py:49`).
- 임계값 함수는 C2가 쓰는 `c3_cards_baselines/03_evaluate.py:32-35`다. 점수가 임계값보다 크면 경보다.
- 둘 다 소스 파일에서 AST로 읽었다(`02_thresholds.py`).
- 입력은 2단계 masked 임베딩과 `subflows.parquet`이다. 새 임베딩은 만들지 않았다. 기억 집합은 train Normal, k = 10이다(`04_score.py:27-38, 159`).
- 재현 검사: 다시 계산한 test 점수의 AUROC가 2단계 `04_metrics.csv`와 18칸 모두 같다(최대 차이 1.1e-16, `02_auroc_check.csv`).

| method | α | val Normal n | 임계값 = val 상위 몇 번째 | val FPR | test Normal FPR | C_D TPR / FNR | C_R TPR / FNR | P_I·F_I·M_F |
|---|---|---|---|---|---|---|---|---|
| pktcap | 0.1% | 2,326 | 3 | 0.09% | 0.26% (69,424) | 100% / 0% (1,763) | 30.2% / 69.8% (7,866) | 입력 미도달, 제외 |
| pktcap | 1% | 2,326 | 24 | 0.99% | 2.53% | 100% / 0% | 95.8% / 4.2% | 입력 미도달, 제외 |
| fixed12 | 0.1% | 2,354 | 3 | 0.08% | 0.36% (70,177) | 100% / 0% (10,555) | 24.8% / 75.2% (13,460) | 입력 미도달, 제외 |
| fixed12 | 1% | 2,354 | 24 | 0.93% | 3.03% | 100% / 0% | 93.8% / 6.2% | 입력 미도달, 제외 |

(`results/02b_tow_threshold/02_thresholds.csv`, test는 dump1+dump2 합산 subflow 단위, 괄호는 표본 수. dump별 값은 THRESHOLD.md 3절)

- α 0.1%의 임계값은 val 표본 약 2,300개 중 3번째 값 하나로 정해진다.
  - pktcap에서는 바로 위 val 값(0.003258)이 임계값(0.001689)의 약 2배다. 이 값에 민감하다.
- test Normal FPR은 두 α 모두 목표의 약 2.5–3.6배다. val과 test는 시간 구간이 다르다. 원인은 분석하지 않았다(**미검증**).
- C_D는 두 α 모두 100% 탐지한다.
- C_R은 α 0.1%에서 25–30%, α 1%에서 94–96%를 탐지한다.
- P_I·F_I·M_F는 `1_filter`에서 제거되어 netFound 입력에 도달하지 않는다. 그래서 FNR에서 뺐고 표에 그렇게 표시했다. 이 FNR을 TOW-IDS 전체 공격의 FNR로 읽으면 안 된다.

# D. fixed1 허용오차 원인 (C2 보조)

상세: `results/c2b_fixed1_tolerance/TOLERANCE.md`. 코드: `repro/c2b_fixed1_tolerance/`(GPU 1개, 약 3분). 두 번 실행해 출력이 같았다.

- C2와 같은 표본 4,096행을 썼다(UDP 3,460, TCP 636).
- 같은 행에 대해 배치 크기와 padding 폭을 하나씩 바꿔 bf16과 fp32로 임베딩했다.

| 바꾼 것 | bf16 cos 최솟값 | fp32 cos 최솟값 |
|---|---|---|
| 없음(반복) | 1.000000(완전히 같음) | 1.000000(완전히 같음) |
| 배치 크기만(폭 그대로) | 0.999989 | 1 − 1.8e-7 |
| padding 폭 7 → 13(UDP 3,460행) | **0.999976** | 1 − 1.8e-7 |
| C2 잡음 기준 재현(배치 256, 표본 순서 vs 프로토콜별) | **0.999976**(C2와 같음) | 1 − 1.8e-7 |
| 같은 배치에서 bf16 vs fp32 | 0.999958 | — |

- **결론**: C2의 0.999976 차이는 padding 폭(그리고 배치 크기)이 바뀌어 연산 모양이 달라질 때 **bf16에서만** 드러나는 차이다.
  - fp32에서는 같은 변화가 float32 반올림 수준(1 − cos ≤ 1.8e-7, 최대 절대 차이 ≤ 5e-6)이다.
  - 따라서 padding이 계산 값을 바꾸는 것(마스크 누출)은 아니다.
  - 이 차이는 bf16과 fp32 자체의 차이(0.999958)보다 작다.
- 기준 완화(A5 a3)의 근거 'bf16 padding 잡음'을 이 실험이 뒷받침한다. GPU 커널 수준의 원인은 **미검증**이다.
- C2 주 결과는 바꾸지 않았다.

# E. 정오표

- 작성: 2026-10-23, HEAD `0593f97`. 코드를 읽기만 했고 실행하지 않았다. 줄 번호는 이 커밋 기준이다.

## E1. CarDS 보고서의 netFound 입력 토큰 설명 (payload)

- **오류**: `results/c2_cards_shortcut/CARDS_SHORTCUT.md:23`의 "토큰은 … payload 앞 12 B"는 모델 입력 기준으로 틀렸다. 이 문장은 `repro/c2_cards_shortcut/07_report.py:78`이 쓴다.
  - arrow `burst_tokens` 기준으로는 맞다. 추출 단계가 payload 앞 12 B를 기록하고(`3_field_extraction.cpp:351-359`), pktcap tokenizer가 패킷마다 6토큰으로 붙인다(`DefaultConfigNoTCPOptions.json:8`, `Tokenize_subflow_meta_pktcap.py:170, 175`). fixed12·fixed1도 같다.
- **모델 입력에서는 payload 토큰이 제거된다.**
  - 임베딩 스크립트는 `CONFIG_SIZES["small"]()`를 쓴다(`repro/02_shortcut/03_embed.py:35`, `repro/c2_cards_shortcut/04_embed.py:41`).
  - `CONFIG_SIZES["small"]`은 `netFoundSmall`이고, `netFoundNoPayloadConfig`를 상속한다(`src/netFoundConfigs.py:5-7, 18-19`).
  - `netFoundNoPayloadConfig`는 `strip_payload=True`, `max_burst_length = 6*12+1 = 73`이다(`src/modules/netFoundConfigBase.py:99-111`).
  - tokenizer는 `strip_payload`이면 `_strip_payload`를 호출한다(`src/modules/netFoundTokenizer.py:177-178`). `_strip_payload`는 패킷마다 `header_length + 6`토큰 중 header만 남긴다(`netFoundTokenizer.py:118-138`; header 길이 TCP 12, UDP 6, ICMP 7, `PAYLOAD_LENGTH = 6`은 `:13-18`).
- **체크포인트 설정도 같다**: `checkpoints/netFound-small/config.json`의 `"strip_payload": true`(147행), `"max_burst_length": 73`(90행).
- **바른 기술**: netFound 모델 입력 토큰은 IP hl·tos·tl·flags·ttl, TCP flags·wsize·seq·ack·urp, UDP len, ICMP type·code뿐이다. payload는 추출되지만 모델 입력 전에 제거된다.
- **영향**: 수치 결과에는 영향이 없다. 실행 코드는 처음부터 `strip_payload=True`로 임베딩했고, 틀린 것은 보고서 문장뿐이다.
- **조치**: 보고서 본문은 다음 C2 전체 재실행 때 `07_report.py:78`을 고쳐 갱신한다. 그 전까지는 이 절이 우선한다.
