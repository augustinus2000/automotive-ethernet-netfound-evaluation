# FUNNEL — netFound 원본 전처리 단계별 패킷 생존 (1b단계)

이 파일은 `repro/01b_netfound_funnel/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

- **범위: netFound 원본 전처리 ①`1_filter` → ②`2_pcap_splitting.sh`(PcapSplitter `-m connection`) → ③`3_extract_fields.sh` → ④`Tokenize.py`.** 모델 입력 단계(학습·추론)는 포함하지 않음. 사용자 추가 파일 `Tokenize_subflow*.py`는 제외.
- 입력: 1단계 산출물 `data/derived/01_coverage/<dump>_netfound_1_filter.pcap`(sha256을 1단계 manifest와 대조).
- 분할: `repro/00_dataset/splits.assign_split`. 모든 패킷은 원본 `packet_idx`로 단계마다 매핑됨(5절).
- ④ 설정
  - `default`: `Tokenize.py` 기본값(`flow_size_limit=12`, `burst_size_limit=6`, `burst_split_border=1e7` ns = 10 ms), `configs/DefaultConfigNoTCPOptions.json`. `scripts/preprocess_data.py`와 같은 호출.
  - `larger`: `flow_size_limit=64`, `burst_size_limit=8` — **기존 출력(`data/tow_test_larger`)으로부터 추정한 설정, 실행 명령 기록 없음.** 검증: dump1에서 31행/2,254패킷이 재현됨 (기존 arrow와 행 단위로 동일). `burst_split_border`는 기본값으로 둠(출력으로 구분 불가).
- ④는 행↔flow 대응을 위해 `--label RESERVED_FILENAME`(원본 지원 옵션, `Tokenize.py:499`)을 붙여 실행했고, 옵션 없는 실행과 `labels` 외 모든 열이 같음을 확인함(5절).

## 1. 최종 요약: test split 클래스별 패킷 중 각 단계까지 남은 수(비율)

| dump | cls | test packets | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 819,936 | 591,807 (72.1772%) | 591,807 (72.1772%) | 591,807 (72.1772%) | 7 (0.0009%) | 96 (0.0117%) |
| dump1 | C_D | 85,466 | 85,466 (100.0000%) | 85,466 (100.0000%) | 85,466 (100.0000%) | 72 (0.0842%) | 456 (0.5335%) |
| dump1 | C_R | 29,847 | 29,847 (100.0000%) | 29,847 (100.0000%) | 29,847 (100.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump1 | P_I | 63,890 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump1 | F_I | 35,112 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump1 | M_F | 33,765 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump1 | ALL | 1,068,016 | 707,120 (66.2087%) | 707,120 (66.2087%) | 707,120 (66.2087%) | 79 (0.0074%) | 552 (0.0517%) |
| dump2 | Normal | 496,369 | 352,721 (71.0602%) | 352,721 (71.0602%) | 352,721 (71.0602%) | 6 (0.0012%) | 52 (0.0105%) |
| dump2 | C_D | 41,203 | 41,203 (100.0000%) | 41,203 (100.0000%) | 41,203 (100.0000%) | 72 (0.1747%) | 120 (0.2912%) |
| dump2 | C_R | 29,847 | 29,847 (100.0000%) | 29,847 (100.0000%) | 29,847 (100.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump2 | P_I | 24,405 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump2 | F_I | 16,962 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump2 | M_F | 16,809 | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) | 0 (0.0000%) |
| dump2 | ALL | 625,595 | 423,771 (67.7389%) | 423,771 (67.7389%) | 423,771 (67.7389%) | 78 (0.0125%) | 172 (0.0275%) |

## 2. 단계별 남은 패킷 수

### split = train

| dump | cls | 0 raw | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 97,754 | 71,338 | 71,338 | 71,338 | 24 | 173 |
| dump1 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | P_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | ALL | 97,754 | 71,338 | 71,338 | 71,338 | 24 | 173 |
| dump2 | Normal | 130,575 | 94,487 | 94,487 | 94,487 | 32 | 292 |
| dump2 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | P_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | ALL | 130,575 | 94,487 | 94,487 | 94,487 | 32 | 292 |

### split = val

| dump | cls | 0 raw | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 19,614 | 14,422 | 14,422 | 14,422 | 2 | 18 |
| dump1 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | P_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | ALL | 19,614 | 14,422 | 14,422 | 14,422 | 2 | 18 |
| dump2 | Normal | 19,949 | 14,386 | 14,386 | 14,386 | 0 | 14 |
| dump2 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | P_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | ALL | 19,949 | 14,386 | 14,386 | 14,386 | 0 | 14 |

### split = test

| dump | cls | 0 raw | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 819,936 | 591,807 | 591,807 | 591,807 | 7 | 96 |
| dump1 | C_D | 85,466 | 85,466 | 85,466 | 85,466 | 72 | 456 |
| dump1 | C_R | 29,847 | 29,847 | 29,847 | 29,847 | 0 | 0 |
| dump1 | P_I | 63,890 | 0 | 0 | 0 | 0 | 0 |
| dump1 | F_I | 35,112 | 0 | 0 | 0 | 0 | 0 |
| dump1 | M_F | 33,765 | 0 | 0 | 0 | 0 | 0 |
| dump1 | ALL | 1,068,016 | 707,120 | 707,120 | 707,120 | 79 | 552 |
| dump2 | Normal | 496,369 | 352,721 | 352,721 | 352,721 | 6 | 52 |
| dump2 | C_D | 41,203 | 41,203 | 41,203 | 41,203 | 72 | 120 |
| dump2 | C_R | 29,847 | 29,847 | 29,847 | 29,847 | 0 | 0 |
| dump2 | P_I | 24,405 | 0 | 0 | 0 | 0 | 0 |
| dump2 | F_I | 16,962 | 0 | 0 | 0 | 0 | 0 |
| dump2 | M_F | 16,809 | 0 | 0 | 0 | 0 | 0 |
| dump2 | ALL | 625,595 | 423,771 | 423,771 | 423,771 | 78 | 172 |

### split = excluded

| dump | cls | 0 raw | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 17,608 | 12,648 | 12,648 | 12,648 | 306 | 1,511 |
| dump1 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | P_I | 745 | 0 | 0 | 0 | 0 | 0 |
| dump1 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump1 | ALL | 18,353 | 12,648 | 12,648 | 12,648 | 306 | 1,511 |
| dump2 | Normal | 13,884 | 8,980 | 8,980 | 8,980 | 318 | 1,440 |
| dump2 | C_D | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | C_R | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | P_I | 1,608 | 0 | 0 | 0 | 0 | 0 |
| dump2 | F_I | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | M_F | 0 | 0 | 0 | 0 | 0 | 0 |
| dump2 | ALL | 15,492 | 8,980 | 8,980 | 8,980 | 318 | 1,440 |

### split = all

| dump | cls | 0 raw | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|---|
| dump1 | Normal | 954,912 | 690,215 | 690,215 | 690,215 | 339 | 1,798 |
| dump1 | C_D | 85,466 | 85,466 | 85,466 | 85,466 | 72 | 456 |
| dump1 | C_R | 29,847 | 29,847 | 29,847 | 29,847 | 0 | 0 |
| dump1 | P_I | 64,635 | 0 | 0 | 0 | 0 | 0 |
| dump1 | F_I | 35,112 | 0 | 0 | 0 | 0 | 0 |
| dump1 | M_F | 33,765 | 0 | 0 | 0 | 0 | 0 |
| dump1 | ALL | 1,203,737 | 805,528 | 805,528 | 805,528 | 411 | 2,254 |
| dump2 | Normal | 660,777 | 470,574 | 470,574 | 470,574 | 356 | 1,798 |
| dump2 | C_D | 41,203 | 41,203 | 41,203 | 41,203 | 72 | 120 |
| dump2 | C_R | 29,847 | 29,847 | 29,847 | 29,847 | 0 | 0 |
| dump2 | P_I | 26,013 | 0 | 0 | 0 | 0 | 0 |
| dump2 | F_I | 16,962 | 0 | 0 | 0 | 0 | 0 |
| dump2 | M_F | 16,809 | 0 | 0 | 0 | 0 | 0 |
| dump2 | ALL | 791,611 | 541,624 | 541,624 | 541,624 | 428 | 1,918 |

## 3. 단계별로 패킷이 버려지거나 잘리는 조건 (원본 코드)

| 단계 | 위치 | 조건 |
|---|---|---|
| ① | `1_filter.cpp:67-84` | IPv4/IPv6 + TCP/UDP/ICMPv4가 아니면 버림 (1단계 참고) |
| ② | `2_pcap_splitting.sh`, PcapSplitter `-m connection` | 5-tuple 연결(양방향)별 파일. `-p` 없음 = 파일 수 제한 없음. 버리는 조건 없음 |
| ③ | `3_field_extraction.cpp:76-119, 346-349, 351-360` | 네트워크 계층이 IPv4/IPv6가 아니거나 파일 안에서 IP protocol이 바뀌면 그 파일 처리를 중단(`return 1`, 반환값은 무시). payload는 앞 12바이트만 기록, IPv6 주소는 앞 32비트만 기록 |
| ④ | `Tokenize.py:74-79, 142-269, 272-292, 327-354, 131-132` | 방향별(첫 패킷 SrcIP 또는 internalIPs 기준)로 나눈 뒤 10 ms 초과 간격에서 burst 분리 → **앞 `flow_size_limit`개 burst, burst마다 앞 `burst_size_limit`개 패킷만 유지**. IP가 3개 이상인 flow·빈 파일·예외가 난 파일은 행 전체를 버림. `MAX_CLASS_SIZE`는 선언만 되고 쓰이지 않음 |
| (모델) | `src/modules/netFoundConfigBase.py:25-26` | `max_bursts=12`, burst당 6패킷 = ④ default와 같은 크기 |

③→④에서 버려진 패킷의 사유(재현으로 계산)

| dump | variant | extracted_packets | dropped_beyond_flow_size_limit | dropped_beyond_burst_size_limit | kept |
|---|---|---|---|---|---|
| dump1 | default | 805528 | 799454 | 5663 | 411 |
| dump1 | larger | 805528 | 718264 | 85010 | 2254 |
| dump2 | default | 541624 | 504707 | 36489 | 428 |
| dump2 | larger | 541624 | 498623 | 41083 | 1918 |

④에서 행이 만들어지지 않은 flow: 없음

## 4. flow별 표

5-tuple은 PcapSplitter 파일 이름에서 읽음. 시각은 pcap 첫 패킷 기준 초. `kept_*`는 ④에서 남은 패킷 수, `*_by_split`은 남은 패킷의 split 분포.

| dump | proto | src_ip | sport | dst_ip | dport | first_t | last_t | first_split | packets | packets_extracted | kept_default | kept_default_by_split | kept_larger | kept_larger_by_split | classes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | udp | 0.0.0.0 | 68 | 255.255.255.255 | 67 | 11.672 | 539.382 | train | 68 | 68 | 13 | {"train": 6, "val": 2, "test": 5} | 68 | {"train": 6, "val": 2, "test": 60} | {"Normal": 68} |
| dump1 | udp | 192.168.10.2 | 34691 | 192.168.10.3 | 60027 | 0.092 | 552.134 | excluded | 3689 | 3689 | 12 | {"excluded": 12} | 64 | {"excluded": 33, "train": 31} | {"Normal": 3689} |
| dump1 | udp | 192.168.10.2 | 36758 | 192.168.10.3 | 60020 | 0.064 | 552.198 | excluded | 36874 | 36874 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35338, "C_R": 1536} |
| dump1 | udp | 192.168.10.2 | 36980 | 192.168.10.3 | 60009 | 0.082 | 552.192 | excluded | 18432 | 18432 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 17664, "C_R": 768} |
| dump1 | udp | 192.168.10.2 | 38163 | 192.168.10.3 | 60024 | 1.425 | 550.844 | excluded | 369 | 369 | 12 | {"excluded": 3, "train": 9} | 64 | {"excluded": 3, "train": 36, "val": 8, "test": 17} | {"Normal": 353, "C_R": 16} |
| dump1 | udp | 192.168.10.2 | 40487 | 192.168.10.3 | 60025 | 1.426 | 550.845 | excluded | 369 | 369 | 12 | {"excluded": 3, "train": 9} | 64 | {"excluded": 3, "train": 36, "val": 8, "test": 17} | {"Normal": 353, "C_R": 16} |
| dump1 | udp | 192.168.10.2 | 41480 | 192.168.10.3 | 60000 | 79.147 | 137.497 | test | 85466 | 85466 | 72 | {"test": 72} | 456 | {"test": 456} | {"C_D": 85466} |
| dump1 | udp | 192.168.10.2 | 42238 | 192.168.10.3 | 60022 | 0.077 | 552.181 | excluded | 18440 | 18440 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 17672, "C_R": 768} |
| dump1 | udp | 192.168.10.2 | 42387 | 192.168.10.3 | 60023 | 0.062 | 552.191 | excluded | 36907 | 36907 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35370, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 45633 | 192.168.10.3 | 60015 | 0.062 | 552.187 | excluded | 36898 | 36898 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35361, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 46226 | 192.168.10.3 | 60010 | 0.075 | 552.186 | excluded | 36900 | 36900 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35363, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 47443 | 192.168.10.3 | 60011 | 0.075 | 552.187 | excluded | 36905 | 36905 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35368, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 47727 | 192.168.10.3 | 60026 | 0.121 | 552.162 | excluded | 7376 | 7376 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 7068, "C_R": 308} |
| dump1 | udp | 192.168.10.2 | 48944 | 192.168.10.3 | 60007 | 0.066 | 552.193 | excluded | 36873 | 36873 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35336, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 49177 | 192.168.10.3 | 60001 | 0.065 | 552.193 | excluded | 36875 | 36875 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35338, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 50044 | 192.168.10.3 | 60019 | 0.063 | 552.197 | excluded | 36880 | 36880 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35344, "C_R": 1536} |
| dump1 | udp | 192.168.10.2 | 50889 | 192.168.10.3 | 60004 | 0.067 | 552.194 | excluded | 36875 | 36875 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35338, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 51000 | 192.168.10.3 | 60006 | 0.069 | 552.195 | excluded | 36876 | 36876 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35339, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 51504 | 192.168.10.3 | 60014 | 0.069 | 552.185 | excluded | 36903 | 36903 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35366, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 52314 | 192.168.10.3 | 60013 | 0.062 | 552.195 | excluded | 36914 | 36914 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35376, "C_R": 1538} |
| dump1 | udp | 192.168.10.2 | 52444 | 192.168.10.3 | 60002 | 0.186 | 552.086 | excluded | 3691 | 3691 | 12 | {"excluded": 12} | 64 | {"excluded": 32, "train": 32} | {"Normal": 3537, "C_R": 154} |
| dump1 | udp | 192.168.10.2 | 54871 | 192.168.10.3 | 60021 | 0.081 | 552.192 | excluded | 18431 | 18431 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 17663, "C_R": 768} |
| dump1 | udp | 192.168.10.2 | 57206 | 192.168.10.3 | 60017 | 0.063 | 552.197 | excluded | 36881 | 36881 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35345, "C_R": 1536} |
| dump1 | udp | 192.168.10.2 | 59889 | 192.168.10.3 | 60016 | 0.062 | 552.197 | excluded | 36884 | 36884 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35347, "C_R": 1537} |
| dump1 | udp | 192.168.10.2 | 59969 | 192.168.10.3 | 60012 | 0.064 | 552.200 | excluded | 36854 | 36854 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35318, "C_R": 1536} |
| dump1 | udp | 192.168.10.2 | 60774 | 192.168.10.3 | 60018 | 0.080 | 552.191 | excluded | 18439 | 18439 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 17671, "C_R": 768} |
| dump1 | udp | 192.168.10.2 | 60836 | 192.168.10.3 | 60003 | 0.187 | 552.087 | excluded | 3691 | 3691 | 12 | {"excluded": 12} | 64 | {"excluded": 32, "train": 32} | {"Normal": 3537, "C_R": 154} |
| dump1 | udp | 192.168.10.2 | 60836 | 192.168.10.3 | 60008 | 0.074 | 552.186 | excluded | 36900 | 36900 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35362, "C_R": 1538} |
| dump1 | udp | 192.168.10.2 | 60959 | 192.168.10.3 | 60005 | 0.067 | 552.194 | excluded | 36866 | 36866 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 35329, "C_R": 1537} |
| dump1 | udp | 192.168.10.3 | 5353 | 224.0.0.251 | 5353 | 430.632 | 430.632 | test | 1 | 1 | 1 | {"test": 1} | 1 | {"test": 1} | {"Normal": 1} |
| dump1 | udp | fe80::dea6:32ff:fe5e:4847 | 5353 | ff02::fb | 5353 | 430.632 | 430.632 | test | 1 | 1 | 1 | {"test": 1} | 1 | {"test": 1} | {"Normal": 1} |
| dump2 | udp | 0.0.0.0 | 68 | 255.255.255.255 | 67 | 13.531 | 392.008 | train | 50 | 50 | 16 | {"train": 10, "test": 6} | 50 | {"train": 10, "test": 38, "excluded": 2} | {"Normal": 50} |
| dump2 | udp | 192.168.10.2 | 33621 | 192.168.10.3 | 60013 | 2.772 | 396.628 | excluded | 25657 | 25657 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24119, "C_R": 1538} |
| dump2 | udp | 192.168.10.2 | 34707 | 192.168.10.3 | 60002 | 2.912 | 396.482 | excluded | 2564 | 2564 | 12 | {"excluded": 12} | 64 | {"excluded": 14, "train": 50} | {"Normal": 2410, "C_R": 154} |
| dump2 | udp | 192.168.10.2 | 34769 | 192.168.10.3 | 60006 | 2.790 | 396.627 | excluded | 25617 | 25617 | 13 | {"excluded": 13} | 66 | {"excluded": 66} | {"Normal": 24080, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 35078 | 192.168.10.3 | 60022 | 2.776 | 396.623 | excluded | 12815 | 12815 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 12047, "C_R": 768} |
| dump2 | udp | 192.168.10.2 | 36212 | 192.168.10.3 | 60007 | 2.785 | 396.624 | excluded | 25623 | 25623 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 24086, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 36609 | 192.168.10.3 | 60010 | 2.772 | 396.625 | excluded | 25650 | 25650 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24113, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 37454 | 192.168.10.3 | 60001 | 2.789 | 396.624 | excluded | 25629 | 25629 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24092, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 38533 | 192.168.10.3 | 60005 | 2.790 | 396.627 | excluded | 25617 | 25617 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24080, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 38601 | 192.168.10.3 | 60027 | 2.795 | 396.516 | excluded | 2565 | 2565 | 12 | {"excluded": 12} | 64 | {"excluded": 15, "train": 49} | {"Normal": 2565} |
| dump2 | udp | 192.168.10.2 | 40477 | 192.168.10.3 | 60011 | 2.772 | 396.626 | excluded | 25641 | 25641 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24104, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 40616 | 192.168.10.3 | 60017 | 2.774 | 396.619 | excluded | 25623 | 25623 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24087, "C_R": 1536} |
| dump2 | udp | 192.168.10.2 | 41081 | 192.168.10.3 | 60018 | 2.779 | 396.605 | excluded | 12819 | 12819 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 12051, "C_R": 768} |
| dump2 | udp | 192.168.10.2 | 42755 | 192.168.10.3 | 60012 | 2.772 | 396.612 | excluded | 25612 | 25612 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24076, "C_R": 1536} |
| dump2 | udp | 192.168.10.2 | 42999 | 192.168.10.3 | 60020 | 2.774 | 396.620 | excluded | 25624 | 25624 | 14 | {"excluded": 14} | 66 | {"excluded": 66} | {"Normal": 24088, "C_R": 1536} |
| dump2 | udp | 192.168.10.2 | 44488 | 192.168.10.3 | 60019 | 2.773 | 396.617 | excluded | 25616 | 25616 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24080, "C_R": 1536} |
| dump2 | udp | 192.168.10.2 | 45851 | 192.168.10.3 | 60023 | 2.773 | 396.608 | excluded | 25650 | 25650 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24113, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 46243 | 192.168.10.3 | 60015 | 2.773 | 396.629 | excluded | 25648 | 25648 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24111, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 49043 | 192.168.10.3 | 60009 | 2.784 | 396.606 | excluded | 12810 | 12810 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 12042, "C_R": 768} |
| dump2 | udp | 192.168.10.2 | 49067 | 192.168.10.3 | 60016 | 2.773 | 396.616 | excluded | 25651 | 25651 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24114, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 51243 | 192.168.10.3 | 60004 | 2.790 | 396.626 | excluded | 25624 | 25624 | 13 | {"excluded": 13} | 65 | {"excluded": 65} | {"Normal": 24087, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 53404 | 192.168.10.3 | 60014 | 2.776 | 396.628 | excluded | 25646 | 25646 | 13 | {"excluded": 13} | 68 | {"excluded": 68} | {"Normal": 24109, "C_R": 1537} |
| dump2 | udp | 192.168.10.2 | 53808 | 192.168.10.3 | 60003 | 2.915 | 396.483 | excluded | 2564 | 2564 | 12 | {"excluded": 12} | 64 | {"excluded": 14, "train": 50} | {"Normal": 2410, "C_R": 154} |
| dump2 | udp | 192.168.10.2 | 56382 | 192.168.10.3 | 60026 | 2.823 | 396.557 | excluded | 5129 | 5129 | 12 | {"excluded": 12} | 64 | {"excluded": 29, "train": 35} | {"Normal": 4821, "C_R": 308} |
| dump2 | udp | 192.168.10.2 | 56922 | 192.168.10.3 | 60000 | 91.944 | 121.739 | test | 41203 | 41203 | 72 | {"test": 72} | 120 | {"test": 120} | {"C_D": 41203} |
| dump2 | udp | 192.168.10.2 | 57746 | 192.168.10.3 | 60021 | 2.780 | 396.605 | excluded | 12812 | 12812 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 12044, "C_R": 768} |
| dump2 | udp | 192.168.10.2 | 58743 | 192.168.10.3 | 60025 | 3.677 | 395.515 | excluded | 257 | 257 | 12 | {"excluded": 1, "train": 11} | 64 | {"excluded": 1, "train": 49, "val": 7, "test": 7} | {"Normal": 241, "C_R": 16} |
| dump2 | udp | 192.168.10.2 | 59213 | 192.168.10.3 | 60008 | 2.777 | 396.625 | excluded | 25651 | 25651 | 12 | {"excluded": 12} | 64 | {"excluded": 64} | {"Normal": 24113, "C_R": 1538} |
| dump2 | udp | 192.168.10.2 | 60479 | 192.168.10.3 | 60024 | 3.676 | 395.513 | excluded | 257 | 257 | 12 | {"excluded": 1, "train": 11} | 64 | {"excluded": 1, "train": 49, "val": 7, "test": 7} | {"Normal": 241, "C_R": 16} |

### 각 flow의 첫 패킷이 있는 split

| dump | excluded | test | train |
|---|---|---|---|
| dump1 | 27 | 3 | 1 |
| dump2 | 27 | 1 | 1 |

test 구간에서 새로 시작하는 flow

| dump | flow_file | proto | src_ip | sport | dst_ip | dport | first_t | packets | classes | kept_default | kept_larger |
|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | tow_training-connection-udp_192-168-10-2_41480-192-168-10-3_60000.pcap | udp | 192.168.10.2 | 41480 | 192.168.10.3 | 60000 | 79.147 | 85466 | {"C_D": 85466} | 72 | 456 |
| dump1 | tow_training-connection-udp_192-168-10-3_5353-224-0-0-251_5353.pcap | udp | 192.168.10.3 | 5353 | 224.0.0.251 | 5353 | 430.632 | 1 | {"Normal": 1} | 1 | 1 |
| dump1 | tow_training-connection-udp_fe80--dea6-32ff-fe5e-4847_5353-ff02--fb_5353.pcap | udp | fe80::dea6:32ff:fe5e:4847 | 5353 | ff02::fb | 5353 | 430.632 | 1 | {"Normal": 1} | 1 | 1 |
| dump2 | tow_test-connection-udp_192-168-10-2_56922-192-168-10-3_60000.pcap | udp | 192.168.10.2 | 56922 | 192.168.10.3 | 60000 | 91.944 | 41203 | {"C_D": 41203} | 72 | 120 |

### C_D·C_R 패킷이 들어 있는 flow

| dump | attack | flow_type | flows | attack_packets | attack_kept_default | attack_kept_larger |
|---|---|---|---|---|---|---|
| dump1 | C_D | attack-only flow (separate 5-tuple) | 1 | 85466 | 72 | 456 |
| dump1 | C_R | mixed with Normal | 26 | 29847 | 0 | 0 |
| dump2 | C_D | attack-only flow (separate 5-tuple) | 1 | 41203 | 72 | 120 |
| dump2 | C_R | mixed with Normal | 26 | 29847 | 0 | 0 |

flow별 상세

| dump | attack | flow_file | dport | sport | attack_packets | normal_packets_in_flow | flow_type | first_t | first_split | attack_kept_default | attack_kept_larger |
|---|---|---|---|---|---|---|---|---|---|---|---|
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_36758-192-168-10-3_60020.pcap | 60020 | 36758 | 1536 | 35338 | mixed with Normal | 0.064 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_36980-192-168-10-3_60009.pcap | 60009 | 36980 | 768 | 17664 | mixed with Normal | 0.082 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_38163-192-168-10-3_60024.pcap | 60024 | 38163 | 16 | 353 | mixed with Normal | 1.425 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_40487-192-168-10-3_60025.pcap | 60025 | 40487 | 16 | 353 | mixed with Normal | 1.426 | excluded | 0 | 0 |
| dump1 | C_D | tow_training-connection-udp_192-168-10-2_41480-192-168-10-3_60000.pcap | 60000 | 41480 | 85466 | 0 | attack-only flow (separate 5-tuple) | 79.147 | test | 72 | 456 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_42238-192-168-10-3_60022.pcap | 60022 | 42238 | 768 | 17672 | mixed with Normal | 0.077 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_42387-192-168-10-3_60023.pcap | 60023 | 42387 | 1537 | 35370 | mixed with Normal | 0.062 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_45633-192-168-10-3_60015.pcap | 60015 | 45633 | 1537 | 35361 | mixed with Normal | 0.062 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_46226-192-168-10-3_60010.pcap | 60010 | 46226 | 1537 | 35363 | mixed with Normal | 0.075 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_47443-192-168-10-3_60011.pcap | 60011 | 47443 | 1537 | 35368 | mixed with Normal | 0.075 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_47727-192-168-10-3_60026.pcap | 60026 | 47727 | 308 | 7068 | mixed with Normal | 0.121 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_48944-192-168-10-3_60007.pcap | 60007 | 48944 | 1537 | 35336 | mixed with Normal | 0.066 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_49177-192-168-10-3_60001.pcap | 60001 | 49177 | 1537 | 35338 | mixed with Normal | 0.065 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_50044-192-168-10-3_60019.pcap | 60019 | 50044 | 1536 | 35344 | mixed with Normal | 0.063 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_50889-192-168-10-3_60004.pcap | 60004 | 50889 | 1537 | 35338 | mixed with Normal | 0.067 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_51000-192-168-10-3_60006.pcap | 60006 | 51000 | 1537 | 35339 | mixed with Normal | 0.069 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_51504-192-168-10-3_60014.pcap | 60014 | 51504 | 1537 | 35366 | mixed with Normal | 0.069 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_52314-192-168-10-3_60013.pcap | 60013 | 52314 | 1538 | 35376 | mixed with Normal | 0.062 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_52444-192-168-10-3_60002.pcap | 60002 | 52444 | 154 | 3537 | mixed with Normal | 0.186 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_54871-192-168-10-3_60021.pcap | 60021 | 54871 | 768 | 17663 | mixed with Normal | 0.081 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_57206-192-168-10-3_60017.pcap | 60017 | 57206 | 1536 | 35345 | mixed with Normal | 0.063 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_59889-192-168-10-3_60016.pcap | 60016 | 59889 | 1537 | 35347 | mixed with Normal | 0.062 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_59969-192-168-10-3_60012.pcap | 60012 | 59969 | 1536 | 35318 | mixed with Normal | 0.064 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_60774-192-168-10-3_60018.pcap | 60018 | 60774 | 768 | 17671 | mixed with Normal | 0.080 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_60836-192-168-10-3_60003.pcap | 60003 | 60836 | 154 | 3537 | mixed with Normal | 0.187 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_60836-192-168-10-3_60008.pcap | 60008 | 60836 | 1538 | 35362 | mixed with Normal | 0.074 | excluded | 0 | 0 |
| dump1 | C_R | tow_training-connection-udp_192-168-10-2_60959-192-168-10-3_60005.pcap | 60005 | 60959 | 1537 | 35329 | mixed with Normal | 0.067 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_33621-192-168-10-3_60013.pcap | 60013 | 33621 | 1538 | 24119 | mixed with Normal | 2.772 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_34707-192-168-10-3_60002.pcap | 60002 | 34707 | 154 | 2410 | mixed with Normal | 2.912 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_34769-192-168-10-3_60006.pcap | 60006 | 34769 | 1537 | 24080 | mixed with Normal | 2.790 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_35078-192-168-10-3_60022.pcap | 60022 | 35078 | 768 | 12047 | mixed with Normal | 2.776 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_36212-192-168-10-3_60007.pcap | 60007 | 36212 | 1537 | 24086 | mixed with Normal | 2.785 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_36609-192-168-10-3_60010.pcap | 60010 | 36609 | 1537 | 24113 | mixed with Normal | 2.772 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_37454-192-168-10-3_60001.pcap | 60001 | 37454 | 1537 | 24092 | mixed with Normal | 2.789 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_38533-192-168-10-3_60005.pcap | 60005 | 38533 | 1537 | 24080 | mixed with Normal | 2.790 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_40477-192-168-10-3_60011.pcap | 60011 | 40477 | 1537 | 24104 | mixed with Normal | 2.772 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_40616-192-168-10-3_60017.pcap | 60017 | 40616 | 1536 | 24087 | mixed with Normal | 2.774 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_41081-192-168-10-3_60018.pcap | 60018 | 41081 | 768 | 12051 | mixed with Normal | 2.779 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_42755-192-168-10-3_60012.pcap | 60012 | 42755 | 1536 | 24076 | mixed with Normal | 2.772 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_42999-192-168-10-3_60020.pcap | 60020 | 42999 | 1536 | 24088 | mixed with Normal | 2.774 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_44488-192-168-10-3_60019.pcap | 60019 | 44488 | 1536 | 24080 | mixed with Normal | 2.773 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_45851-192-168-10-3_60023.pcap | 60023 | 45851 | 1537 | 24113 | mixed with Normal | 2.773 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_46243-192-168-10-3_60015.pcap | 60015 | 46243 | 1537 | 24111 | mixed with Normal | 2.773 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_49043-192-168-10-3_60009.pcap | 60009 | 49043 | 768 | 12042 | mixed with Normal | 2.784 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_49067-192-168-10-3_60016.pcap | 60016 | 49067 | 1537 | 24114 | mixed with Normal | 2.773 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_51243-192-168-10-3_60004.pcap | 60004 | 51243 | 1537 | 24087 | mixed with Normal | 2.790 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_53404-192-168-10-3_60014.pcap | 60014 | 53404 | 1537 | 24109 | mixed with Normal | 2.776 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_53808-192-168-10-3_60003.pcap | 60003 | 53808 | 154 | 2410 | mixed with Normal | 2.915 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_56382-192-168-10-3_60026.pcap | 60026 | 56382 | 308 | 4821 | mixed with Normal | 2.823 | excluded | 0 | 0 |
| dump2 | C_D | tow_test-connection-udp_192-168-10-2_56922-192-168-10-3_60000.pcap | 60000 | 56922 | 41203 | 0 | attack-only flow (separate 5-tuple) | 91.944 | test | 72 | 120 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_57746-192-168-10-3_60021.pcap | 60021 | 57746 | 768 | 12044 | mixed with Normal | 2.780 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_58743-192-168-10-3_60025.pcap | 60025 | 58743 | 16 | 241 | mixed with Normal | 3.677 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_59213-192-168-10-3_60008.pcap | 60008 | 59213 | 1538 | 24113 | mixed with Normal | 2.777 | excluded | 0 | 0 |
| dump2 | C_R | tow_test-connection-udp_192-168-10-2_60479-192-168-10-3_60024.pcap | 60024 | 60479 | 16 | 241 | mixed with Normal | 3.676 | excluded | 0 | 0 |

## 5. 매핑·재현 검증

- ② flow pcap: (timestamp ns, blake2b-128(바이트)) → packet_idx. ① 패킷이 정확히 한 flow 파일에 들어 있는지.
- ③ 추출 레코드: timestamp ns → packet_idx(① 패킷 안에서 timestamp 유일). IP·포트·UDP 길이가 원본과 같은지(IPv6는 원본 바이트와 비교).
- ④ arrow 행: `labels`의 파일 경로로 flow를 찾고, 원본 `Tokenize.get_bursts_from_flow_file()`·`tokenize_file()` 호출 결과에 같은 제한을 적용해 남은 패킷을 구함. 행마다 burst 수·burst별 패킷 수·바이트·방향·IAT·flow_duration이 arrow와 모두 같아야 통과.

| dump | stage | check | ok | detail |
|---|---|---|---|---|
| dump1 | 2 split | each stage-1 packet in exactly one flow file | True | flow files 31, packets 805,528, duplicates 0, stage1-only 0, stage2-only 0 |
| dump1 | 3 extract | records map to stage-2 packets; IP/port/UDP-length fields equal | True | extracted files 31/31, records 805,528 (IPv6 checked on raw bytes: 1), stage2 packets without record 0, field mismatches 0 |
| dump1 | 4 tokenize/default | --label RESERVED_FILENAME changes only `labels` | True | rows with label 31, without 31 |
| dump1 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | True | arrow rows 31, reproduced rows 31, mismatched 0, packets 411 |
| dump1 | 4 tokenize/larger | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | True | arrow rows 31, reproduced rows 31, mismatched 0, packets 2,254 |
| dump2 | 2 split | each stage-1 packet in exactly one flow file | True | flow files 29, packets 541,624, duplicates 0, stage1-only 0, stage2-only 0 |
| dump2 | 3 extract | records map to stage-2 packets; IP/port/UDP-length fields equal | True | extracted files 29/29, records 541,624 (IPv6 checked on raw bytes: 0), stage2 packets without record 0, field mismatches 0 |
| dump2 | 4 tokenize/default | --label RESERVED_FILENAME changes only `labels` | True | rows with label 29, without 29 |
| dump2 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | True | arrow rows 29, reproduced rows 29, mismatched 0, packets 428 |
| dump2 | 4 tokenize/larger | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | True | arrow rows 29, reproduced rows 29, mismatched 0, packets 1,918 |

### 예전 실행 결과와 비교 (읽기만 함)

| dump | variant | item | old | new | match |
|---|---|---|---|---|---|
| dump1 | default | flow file names | 31 | 31 | True |
| dump1 | default | arrow rows (multiset, all columns except labels) | 31 rows / 411 packets | 31 rows / 411 packets | True |
| dump1 | larger | flow file names | 31 | 31 | True |
| dump1 | larger | arrow rows (multiset, all columns except labels) | 31 rows / 2254 packets | 31 rows / 2254 packets | True |
| dump2 | (stage 2 only) | flow file names vs data/tow_test_subflow_eval | 29 | 29 | True |

## 6. 실행 정보

`results/01b_netfound_funnel/manifest.json` 참고 (입력·중간 파일 경로와 sha256, 실행 명령).
