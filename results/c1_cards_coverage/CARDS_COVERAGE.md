# CARDS_COVERAGE — CarDS에서 foundation model 전처리 커버리지 (C1)

이 파일은 `repro/c1_cards_coverage/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.

- 대상: netFound(원본 전처리 1–4단계를 실제 실행), YaTC·NetMamba(공개 전처리 함수를 flow마다 실행), ET-BERT(규칙 재현, 근사).
- 범위: P1 train 10 / val 2 / test 10 trace와 `eval_attack_extra` 6 trace(합계 28). CAN 분류 trace 48개는 제외.
- 분할·평가 집합: `repro/c0_cards_dataset/splits.assign_split_cards`와 `eval_masks`만 사용. 양성 = `malicious`.
- view: **V2 병합(주)**, V1 Tx만(민감도), V0 원본 pcapng 그대로(진단: netFound default, (a)(b) trace만).
- 모든 수치는 해당 view의 패킷 수다. 단계마다 모든 패킷을 C0 `obs_idx`로 1:1 매핑해 검증했다(2절).

## 1. 최종 요약 (V2, test: (a) X-SPUR 방식, (b) 같은 세션, 공격별 malicious)

질문에 따라 주 결과가 다르다.

| 질문 | 주 결과 |
|---|---|
| A. 실제 netFound 파이프라인을 그대로 돌리면 무엇이 남는가 | **원본 실행**(`netFound` 행) |
| B. netFound 설계(IP 필터, flow 앞부분 제한)가 공격을 볼 수 있는가 | **분할 보정**(`netFound 분할 보정 [원본 동작 아님]` 행). ②의 PcapSplitter 결함만 뺀 것이고, ①③④는 원본이다 |

### 1.1 질문 A: 원본 실행

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| netFound | 1 filter | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 2 split | 1,792,168 (85.39%) | 24,305 (15.58%) | 992,885 (78.52%) | 24,305 (15.58%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 4 tokenize/default | 51,485 (2.45%) | 2,742 (1.76%) | 23,658 (1.87%) | 2,742 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 31 (0.14%) | 5 (100.00%) |
| netFound | 4 tokenize/larger | 173,891 (8.29%) | 2,743 (1.76%) | 78,500 (6.21%) | 2,743 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 32 (0.15%) | 5 (100.00%) |

### 1.2 질문 B: 설계상 커버리지 (netFound 분할 보정, 다른 FM)

- YaTC·NetMamba의 '원본' 행은 질문 A에 해당한다(IPv6에서 실행 중단 또는 0 슬롯). 'IPv6 처리 가정 상한'은 그 한계를 뺀 설계상 상한이다.

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| netFound 분할 보정 [원본 동작 아님] | 1 filter | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 2 split | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 4 tokenize/default | 58,560 (2.79%) | 134,412 (86.15%) | 30,733 (2.43%) | 134,412 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 31 (0.14%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 4 tokenize/larger | 200,449 (9.55%) | 134,413 (86.15%) | 105,058 (8.31%) | 134,413 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 32 (0.15%) | 5 (100.00%) |
| YaTC | 원본: + 앞 5패킷 | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| YaTC | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 12,133 (0.58%) | 134,389 (86.13%) | 6,666 (0.53%) | 134,389 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 9 (0.04%) | 4 (80.00%) |
| NetMamba | 원본: 앞 5패킷 중 0 아닌 슬롯(IPv4) | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| NetMamba | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 12,133 (0.58%) | 134,389 (86.13%) | 6,666 (0.53%) | 134,389 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 9 (0.04%) | 4 (80.00%) |
| ET-BERT | packet-level: cleaned packets | 2,024,053 (96.44%) | 23,575 (15.11%) | 1,214,651 (96.05%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | flow-level: + 앞 5패킷 | 10,665 (0.51%) | 7 (0.00%) | 5,794 (0.46%) | 7 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 4 (0.02%) | 3 (60.00%) |

### 1.3 PcapSplitter 결함으로 인한 손실 (원본 실행 − 분할 보정)

- 같은 ①의 출력에서 ②만 다르다. 차이는 모두 PcapSplitter 결함(4.3) 때문이다.

| set | cls | 2 split 손실 | 4 tokenize/default 손실 | 4 tokenize/larger 손실 |
|---|---|---|---|---|
| (a) eval_a_xspur | benign | 202,310 (9.64%) | 7,075 (0.34%) | 26,558 (1.27%) |
| (a) eval_a_xspur | malicious | 131,670 (84.39%) | 131,670 (84.39%) | 131,670 (84.39%) |
| (b) eval_b_session | benign | 202,310 (16.00%) | 7,075 (0.56%) | 26,558 (2.10%) |
| (b) eval_b_session | malicious | 131,670 (84.39%) | 131,670 (84.39%) | 131,670 (84.39%) |
| (a)(b) Nmap sS | malicious | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| (a)(b) Nmap sA | malicious | 130,181 (99.61%) | 130,181 (99.61%) | 130,181 (99.61%) |
| (a)(b) Nmap sF | malicious | 1,489 (87.13%) | 1,489 (87.13%) | 1,489 (87.13%) |
| (a)(b) ReplaceRTP | malicious | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| (a)(b) RestAPI crash | malicious | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |

## 2. 입력, 사전 점검, 매핑 검증

### 2.1 입력 (`01_write_inputs.py`)

- V2·V1: trace마다 view의 관측만 pcapng 파일 순서대로 classic pcap(linktype 1, µs)에 썼다. timestamp는 C0 `ts_ns`(off-timeline DoIP 보정값)다.
  pcapng comment(라벨·인터페이스·방향)는 쓰지 않아 어떤 도구도 볼 수 없다.
- V0: C0 pcapng를 하드 링크로 그대로 넣었다(netFound `1_filter`와 PcapSplitter는 pcapng를 읽고 pcapng를 쓴다).
- 쓴 레코드마다 바이트 hash·caplen·wirelen·원래 timestamp가 C0 parquet과 같은지 확인했다.

| view | traces | records | est_connection_files | max_connection_files_one_trace |
|---|---|---|---|---|
| V0 | 10 | 4,172,790 | 136,762 | 131,007 |
| V1 | 28 | 7,470,668 | 472,656 | 196,126 |
| V2 | 28 | 8,327,673 | 472,792 | 196,126 |

### 2.2 사전 점검 (실행 전, `01_preflight.json`)

- PcapSplitter `-m connection`은 연결마다 파일을 하나 열어 둔다. trace당 연결 파일 추정 최대 196,126개, `ulimit -n` 1,048,576.
- 전체 파일 추정 3,246,630개, 디스크 추정 상한 40.5 GB. 판정 기준: 추정 파일 수 × 3 < 여유 inode, 추정 디스크 × 2 < 여유 디스크.
- 여유 inode·디스크는 실행마다 바뀌므로 결과 파일에 넣지 않고 `data/derived/c1_cards_coverage/01_preflight_runtime.json`에 둔다(재현성 비교 제외).
- 판정: 통과. 대안이 필요하지 않았다.

### 2.3 매핑 검증

- 키: (timestamp ns, caplen, wirelen, blake2b-128(바이트)). 같은 키(같은 µs의 같은 프레임)는 입력 순서대로 FIFO로 맞추고, 출력 파일 안에서 입력 순서가 유지되는지 확인한다.
- ③ 추출 레코드는 flow 파일 패킷의 **앞부분(prefix)**과 timestamp가 같아야 하고, 주소 앞 32비트와 포트가 프레임 바이트와 같아야 한다.
- ④는 원본 `Tokenize.get_bursts_from_flow_file()`로 남는 패킷을 다시 구하고, 행마다 counts·bytes·directions·iats·flow_duration이 arrow 결과와 같아야 통과한다.

| run | view | stage | check | ok |
|---|---|---|---|---|
| nf | V0 | 1 filter | 1:1, order kept, byte-identical (key FIFO) | 10/10 |
| nf | V0 | 2 split | flow-file packets map 1:1 to stage-1 packets | 10/10 |
| nf | V0 | 3 extract | at most one extracted file per flow file, none without a flow file | 10/10 |
| nf | V0 | 3 extract | records = prefix of flow file (ts), addr32/ports equal frame bytes | 10/10 |
| nf | V0 | 4 tokenize/default | every arrow row belongs to an extracted flow file | 10/10 |
| nf | V0 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 10/10 |
| nf | V1 | 1 filter | 1:1, order kept, byte-identical (key FIFO) | 28/28 |
| nf | V1 | 2 split | flow-file packets map 1:1 to stage-1 packets | 28/28 |
| nf | V1 | 3 extract | at most one extracted file per flow file, none without a flow file | 28/28 |
| nf | V1 | 3 extract | records = prefix of flow file (ts), addr32/ports equal frame bytes | 28/28 |
| nf | V1 | 4 tokenize/default | every arrow row belongs to an extracted flow file | 28/28 |
| nf | V1 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |
| nf | V1 | 4 tokenize/larger | every arrow row belongs to an extracted flow file | 28/28 |
| nf | V1 | 4 tokenize/larger | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |
| nf | V2 | 1 filter | 1:1, order kept, byte-identical (key FIFO) | 28/28 |
| nf | V2 | 2 split | flow-file packets map 1:1 to stage-1 packets | 28/28 |
| nf | V2 | 3 extract | at most one extracted file per flow file, none without a flow file | 28/28 |
| nf | V2 | 3 extract | records = prefix of flow file (ts), addr32/ports equal frame bytes | 28/28 |
| nf | V2 | 4 tokenize/default | --label RESERVED_FILENAME changes only `labels` | 28/28 |
| nf | V2 | 4 tokenize/default | every arrow row belongs to an extracted flow file | 28/28 |
| nf | V2 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |
| nf | V2 | 4 tokenize/larger | every arrow row belongs to an extracted flow file | 28/28 |
| nf | V2 | 4 tokenize/larger | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |
| nf_fixsplit | V2 | 1 filter | 1:1, order kept, byte-identical (key FIFO) | 28/28 |
| nf_fixsplit | V2 | 2 split | flow-file packets map 1:1 to stage-1 packets | 28/28 |
| nf_fixsplit | V2 | 3 extract | at most one extracted file per flow file, none without a flow file | 28/28 |
| nf_fixsplit | V2 | 3 extract | records = prefix of flow file (ts), addr32/ports equal frame bytes | 28/28 |
| nf_fixsplit | V2 | 4 tokenize/default | every arrow row belongs to an extracted flow file | 28/28 |
| nf_fixsplit | V2 | 4 tokenize/default | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |
| nf_fixsplit | V2 | 4 tokenize/larger | every arrow row belongs to an extracted flow file | 28/28 |
| nf_fixsplit | V2 | 4 tokenize/larger | re-derived selection equals every arrow row (counts, bytes, directions, iats, duration) | 28/28 |

| view | check | ok | n |
|---|---|---|---|
| V1 | each input record in exactly one flow file (1:1, order kept) | 28 | 28 |
| V2 | each input record in exactly one flow file (1:1, order kept) | 28 | 28 |

## 3. 모델별 IPv6, ICMPv6, VLAN 처리 (코드 근거)

| 모델 | IPv6 | ICMPv6 | VLAN | 그 밖에 |
|---|---|---|---|---|
| netFound | 필터 통과. 추출에서 **주소를 앞 32비트로 자름**(`3_field_extraction.cpp:180-196`), IP_hl 40 고정, Flags 0 | `1_filter.cpp:81`이 ICMP(v4)만 남겨 **제거** | PcapPlusPlus가 정상 파싱 | 확장 헤더가 있으면 IPv6 `nextHeader`(L91)를 프로토콜로 써서 flow가 잘리거나 버려짐(L102-118, L346-348), 반환값 무시(L392). Tokenize는 IP가 2개를 넘는 flow를 버림(`Tokenize.py:275-278`). 방향은 internalIPs(IPv4 CIDR)로 정하고 없으면 첫 패킷 출발지(L280-292) |
| YaTC | `packet['IP']`(`data_process.py:20`, try 밖) → scapy에서 IPv6는 `IP` 계층이 없어 IndexError, `MFR_generator`에 try가 없어 **전체 실행 중단** | 같음 | IP 계층 탐색이라 정렬 정상 | 분할기 없음(사용자가 flow pcap 준비). 앞 5패킷, 80 B 헤더 + 240 B payload |
| NetMamba | `packet["IP"]` 예외를 bare except가 잡아(`dataset_common.py:42-47`) **0으로 채운 슬롯** | 같음 | 정상 | ShieldGPT splitter(소스 없음). 앞 5패킷, IP 주소 0.0.0.0 |
| ET-BERT | flowcontainer의 IPv6 지원 **미확인**(가정: 지원) | tshark `-Y` 정리 필터에서 **제거**(`open_dataset_deal.py:43`) | 고정 오프셋 `[76:]`(`dataset_generation.py:147,199,205`)이 4 B 어긋나 **포트가 남음**. IPv6에서는 **목적지 주소도 남음** | 80 B 이하 프레임 제거, 패킷 3개 미만 flow 제거, 앞 5패킷 |

- scapy 2.7.0에서 VLAN+IPv6 패킷의 `p['IP']`가 IndexError인 것을 확인했다. 실제 실행 결과는 6절.

## 4. netFound 단계별 생존

### 4.1 V2 (주)

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| netFound | 0 input | 2,098,710 (100.00%) | 156,027 (100.00%) | 1,264,579 (100.00%) | 156,027 (100.00%) | 2,006 (100.00%) | 130,686 (100.00%) | 1,709 (100.00%) | 21,621 (100.00%) | 5 (100.00%) |
| netFound | 1 filter | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 2 split | 1,792,168 (85.39%) | 24,305 (15.58%) | 992,885 (78.52%) | 24,305 (15.58%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 3 extract | 1,792,168 (85.39%) | 24,305 (15.58%) | 992,885 (78.52%) | 24,305 (15.58%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 4 tokenize/default | 51,485 (2.45%) | 2,742 (1.76%) | 23,658 (1.87%) | 2,742 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 31 (0.14%) | 5 (100.00%) |
| netFound | 4 tokenize/larger | 173,891 (8.29%) | 2,743 (1.76%) | 78,500 (6.21%) | 2,743 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 32 (0.15%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 0 input | 2,098,710 (100.00%) | 156,027 (100.00%) | 1,264,579 (100.00%) | 156,027 (100.00%) | 2,006 (100.00%) | 130,686 (100.00%) | 1,709 (100.00%) | 21,621 (100.00%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 1 filter | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 2 split | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 3 extract | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 4 tokenize/default | 58,560 (2.79%) | 134,412 (86.15%) | 30,733 (2.43%) | 134,412 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 31 (0.14%) | 5 (100.00%) |
| netFound 분할 보정 [원본 동작 아님] | 4 tokenize/larger | 200,449 (9.55%) | 134,413 (86.15%) | 105,058 (8.31%) | 134,413 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 32 (0.15%) | 5 (100.00%) |

train/val benign (V2):

| set | 0 input | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger | 보정 0 input | 보정 1 filter | 보정 2 split | 보정 3 extract | 보정 4 tokenize/default | 보정 4 tokenize/larger |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| train | 3,776,769 (100.00%) | 3,492,407 (92.47%) | 3,415,565 (90.44%) | 3,415,565 (90.44%) | 53,637 (1.42%) | 225,952 (5.98%) | 3,776,769 (100.00%) | 3,492,407 (92.47%) | 3,492,407 (92.47%) | 3,492,407 (92.47%) | 56,268 (1.49%) | 236,547 (6.26%) |
| val | 413,249 (100.00%) | 379,719 (91.89%) | 379,719 (91.89%) | 379,719 (91.89%) | 9,852 (2.38%) | 46,359 (11.22%) | 413,249 (100.00%) | 379,719 (91.89%) | 379,719 (91.89%) | 379,719 (91.89%) | 9,852 (2.38%) | 46,359 (11.22%) |

### 4.2 V1 (민감도)

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| netFound | 0 input | 1,930,287 (100.00%) | 156,027 (100.00%) | 1,166,792 (100.00%) | 156,027 (100.00%) | 2,006 (100.00%) | 130,686 (100.00%) | 1,709 (100.00%) | 21,621 (100.00%) | 5 (100.00%) |
| netFound | 1 filter | 1,926,150 (99.79%) | 155,975 (99.97%) | 1,164,006 (99.76%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 2 split | 1,724,284 (89.33%) | 24,305 (15.58%) | 962,140 (82.46%) | 24,305 (15.58%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 3 extract | 1,724,284 (89.33%) | 24,305 (15.58%) | 962,140 (82.46%) | 24,305 (15.58%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 21,594 (99.88%) | 5 (100.00%) |
| netFound | 4 tokenize/default | 48,502 (2.51%) | 2,746 (1.76%) | 23,553 (2.02%) | 2,746 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 35 (0.16%) | 5 (100.00%) |
| netFound | 4 tokenize/larger | 166,560 (8.63%) | 2,748 (1.76%) | 78,234 (6.71%) | 2,748 (1.76%) | 2,002 (99.80%) | 484 (0.37%) | 220 (12.87%) | 37 (0.17%) | 5 (100.00%) |

train/val benign (V1):

| set | 0 input | 1 filter | 2 split | 3 extract | 4 tokenize/default | 4 tokenize/larger |
|---|---|---|---|---|---|---|
| train | 3,304,625 (100.00%) | 3,296,221 (99.75%) | 3,221,897 (97.50%) | 3,221,897 (97.50%) | 49,710 (1.50%) | 208,823 (6.32%) |
| val | 337,670 (100.00%) | 336,651 (99.70%) | 336,651 (99.70%) | 336,651 (99.70%) | 8,599 (2.55%) | 40,224 (11.91%) |

### 4.3 PcapSplitter 중단 (② 분할)

- 원인은 **PcapSplitter(PcapPlusPlus 24.09) 자체의 한계**다. 실행 환경의 제한 때문이 아니다.
  1. PcapSplitter는 열린 flow 파일을 250개까지만 유지하고, 넘으면 오래된 파일을 닫는다. CarDS 실측 최대 fd는 254개였고 `ulimit -n`은 1,048,576이다. `-p 1000`을 줘도 결과가 같다.
  2. 닫힌 flow에 패킷이 다시 오면 그 패킷의 방향으로 파일 이름을 만들어 append 모드로 연다. 처음 파일을 만든 패킷과 방향이 반대면 그 이름의 파일이 없어서 `Cannot open ... for reading and writing`이 난다.
  3. 그 뒤로는 그 입력의 패킷을 하나도 쓰지 않고 종료 코드 0으로 끝난다. `2_pcap_splitting.sh`도 오류 없이 끝난다.
- 합성 재현(`05b_pcapsplitter_repro.py`): UDP flow N개 뒤에 flow 0의 패킷 하나와 무관한 패킷 하나를 넣는다.

| N | direction | p_option | exit_code | cannot_open | files | packets_in | packets_written |
|---|---|---|---|---|---|---|---|
| 100 | same |  | 0 | False | 101 | 102 | 102 |
| 100 | reversed |  | 0 | False | 101 | 102 | 102 |
| 240 | same |  | 0 | False | 241 | 242 | 242 |
| 240 | reversed |  | 0 | False | 241 | 242 | 242 |
| 245 | same |  | 0 | False | 246 | 247 | 247 |
| 245 | reversed |  | 0 | False | 246 | 247 | 247 |
| 248 | same |  | 0 | False | 249 | 250 | 250 |
| 248 | reversed |  | 0 | False | 249 | 250 | 250 |
| 249 | same |  | 0 | False | 250 | 251 | 251 |
| 249 | reversed |  | 0 | False | 250 | 251 | 251 |
| 250 | same |  | 0 | False | 251 | 252 | 252 |
| 250 | reversed |  | 0 | False | 251 | 252 | 252 |
| 251 | same |  | 0 | False | 252 | 253 | 253 |
| 251 | reversed |  | 0 | True | 251 | 253 | 251 |
| 252 | same |  | 0 | False | 253 | 254 | 254 |
| 252 | reversed |  | 0 | True | 252 | 254 | 252 |
| 255 | same |  | 0 | False | 256 | 257 | 257 |
| 255 | reversed |  | 0 | True | 255 | 257 | 255 |
| 260 | same |  | 0 | False | 261 | 262 | 262 |
| 260 | reversed |  | 0 | True | 260 | 262 | 260 |
| 400 | same |  | 0 | False | 401 | 402 | 402 |
| 400 | reversed |  | 0 | True | 400 | 402 | 400 |
| 400 | reversed | -p 1000 | 0 | True | 400 | 402 | 400 |

- netFound의 `2_pcap_splitting.sh`는 PcapSplitter를 이 설정 그대로 부르므로, '원본 실행' 행이 netFound의 실제 동작이다. 다만 손실 위치는 이 결함이 처음 일어난 시점에 따라 정해진다.
- TOW-IDS 1b는 이 결함의 영향을 받지 않았다. flow 파일 수가 dump당 dump1 31, dump2 29개로 250개 이하라서 파일이 닫히지 않는다. 1b의 ② 1:1 매핑 검사(각 ① 패킷이 정확히 한 flow 파일에 있음)도 모두 통과했다(`results/01b_netfound_funnel/02_mapping_checks.csv`).

| view | stem | role | attack | name | records | split_not_written | split_not_written_malicious |
|---|---|---|---|---|---|---|---|
| V0 | c06 | test | Nmap sS | Ethernet-Standstill-University-Emergency-Nmap_sS_p49000_50000_MACSpoofing_IPSpoofing_vlan4 | 844,212 | 52 | 0 |
| V0 | c07 | test | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_MACSpoofing_vlan3_1 | 593,034 | 498,253 | 130,181 |
| V0 | c08 | test | Nmap sF | Ethernet-Standstill-University-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3 | 55,258 | 37,525 | 1,489 |
| V1 | c07 | test | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_MACSpoofing_vlan3_1 | 353,961 | 314,028 | 130,181 |
| V1 | c08 | test | Nmap sF | Ethernet-Standstill-University-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3 | 27,588 | 19,508 | 1,489 |
| V1 | c17 | train |  | Benign-Standstill-University-NA-IgnitionOff_FailedUpdate | 1,132,835 | 74,324 | 0 |
| V1 | c24 | attack_extra | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_MACSpoofing_vlan3_3 | 377,709 | 344,091 | 130,352 |
| V1 | c25 | attack_extra | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_p49000_50000_IPSpoofing_vlan3 | 43,099 | 18,658 | 945 |
| V1 | c26 | attack_extra | Nmap sS | Ethernet-Standstill-University-IVI-Nmap_sS_MACSpoofing_IPSpoofing_InvalidIP_vlan3 | 505,404 | 479,854 | 192,541 |
| V1 | c27 | attack_extra | Nmap sS | Ethernet-Standstill-University-IVI-Nmap_sS_p49000_50000_vlan3 | 45,257 | 11,425 | 1,494 |
| V2 | c06 | test | Nmap sS | Ethernet-Standstill-University-Emergency-Nmap_sS_p49000_50000_MACSpoofing_IPSpoofing_vlan4 | 438,949 | 38 | 0 |
| V2 | c07 | test | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_MACSpoofing_vlan3_1 | 369,809 | 314,433 | 130,181 |
| V2 | c08 | test | Nmap sF | Ethernet-Standstill-University-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3 | 29,379 | 19,509 | 1,489 |
| V2 | c17 | train |  | Benign-Standstill-University-NA-IgnitionOff_FailedUpdate | 1,321,702 | 76,842 | 0 |
| V2 | c24 | attack_extra | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_MACSpoofing_vlan3_3 | 395,262 | 344,499 | 130,352 |
| V2 | c25 | attack_extra | Nmap sA | Ethernet-Standstill-University-IVI-Nmap_sA_p49000_50000_IPSpoofing_vlan3 | 45,971 | 18,658 | 945 |
| V2 | c26 | attack_extra | Nmap sS | Ethernet-Standstill-University-IVI-Nmap_sS_MACSpoofing_IPSpoofing_InvalidIP_vlan3 | 527,492 | 480,324 | 192,541 |
| V2 | c27 | attack_extra | Nmap sS | Ethernet-Standstill-University-IVI-Nmap_sS_p49000_50000_vlan3 | 48,895 | 11,734 | 1,494 |

- 진단 실행(`02b_netfound_fixsplit.py`, **원본 동작 아님**): V2에서 ②만 같은 의미의 5-tuple 분할기(`cc_common.split_connections`, 파일을 닫았다 다시 열지 않음)로 바꾸고 ③④는 원본을 실행했다. 표의 `netFound 분할 보정 [원본 동작 아님]` 행이다.

## 5. netFound 정보 손실 (생존율과 별개)

- 대상은 ③까지 남은 패킷과 flow다. `run=nf`는 원본, `nf_fixsplit`은 분할 보정 진단이다.
- **방향 구분 불가 flow**: 실제 IPv6 주소는 2개인데 앞 32비트가 같아 1개가 된 flow다. Tokenize는 IP 집합 크기 1에서 첫 패킷 출발지를 내부로 두므로 모든 패킷이 같은 방향이 된다(`Tokenize.py:280-292`). TCP flow는 상대 seq/ack 기준(`3_field_extraction.cpp:250-265`)도 깨진다.
- **확장 헤더**: 첫 패킷의 IPv6 next header가 6/17/1이 아니면 프로토콜 바이트만 있는 파일이 생기고 flow 전체가 버려진다(`exthdr_dropped`). 중간에 나오면 거기서 잘린다(`cut`).
- `gt2ip_flows_dropped_at_tokenize`: IP가 2개를 넘어 Tokenize가 버린 flow(대부분 misc 파일).

| view | run | set | ipv6_addresses | ipv6_after_32bit_truncation | flows_extracted | dir_lost_flows | dir_lost_tcp_flows | dir_lost_packets | dir_lost_malicious | dir_lost_malicious_tokenized | exthdr_dropped_flows | exthdr_dropped_packets | cut_flows | cut_packets | gt2ip_flows_dropped_at_tokenize | icmpv6_dropped_at_filter | icmpv6_dropped_at_filter_malicious | split_not_written | split_not_written_malicious |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| V2 | nf | (a) eval_a_xspur | 57 | 33 | 5,011 | 4,221 | 3,974 | 308,729 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 4,101 | 18 | 333,980 | 131,670 |
| V2 | nf | (b) eval_b_session | 57 | 33 | 3,874 | 3,479 | 3,360 | 156,395 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 2,746 | 18 | 333,980 | 131,670 |
| V2 | nf | train | 55 | 35 | 2,201 | 1,389 | 1,103 | 1,035,365 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7,002 | 0 | 76,842 | 0 |
| V2 | nf | val | 51 | 31 | 356 | 194 | 140 | 123,119 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 866 | 0 | 0 | 0 |
| V2 | nf | eval_attack_extra | 55 | 32 | 8,009 | 7,540 | 7,418 | 153,186 | 8,603 | 8,585 | 0 | 0 | 0 | 0 | 0 | 3,282 | 23 | 855,215 | 325,332 |
| V2 | nf | (a)(b) Nmap sS | 50 | 30 | 2,177 | 2,101 | 2,077 | 90,447 | 2,002 | 2,002 | 0 | 0 | 0 | 0 | 0 | 1,228 | 4 | 38 | 0 |
| V2 | nf | (a)(b) Nmap sA | 54 | 31 | 793 | 713 | 687 | 12,439 | 484 | 484 | 0 | 0 | 0 | 0 | 0 | 703 | 3 | 314,433 | 130,181 |
| V2 | nf | (a)(b) Nmap sF | 48 | 31 | 487 | 408 | 391 | 2,566 | 220 | 220 | 0 | 0 | 0 | 0 | 0 | 60 | 0 | 19,509 | 1,489 |
| V2 | nf | (a)(b) ReplaceRTP | 53 | 31 | 164 | 86 | 60 | 24,978 | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 372 | 11 | 0 | 0 |
| V2 | nf | (a)(b) RestAPI crash | 53 | 32 | 253 | 171 | 145 | 25,965 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 383 | 0 | 0 | 0 |
| V2 | nf_fixsplit | (a) eval_a_xspur | 57 | 33 | 136,752 | 135,962 | 135,706 | 500,777 | 134,407 | 134,407 | 0 | 0 | 0 | 0 | 0 | 4,101 | 18 | 0 | 0 |
| V2 | nf_fixsplit | (b) eval_b_session | 57 | 33 | 135,615 | 135,220 | 135,092 | 348,443 | 134,407 | 134,407 | 0 | 0 | 0 | 0 | 0 | 2,746 | 18 | 0 | 0 |
| V2 | nf_fixsplit | train | 55 | 35 | 2,289 | 1,473 | 1,185 | 1,065,404 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7,002 | 0 | 0 | 0 |
| V2 | nf_fixsplit | val | 51 | 31 | 356 | 194 | 140 | 123,119 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 866 | 0 | 0 | 0 |
| V2 | nf_fixsplit | eval_attack_extra | 55 | 32 | 333,367 | 332,897 | 332,750 | 634,875 | 333,935 | 333,917 | 0 | 0 | 0 | 0 | 0 | 3,282 | 23 | 0 | 0 |
| V2 | nf_fixsplit | (a)(b) Nmap sS | 50 | 30 | 2,177 | 2,101 | 2,077 | 90,485 | 2,002 | 2,002 | 0 | 0 | 0 | 0 | 0 | 1,228 | 4 | 0 | 0 |
| V2 | nf_fixsplit | (a)(b) Nmap sA | 54 | 31 | 131,006 | 130,926 | 130,899 | 197,376 | 130,665 | 130,665 | 0 | 0 | 0 | 0 | 0 | 703 | 3 | 0 | 0 |
| V2 | nf_fixsplit | (a)(b) Nmap sF | 51 | 31 | 2,015 | 1,936 | 1,911 | 9,639 | 1,709 | 1,709 | 0 | 0 | 0 | 0 | 0 | 60 | 0 | 0 | 0 |
| V2 | nf_fixsplit | (a)(b) ReplaceRTP | 53 | 31 | 164 | 86 | 60 | 24,978 | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 372 | 11 | 0 | 0 |
| V2 | nf_fixsplit | (a)(b) RestAPI crash | 53 | 32 | 253 | 171 | 145 | 25,965 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 383 | 0 | 0 | 0 |
| V1 | nf | (a) eval_a_xspur | 57 | 33 | 4,976 | 4,199 | 3,958 | 287,103 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 4,065 | 18 | 333,536 | 131,670 |
| V1 | nf | (b) eval_b_session | 57 | 33 | 3,857 | 3,462 | 3,344 | 156,179 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 2,730 | 18 | 333,536 | 131,670 |
| V1 | nf | train | 54 | 34 | 2,138 | 1,366 | 1,098 | 960,947 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 6,461 | 0 | 74,324 | 0 |
| V1 | nf | val | 51 | 31 | 336 | 187 | 140 | 98,470 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 824 | 0 | 0 | 0 |
| V1 | nf | eval_attack_extra | 55 | 32 | 7,993 | 7,524 | 7,402 | 153,095 | 8,603 | 8,585 | 0 | 0 | 0 | 0 | 0 | 3,258 | 23 | 854,028 | 325,332 |
| V1 | nf | (a)(b) Nmap sS | 50 | 30 | 2,177 | 2,101 | 2,077 | 90,401 | 2,002 | 2,002 | 0 | 0 | 0 | 0 | 0 | 1,227 | 4 | 0 | 0 |
| V1 | nf | (a)(b) Nmap sA | 54 | 31 | 793 | 713 | 687 | 12,437 | 484 | 484 | 0 | 0 | 0 | 0 | 0 | 702 | 3 | 314,028 | 130,181 |
| V1 | nf | (a)(b) Nmap sF | 48 | 31 | 487 | 408 | 391 | 2,566 | 220 | 220 | 0 | 0 | 0 | 0 | 0 | 60 | 0 | 19,508 | 1,489 |
| V1 | nf | (a)(b) ReplaceRTP | 53 | 31 | 164 | 86 | 60 | 24,978 | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 358 | 11 | 0 | 0 |
| V1 | nf | (a)(b) RestAPI crash | 53 | 32 | 236 | 154 | 129 | 25,797 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 383 | 0 | 0 | 0 |
| V0 | nf | (a) eval_a_xspur | 57 | 33 | 5,011 | 4,221 | 3,974 | 584,388 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 8,112 | 18 | 535,830 | 131,670 |
| V0 | nf | (b) eval_b_session | 57 | 33 | 3,874 | 3,479 | 3,360 | 309,819 | 2,737 | 2,737 | 0 | 0 | 0 | 0 | 0 | 5,436 | 18 | 535,830 | 131,670 |
| V0 | nf | (a)(b) Nmap sS | 50 | 30 | 2,177 | 2,101 | 2,077 | 178,832 | 2,002 | 2,002 | 0 | 0 | 0 | 0 | 0 | 2,451 | 4 | 52 | 0 |
| V0 | nf | (a)(b) Nmap sA | 54 | 31 | 793 | 713 | 687 | 24,392 | 484 | 484 | 0 | 0 | 0 | 0 | 0 | 1,390 | 3 | 498,253 | 130,181 |
| V0 | nf | (a)(b) Nmap sF | 48 | 31 | 487 | 408 | 391 | 4,912 | 220 | 220 | 0 | 0 | 0 | 0 | 0 | 120 | 0 | 37,525 | 1,489 |
| V0 | nf | (a)(b) ReplaceRTP | 53 | 31 | 164 | 86 | 60 | 49,930 | 26 | 26 | 0 | 0 | 0 | 0 | 0 | 709 | 11 | 0 | 0 |
| V0 | nf | (a)(b) RestAPI crash | 53 | 32 | 253 | 171 | 145 | 51,753 | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 766 | 0 | 0 | 0 |

## 6. 다른 FM (ET-BERT, YaTC, NetMamba)

- flow 분할: `cc_common.split_connections`(양방향 5-tuple, TCP/UDP; 나머지는 misc 파일 하나). **근사**다. 원래 도구는 SplitCap(ET-BERT), ShieldGPT splitter(NetMamba)이고 YaTC는 분할기가 없다.
  1c는 PcapSplitter를 썼지만 CarDS에서는 4.3의 중단 때문에 쓰지 않았다.
- YaTC·NetMamba는 flow 파일마다 원본 함수를 실행했다(앞 5패킷 pcap, 그리고 6–2000패킷 flow는 전체 파일로도 실행해 결과가 같은지 확인).

| view | flows | yatc_ok | yatc_first5_only_false | netmamba_ok | netmamba_first5_only_false | netmamba_zero_slot_rule_mismatch | full_run_flows |
|---|---|---|---|---|---|---|---|
| V1 | 472,656 | 1 | 0 | 472,656 | 0 | 0 | 5,334 |
| V2 | 472,792 | 1 | 0 | 472,792 | 0 | 0 | 5,419 |

- YaTC 예외(V2+V1): {"exception: IndexError": 945446}. 원본 `MFR_generator`는 첫 예외에서 멈추므로 **원본 그대로 실행하면 CarDS에서 이미지가 하나도 만들어지지 않는다.** 아래 '원본' 행은 예외가 난 flow만 건너뛰었을 때의 값이다.
- NetMamba: 0 슬롯 수가 규칙(앞 5패킷 중 IPv4가 아닌 패킷)과 다른 flow 수는 위 표의 `netmamba_zero_slot_rule_mismatch`다.

### 6.1 V2

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| YaTC | TCP/UDP connection flow (approx) | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| YaTC | 원본: read_MFR_bytes 예외 없는 flow | 12 (0.00%) | 0 (0.00%) | 12 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| YaTC | 원본: + 앞 5패킷 | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| YaTC | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 12,133 (0.58%) | 134,389 (86.13%) | 6,666 (0.53%) | 134,389 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 9 (0.04%) | 4 (80.00%) |
| NetMamba | five-tuple flow (approx) | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| NetMamba | 원본: 앞 5패킷 중 0 아닌 슬롯(IPv4) | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| NetMamba | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 12,133 (0.58%) | 134,389 (86.13%) | 6,666 (0.53%) | 134,389 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 9 (0.04%) | 4 (80.00%) |
| NetMamba | augment [기본 설정 아님]: 모든 IPv4 패킷 | 12 (0.00%) | 0 (0.00%) | 12 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT | cleaning filter (approx) | 2,024,053 (96.44%) | 23,575 (15.11%) | 1,214,651 (96.05%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | packet-level: cleaned packets | 2,024,053 (96.44%) | 23,575 (15.11%) | 1,214,651 (96.05%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | flow-level: + TCP/UDP flow (approx) | 1,987,666 (94.71%) | 23,575 (15.11%) | 1,190,685 (94.16%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | flow-level: + flow >= 3 packets | 1,987,336 (94.69%) | 21,572 (13.83%) | 1,190,620 (94.15%) | 21,572 (13.83%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 4 (80.00%) |
| ET-BERT | flow-level: + 앞 5패킷 | 10,665 (0.51%) | 7 (0.00%) | 5,794 (0.46%) | 7 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 4 (0.02%) | 3 (60.00%) |
| ET-BERT | pre-training corpus: TCP only | 145,004 (6.91%) | 2,007 (1.29%) | 83,563 (6.61%) | 2,007 (1.29%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 5 (100.00%) |

### 6.2 V1

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| YaTC | TCP/UDP connection flow (approx) | 1,926,150 (99.79%) | 155,975 (99.97%) | 1,164,006 (99.76%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| YaTC | 원본: read_MFR_bytes 예외 없는 flow | 12 (0.00%) | 0 (0.00%) | 12 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| YaTC | 원본: + 앞 5패킷 | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| YaTC | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 11,535 (0.60%) | 134,391 (86.13%) | 6,202 (0.53%) | 134,391 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 10 (0.05%) | 5 (100.00%) |
| NetMamba | five-tuple flow (approx) | 1,926,150 (99.79%) | 155,975 (99.97%) | 1,164,006 (99.76%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |
| NetMamba | 원본: 앞 5패킷 중 0 아닌 슬롯(IPv4) | 5 (0.00%) | 0 (0.00%) | 5 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| NetMamba | IPv6 처리 가정 상한 [원본 동작 아님]: 앞 5패킷 | 11,535 (0.60%) | 134,391 (86.13%) | 6,202 (0.53%) | 134,391 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 10 (0.05%) | 5 (100.00%) |
| NetMamba | augment [기본 설정 아님]: 모든 IPv4 패킷 | 12 (0.00%) | 0 (0.00%) | 12 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) |
| ET-BERT | cleaning filter (approx) | 1,920,039 (99.47%) | 23,575 (15.11%) | 1,159,961 (99.41%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | packet-level: cleaned packets | 1,920,039 (99.47%) | 23,575 (15.11%) | 1,159,961 (99.41%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | flow-level: + TCP/UDP flow (approx) | 1,919,967 (99.47%) | 23,575 (15.11%) | 1,159,905 (99.41%) | 23,575 (15.11%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 5 (100.00%) |
| ET-BERT | flow-level: + flow >= 3 packets | 1,919,652 (99.45%) | 21,572 (13.83%) | 1,159,858 (99.41%) | 21,572 (13.83%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 21,568 (99.75%) | 4 (80.00%) |
| ET-BERT | flow-level: + 앞 5패킷 | 10,525 (0.55%) | 9 (0.01%) | 5,756 (0.49%) | 9 (0.01%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 5 (0.02%) | 4 (80.00%) |
| ET-BERT | pre-training corpus: TCP only | 133,329 (6.91%) | 2,007 (1.29%) | 83,426 (7.15%) | 2,007 (1.29%) | 2,002 (99.80%) | 0 (0.00%) | 0 (0.00%) | 0 (0.00%) | 5 (100.00%) |

ET-BERT 정리 필터 제거 사유 (패킷 수, 중복 포함):

| view | reason | benign | malicious |
|---|---|---|---|
| V1 | arp | 0 | 54 |
| V1 | dhcp | 12 | 14 |
| V1 | dhcpv6 | 0 | 14 |
| V1 | dns_mdns | 13 | 82 |
| V1 | frame_len_le_80 | 27,425 | 264,841 |
| V1 | icmp | 0 | 0 |
| V1 | icmpv6 | 14,665 | 77 |
| V1 | igmp | 0 | 12 |
| V1 | llmnr | 0 | 7 |
| V1 | nbns | 0 | 7 |
| V1 | ntp | 0 | 7 |
| V1 | stun | 0 | 7 |
| V2 | arp | 2 | 54 |
| V2 | dhcp | 12 | 14 |
| V2 | dhcpv6 | 0 | 14 |
| V2 | dns_mdns | 13 | 82 |
| V2 | frame_len_le_80 | 346,033 | 264,841 |
| V2 | icmp | 0 | 0 |
| V2 | icmpv6 | 15,324 | 77 |
| V2 | igmp | 0 | 12 |
| V2 | llmnr | 0 | 7 |
| V2 | nbns | 0 | 7 |
| V2 | ntp | 0 | 7 |
| V2 | stun | 0 | 7 |

- ET-BERT 헤더 오프셋: `[76:]`은 VLAN 없는 IPv4 Ethernet 기준(14 + 20 + 포트 4 B)이다. CarDS에서 남는 패킷은 거의 모두 VLAN 태그가 있거나 IPv6라서 포트(그리고 IPv6 목적지 주소)가 남는다. 이것은 C2 지름길 검증에서 따로 다룬다.

## 7. flow 앞부분 제한의 영향 (V2, connection flow 앞 N패킷)

- 6절의 5-tuple flow에서 각 flow의 앞 N패킷만 남길 때 생존 비율이다. netFound의 실제 제한은 burst 단위(default 12 burst × 6, larger 64 × 8)라서 4절이 실제 값이다.

| model | rule | (a) eval_a_xspur benign | (a) eval_a_xspur malicious | (b) eval_b_session benign | (b) eval_b_session malicious | (a)(b) Nmap sS malicious | (a)(b) Nmap sA malicious | (a)(b) Nmap sF malicious | (a)(b) ReplaceRTP malicious | (a)(b) RestAPI crash malicious |
|---|---|---|---|---|---|---|---|---|---|---|
| front | connection flow 앞 5패킷 | 12,133 (0.58%) | 134,389 (86.13%) | 6,666 (0.53%) | 134,389 (86.13%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 9 (0.04%) | 4 (80.00%) |
| front | connection flow 앞 12패킷 | 26,269 (1.25%) | 134,399 (86.14%) | 14,098 (1.11%) | 134,399 (86.14%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 18 (0.08%) | 5 (100.00%) |
| front | connection flow 앞 72패킷 | 118,108 (5.63%) | 134,413 (86.15%) | 62,841 (4.97%) | 134,413 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 32 (0.15%) | 5 (100.00%) |
| front | connection flow 앞 512패킷 | 387,037 (18.44%) | 134,413 (86.15%) | 214,693 (16.98%) | 134,413 (86.15%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 32 (0.15%) | 5 (100.00%) |
| front | connection flow 전체 | 1,994,478 (95.03%) | 155,975 (99.97%) | 1,195,195 (94.51%) | 155,975 (99.97%) | 2,002 (99.80%) | 130,665 (99.98%) | 1,709 (100.00%) | 21,594 (99.88%) | 5 (100.00%) |

### 7.1 malicious가 있는 flow (test, V2)

| attack | flow_type | flows | malicious | packets | mal_pos_min | mal_pos_max | mal_t_offset_s_max | first5 | nf_default | nf_larger | nf_fix_default | nf_fix_larger | etbert_flow5 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Nmap sA | benign과 섞인 flow | 407 | 407 | 814 | 0 | 0 | 0.000 | 407 | 2 | 2 | 407 | 407 | 0 |
| Nmap sA | misc 파일(TCP/UDP 아님) | 1 | 21 | 16,190 | 278 | 2,641 | 1.846 | 0 | 0 | 0 | 0 | 0 | 0 |
| Nmap sA | 공격만 있는 flow(새 5-tuple) | 130,258 | 130,258 | 130,258 | 0 | 0 | 0.000 | 130,258 | 482 | 482 | 130,258 | 130,258 | 0 |
| Nmap sF | benign과 섞인 flow | 293 | 293 | 586 | 0 | 0 | 0.000 | 293 | 38 | 38 | 293 | 293 | 0 |
| Nmap sF | 공격만 있는 flow(새 5-tuple) | 1,416 | 1,416 | 1,416 | 0 | 0 | 0.000 | 1,416 | 182 | 182 | 1,416 | 1,416 | 0 |
| Nmap sS | misc 파일(TCP/UDP 아님) | 1 | 4 | 32,822 | 1,984 | 22,533 | 13.704 | 0 | 0 | 0 | 0 | 0 | 0 |
| Nmap sS | 공격만 있는 flow(새 5-tuple) | 2,002 | 2,002 | 2,002 | 0 | 0 | 0.000 | 2,002 | 2,002 | 2,002 | 2,002 | 2,002 | 0 |
| ReplaceRTP | benign과 섞인 flow | 1 | 21,568 | 333,294 | 0 | 181,218 | 0.000 | 4 | 5 | 6 | 5 | 6 | 4 |
| ReplaceRTP | misc 파일(TCP/UDP 아님) | 1 | 27 | 9,125 | 2,695 | 6,758 | 18.524 | 0 | 0 | 0 | 0 | 0 | 0 |
| ReplaceRTP | 공격만 있는 flow(새 5-tuple) | 1 | 26 | 26 | 0 | 25 | 0.000 | 5 | 26 | 26 | 26 | 26 | 0 |
| RestAPI crash | benign과 섞인 flow | 2 | 5 | 10 | 0 | 6 | 0.000 | 4 | 5 | 5 | 5 | 5 | 3 |

benign과 섞인 flow (malicious 많은 순, 최대 10개):

| attack | file | packets | malicious | mal_pos_min | mal_pos_max | mal_t_offset_s | mal_first5 | mal_nf_default | mal_nf_larger | mal_nf_fix_default | mal_nf_fix_larger |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ReplaceRTP | c05-connection-0000000.pcap | 333,294 | 21,568 | 0 | 181,218 | 0.000 | 4 | 5 | 6 | 5.000 | 6.000 |
| ReplaceRTP | c05-misc.pcap | 9,125 | 27 | 2,695 | 6,758 | 18.524 | 0 | 0 | 0 | 0.000 | 0.000 |
| Nmap sA | c07-misc.pcap | 16,190 | 21 | 278 | 2,641 | 1.846 | 0 | 0 | 0 | 0.000 | 0.000 |
| RestAPI crash | c09-connection-0000138.pcap | 8 | 4 | 0 | 6 | 0.000 | 3 | 4 | 4 | 4.000 | 4.000 |
| Nmap sS | c06-misc.pcap | 32,822 | 4 | 1,984 | 22,533 | 13.704 | 0 | 0 | 0 | 0.000 | 0.000 |
| Nmap sF | c08-connection-0000547.pcap | 2 | 1 | 0 | 0 | 0.000 | 1 | 0 | 0 | 1.000 | 1.000 |
| Nmap sF | c08-connection-0000549.pcap | 2 | 1 | 0 | 0 | 0.000 | 1 | 0 | 0 | 1.000 | 1.000 |
| Nmap sF | c08-connection-0000559.pcap | 2 | 1 | 0 | 0 | 0.000 | 1 | 0 | 0 | 1.000 | 1.000 |
| Nmap sF | c08-connection-0000560.pcap | 2 | 1 | 0 | 0 | 0.000 | 1 | 0 | 0 | 1.000 | 1.000 |
| Nmap sF | c08-connection-0000570.pcap | 2 | 1 | 0 | 0 | 0.000 | 1 | 0 | 0 | 1.000 | 1.000 |

## 8. TOW-IDS 1b(C_D, C_R)와 CarDS(Nmap, ReplaceRTP) 비교 (netFound)

- TOW-IDS: `results/01b_netfound_funnel`의 test split. C_D는 새 flow(공격만 있는 5-tuple), C_R은 기존 Normal flow에 섞인다.
- CarDS: V2 test(eval (b)의 공격 trace). `flow_type`은 malicious 패킷이 속한 connection flow 종류별 수다.
  Nmap의 'benign과 섞인 flow'는 대부분 탐색 패킷 1개(malicious)와 대상의 응답 1개(benign 라벨)로 된 2패킷 flow다(7.1). TOW-IDS C_R처럼 긴 정상 flow에 섞인 경우는 ReplaceRTP다.

| dataset | attack | flow_type | malicious | filter | split | tokenize_default | tokenize_larger | fixsplit_tokenize_default | fixsplit_tokenize_larger | first5_connection |
|---|---|---|---|---|---|---|---|---|---|---|
| TOW-IDS dump1 test | C_D | {"attack-only flow (separate 5-tuple)": "1 flows / 85,466 pkts"} | 85,466 | 85,466 | 85,466 | 72 | 456 | <NA> | <NA> | <NA> |
| TOW-IDS dump1 test | C_R | {"mixed with Normal": "26 flows / 29,847 pkts"} | 29,847 | 29,847 | 29,847 | 0 | 0 | <NA> | <NA> | <NA> |
| TOW-IDS dump2 test | C_D | {"attack-only flow (separate 5-tuple)": "1 flows / 41,203 pkts"} | 41,203 | 41,203 | 41,203 | 72 | 120 | <NA> | <NA> | <NA> |
| TOW-IDS dump2 test | C_R | {"mixed with Normal": "26 flows / 29,847 pkts"} | 29,847 | 29,847 | 29,847 | 0 | 0 | <NA> | <NA> | <NA> |
| CarDS test (V2) | Nmap sS | {"misc 파일(TCP/UDP 아님)": "1 flows / 4 pkts", "공격만 있는 flow(새 5-tuple)": "2002 flows / 2,002 pkts"} | 2,006 | 2,002 | 2,002 | 2,002 | 2,002 | 2,002 | 2,002 | 2,002 |
| CarDS test (V2) | Nmap sA | {"benign과 섞인 flow": "407 flows / 407 pkts", "misc 파일(TCP/UDP 아님)": "1 flows / 21 pkts", "공격만 있는 flow(새 5-tuple)": "130258 flows / 130,258 pkts"} | 130,686 | 130,665 | 484 | 484 | 484 | 130,665 | 130,665 | 130,665 |
| CarDS test (V2) | Nmap sF | {"benign과 섞인 flow": "293 flows / 293 pkts", "공격만 있는 flow(새 5-tuple)": "1416 flows / 1,416 pkts"} | 1,709 | 1,709 | 220 | 220 | 220 | 1,709 | 1,709 | 1,709 |
| CarDS test (V2) | ReplaceRTP | {"benign과 섞인 flow": "1 flows / 21,568 pkts", "misc 파일(TCP/UDP 아님)": "1 flows / 27 pkts", "공격만 있는 flow(새 5-tuple)": "1 flows / 26 pkts"} | 21,621 | 21,594 | 21,594 | 31 | 32 | 31 | 32 | 9 |
| CarDS test (V2) | RestAPI crash | {"benign과 섞인 flow": "2 flows / 5 pkts"} | 5 | 5 | 5 | 5 | 5 | 5 | 5 | 4 |

## 9. V0 진단: 원본 pcapng를 그대로 netFound에 넣을 때 (default, (a)(b))

- Rx/Tx 쌍의 benign 프레임이 flow 안에 두 번 들어가고, DoIP 패킷은 보정 전 timestamp(2026-03-12)를 갖는다.

| view | set | cls | 0 input | 1 filter | 2 split | 3 extract | 4 tokenize/default |
|---|---|---|---|---|---|---|---|
| V2 | (a) eval_a_xspur | benign | 2,098,710 (100.00%) | 1,994,478 (95.03%) | 1,792,168 (85.39%) | 1,792,168 (85.39%) | 51,485 (2.45%) |
| V2 | (a) eval_a_xspur | malicious | 156,027 (100.00%) | 155,975 (99.97%) | 24,305 (15.58%) | 24,305 (15.58%) | 2,742 (1.76%) |
| V2 | (b) eval_b_session | benign | 1,264,579 (100.00%) | 1,195,195 (94.51%) | 992,885 (78.52%) | 992,885 (78.52%) | 23,658 (1.87%) |
| V2 | (b) eval_b_session | malicious | 156,027 (100.00%) | 155,975 (99.97%) | 24,305 (15.58%) | 24,305 (15.58%) | 2,742 (1.76%) |
| V2 | (a)(b) Nmap sS | malicious | 2,006 (100.00%) | 2,002 (99.80%) | 2,002 (99.80%) | 2,002 (99.80%) | 2,002 (99.80%) |
| V2 | (a)(b) Nmap sA | malicious | 130,686 (100.00%) | 130,665 (99.98%) | 484 (0.37%) | 484 (0.37%) | 484 (0.37%) |
| V2 | (a)(b) Nmap sF | malicious | 1,709 (100.00%) | 1,709 (100.00%) | 220 (12.87%) | 220 (12.87%) | 220 (12.87%) |
| V2 | (a)(b) ReplaceRTP | malicious | 21,621 (100.00%) | 21,594 (99.88%) | 21,594 (99.88%) | 21,594 (99.88%) | 31 (0.14%) |
| V2 | (a)(b) RestAPI crash | malicious | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) |
| V0 | (a) eval_a_xspur | benign | 4,016,763 (100.00%) | 3,908,447 (97.30%) | 3,504,287 (87.24%) | 3,504,287 (87.24%) | 82,300 (2.05%) |
| V0 | (a) eval_a_xspur | malicious | 156,027 (100.00%) | 155,975 (99.97%) | 24,305 (15.58%) | 24,305 (15.58%) | 2,742 (1.76%) |
| V0 | (b) eval_b_session | benign | 2,429,877 (100.00%) | 2,357,742 (97.03%) | 1,953,582 (80.40%) | 1,953,582 (80.40%) | 39,447 (1.62%) |
| V0 | (b) eval_b_session | malicious | 156,027 (100.00%) | 155,975 (99.97%) | 24,305 (15.58%) | 24,305 (15.58%) | 2,742 (1.76%) |
| V0 | (a)(b) Nmap sS | malicious | 2,006 (100.00%) | 2,002 (99.80%) | 2,002 (99.80%) | 2,002 (99.80%) | 2,002 (99.80%) |
| V0 | (a)(b) Nmap sA | malicious | 130,686 (100.00%) | 130,665 (99.98%) | 484 (0.37%) | 484 (0.37%) | 484 (0.37%) |
| V0 | (a)(b) Nmap sF | malicious | 1,709 (100.00%) | 1,709 (100.00%) | 220 (12.87%) | 220 (12.87%) | 220 (12.87%) |
| V0 | (a)(b) ReplaceRTP | malicious | 21,621 (100.00%) | 21,594 (99.88%) | 21,594 (99.88%) | 21,594 (99.88%) | 31 (0.14%) |
| V0 | (a)(b) RestAPI crash | malicious | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) | 5 (100.00%) |

## 10. 근사와 남은 점

- 근사: ET-BERT는 규칙 재현(tshark·SplitCap·flowcontainer 미설치, 시스템 패키지 설치 안 함). flowcontainer의 IPv6 지원은 가정이다. 다른 FM의 flow 분할은 5-tuple 분할기로 대신했다.
- 'IPv6 처리 가정 상한', 'augment', 'netFound 분할 보정' 행은 **원본 동작이 아니다**.
- 보정 timestamp(DoIP) 패킷: V0 178개 중 netFound default에 남은 것 154개, V1 459개 중 netFound default에 남은 것 339개, V2 459개 중 netFound default에 남은 것 339개. 모두 benign이다.
- PcapSplitter는 소스 없이 바이너리만 있다. 열린 파일 상한(250개)과 역방향 재열기 실패는 실측과 합성 pcap 재현으로 확인한 동작이다(4.3). 소스 코드와 최신 PcapPlusPlus 버전에서는 확인하지 않았다.
