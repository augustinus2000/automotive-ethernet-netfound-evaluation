# CARDS_PROBE — CarDS Ethernet trace 사전 확인

- 작성: 2026-10-15
- 재현:
  ```bash
  python repro/cards_probe/probe.py > results/cards_probe/probe_output.txt
  ```
  읽기 전용이며, 결과 원문은 `probe_output.txt`에 있다.
- CarDS 실험은 3단계와 1c단계가 끝난 뒤 시작한다. 이 문서는 그 전에 확인한 사실만 정리한 것이다.

## 대상과 범위

| 항목 | 내용 |
|---|---|
| 데이터 위치 | `~/tow_ids_sparse_exp/data/external/cards/` (프로젝트 밖) |
| | `curated.zip` 5.3 GB |
| | `nested_zips/{train,test}_Ethernet.zip`: train pcapng 48개(20.1 GB), test 28개(12.8 GB). 디렉터리 항목까지 세면 zip 항목 수는 58/38 |
| 확인한 trace | test 공격 `Ethernet-ReverseDriving-University-RearCamera-ReplaceRTP_3.pcapng` (852,879 packets) |
| | test 정상 `Benign-SlowDriving-University-NA-NA_2.pcapng` (256,163 packets) |
| 압축 해제 | 두 파일은 이전에 이미 풀려 있었다(`extracted/test/`). CRC32가 zip 항목과 같아서(`1bfce2e3`, `83056cb0`) **새로 풀지 않았다** |

## 1. 라벨 형식: 패킷 단위 라벨이 있음

- 두 파일의 블록은 SHB 1개, IDB 1개(linktype 1 = Ethernet, timestamp 해상도 µs), EPB(패킷)뿐이다. SHB와 IDB에는 옵션이 없다.
- **모든 EPB에 pcapng comment(option code 1)가 있다.** 필드는 6개로 고정이다.
  ```
  Interface: Eth 2 (Rear View Camera (GWE side))
  Direction: Tx
  Port: 1
  Propagation: ECU --> GWE (relayed)
  Origin: unknown
  Label: malicious
  ```
- `Label`의 값은 `benign` 또는 `malicious`이고, 공격 유형은 파일 이름에만 있다.

| trace | benign | malicious | malicious가 있는 인터페이스 |
|---|---|---|---|
| ReplaceRTP_3 | 831,258 | 21,621 (2.5%) | Eth 2(후방 카메라) 21,596, Eth 8 25 |
| Benign-SlowDriving_2 | 256,163 | 0 | — |

## 2. 같은 프레임이 Rx/Tx로 두 번 기록됨

- 게이트웨이(GWE)를 지나는 프레임이 받는 쪽(`Direction: Rx`, `received`)과 내보내는 쪽(`Direction: Tx`, `relayed`) 포트에서 각각 기록된다.
- Rx/Tx 개수: ReplaceRTP_3는 Rx 434,549 / Tx 418,330, Benign_2는 Rx 132,265 / Tx 123,898.
- 아래 3절의 이상 timestamp 패킷도 모두 Rx 다음에 Tx가 오는 쌍이다(예: idx 64161 Rx, 64162 Tx).
- 따라서 패킷 수, 비율, 속도 같은 지표를 계산할 때 **중복 관측을 어떻게 다룰지 정해야 한다.** Rx만 쓸지, Tx만 쓸지, 같은 프레임을 하나로 합칠지 셋 중 하나다(**결정 필요**).

## 3. "166일" 타임스탬프의 원인

- capinfos는 캡처 길이를 14,337,119 s(약 166일)로 보고한다. 하지만 실제 구조는 아래와 같다.

| trace | 주 timeline (UTC) | 길이 | 벗어난 패킷 |
|---|---|---|---|
| ReplaceRTP_3 | 2025-09-27 14:31:41.988 → 14:32:44.730 | 62.7 s | **8개**, 2026-03-12 13:01–13:03 UTC |
| Benign-SlowDriving_2 | 2025-02-15 18:00:22.871 → 18:01:22.924 | 60.1 s | **12개**, 2026-03-12 13:36–13:37 UTC |

- 벗어난 패킷은 모두 106바이트 VLAN(0x8100) 프레임이고, 라벨은 benign이며, Eth 6 또는 Eth 4에 있다. 2개(Rx/Tx)씩 나타난 직후 다음 패킷은 주 timeline으로 돌아온다.
- 따라서 **시계 점프나 여러 캡처를 이어붙인 것이 아니다.** 주 timeline 중간에 따로 떨어진 패킷 몇 개만 다른 시각을 갖는다.
- 그 시각(2026-03-12)은 zip 안 파일들의 수정 시각(2026-03-12 20:24–21:45, 시간대 표기 없음)과 같은 날이다. 그래서 **curation 과정에서 이 패킷들의 timestamp가 다시 찍혔을 가능성이 있다.** 이는 추정이며, 원인은 데이터 저자 확인이 필요하다.
- 처리 방향(안): 시간 기반 지표를 계산할 때 이 패킷들을 제외하거나 앞 패킷 시각으로 보정하는 규칙이 필요하다. 어느 쪽으로 할지 **결정 필요**.

## 4. curated 분류와 X-SPUR Table III 공격의 대응

- X-SPUR Table III의 Ethernet 공격 세 종류는 모두 curated의 **`ethernet` 분류**에 있다(파일 이름 기준).

| X-SPUR 공격 | curated 파일 이름 | train | test |
|---|---|---|---|
| Nmap SYN scan | `Ethernet-Standstill-*-Nmap_sS_*` (IP/MAC spoofing, vlan3/vlan4, 포트 49000–50000 변형) | 3 | 1 |
| Nmap ACK scan | `Ethernet-Standstill-IVI-Nmap_sA_*` | 2 | 1 |
| Nmap FIN scan | `Ethernet-Standstill-IVI-Nmap_sF_p49000_50000_IPSpoofing_vlan3` | **0** | 1 |
| RTP camera replacement | `Ethernet-ReverseDriving-University-RearCamera-ReplaceRTP_{2,3}` | 1 | 1 |
| IVI REST API crash | `Ethernet-Standstill-University-IVI-RestAPI_Crash_vlan3` | **0** | 1 |

- Nmap FIN scan과 REST API crash는 curated **train에 없고 test에만 있다.**
- 나머지 분류(`advanced`, `dos`, `fuzzing`, `replay`, `spoofing`, `uds`, `v_mode`; train 30개, test 18개)는 이름에 CAN 대상(CAN1/4/7/8, GearSwitch, IndicatorLeft, KeyFob 등)이 붙어 있다. 이 분류의 Ethernet trace에 `malicious` 패킷이 있는지는 열어 보지 않아 **확인 필요**하다.
- `benign` 분류는 train 12개, test 5개다.

## 5. 확인 필요 목록

1. Rx/Tx 중복 관측 처리 기준(2절).
2. 2026-03-12 timestamp 패킷의 원인과 처리 규칙(3절).
3. `ethernet` 외 분류의 Ethernet trace에 malicious 라벨이 있는지(4절).
4. CarDS 배포처(TU Darmstadt tudatalib)의 라이선스와 접근 조건. 자동 접근이 막혀 있어 확인하지 못했다.
