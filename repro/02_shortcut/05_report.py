"""Generate results/02_shortcut/SHORTCUT.md and manifest.json."""
import json
import platform
import subprocess
import sys

import numpy as np
import pandas as pd

import sc_common as S

O = S.OUT_DIR
K = S.K_FIXED
MAIN = [f"netFound_masked_kNN_k{K}", "netFound_masked_Mahalanobis", f"netFound_original_kNN_k{K}", "netFound_original_Mahalanobis",
        "packet_count_raw", "packet_count_abs_dev_from_train_median", "burst_count_raw", "burst_count_abs_dev_from_train_median",
        "duration_raw", "duration_abs_dev_from_train_median", "bytes_sum_raw", "dport_novelty",
        "metadata_all_Mahalanobis", f"metadata_all_kNN_k{K}", "metadata_no_count_Mahalanobis", f"metadata_no_count_kNN_k{K}"]
TASKS = ["overall", "C_D_vs_Normal", "C_R_vs_Normal"]


def md(df, fmt="{:.4f}"):
    cols = list(df.columns)
    out = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        out.append("| " + " | ".join("" if (isinstance(v, float) and pd.isna(v)) else (fmt.format(v) if isinstance(v, (float, np.floating)) else str(v))
                                      for v in r) + " |")
    return "\n".join(out)


def wide(met, protocol, test_set, scores, method=None):
    m = met[(met.protocol == protocol) & (met.test_set == test_set) & met.score.isin(scores)]
    if method:
        m = m[m.method == method]
    m = m.assign(val=m.apply(lambda r: f"{r.auroc:.4f} / {r.auprc:.4f}", axis=1))
    p = m.pivot_table(index=["method", "score"], columns="task", values="val", aggfunc="first").reindex(columns=TASKS).reset_index()
    p["score"] = pd.Categorical(p["score"], scores)
    p["method"] = pd.Categorical(p["method"], list(S.METHODS))
    return p.sort_values(["method", "score"]).reset_index(drop=True)


def main():
    met = pd.read_csv(O / "04_metrics.csv")
    cm = pd.read_csv(O / "04_count_matched.csv")
    dist = pd.read_csv(O / "04_distributions.csv")
    bcls = pd.read_csv(O / "04_boundary_by_class.csv")
    bfl = pd.read_csv(O / "04_boundary_by_flow.csv")
    oldc = pd.read_csv(O / "04_old_audit_comparison.csv")
    build = json.loads((O / "01_build_log.json").read_text())
    mchk = pd.read_csv(O / "02_mapping_checks.csv")
    cover = pd.read_csv(O / "02_packet_coverage.csv")
    lab = pd.read_csv(O / "02_old_label_comparison.csv")
    counts = pd.read_csv(O / "02_subflow_counts.csv")
    echk = pd.read_csv(O / "03_embedding_row_checks.csv")
    drv = pd.read_csv(O / "03_driver_validation.csv")

    sens_scores = [f"netFound_{pl}_kNN_k{k}" for pl in S.POOLINGS for k in S.K_SENS]
    sens = met[(met.protocol == "new") & (met.test_set == "pooled") & met.score.isin(sens_scores)]
    sens = sens.pivot_table(index=["method", "score"], columns="task", values="auroc").reindex(columns=TASKS).reset_index()
    sens["score"] = pd.Categorical(sens["score"], sens_scores)
    sens = sens.sort_values(["method", "score"])

    cmn = cm[(cm.protocol == "new") & (cm.test_set == "pooled") & (cm.method == "pktcap")][
        ["score", "task", "unmatched_auroc", "pair_weighted_auroc", "macro_auroc_counts_ge30", "counts_ge30", "counts_with_both",
         "pos_covered", "pos_total", "neg_covered", "neg_total"]]
    cmo = cm[(cm.protocol == "old") & (cm.method == "pktcap")][
        ["score", "task", "unmatched_auroc", "pair_weighted_auroc", "macro_auroc_counts_ge30", "counts_ge30", "pos_covered", "pos_total"]]
    d = dist[dist.split == "test"].assign(v=lambda x: x.apply(lambda r: f"{r['median']:.4g} [{r.q1:.4g}, {r.q3:.4g}]", axis=1))
    dist_t = d.pivot_table(index=["method", "cls"], columns="feature", values="v", aggfunc="first").reset_index()
    dist_n = d.pivot_table(index=["method", "cls"], columns="feature", values="subflows", aggfunc="first")["n_packets"].reset_index(name="subflows")
    dist_t = dist_t.merge(dist_n, on=["method", "cls"])
    split_counts = counts.pivot_table(index=["method", "dump", "split"], columns="attack_type", values="subflows", aggfunc="sum", fill_value=0).reset_index()

    fixed_single = wide(met, "new", "pooled", ["packet_count_raw", "burst_count_raw", "burst_count_abs_dev_from_train_median",
                                                "duration_raw", "duration_abs_dev_from_train_median", "dport_novelty"], "fixed12")
    lines = [
        "# SHORTCUT — subflow 방식에서 netFound 표현과 패킷 수 지름길 비교 (2단계)",
        "",
        "이 파일은 `repro/02_shortcut/run_all.sh`로 자동 생성된다. 손으로 고치지 말 것.",
        "",
        "## 설정",
        "",
        "- 입력: 1단계 netFound 필터 결과 pcap. ②③은 원본 스크립트로 다시 실행했고 1b의 추출 파일과 sha256이 모두 같음.",
        "- 분할: `repro/00_dataset/splits.assign_split`. subflow는 모든 패킷이 같은 split에 있을 때만 그 split, 아니면 `boundary`(평가에서 제외).",
        "- subflow 방식",
        "  - `pktcap`: `pre_process_src/Tokenize_subflow_meta_pktcap.py`를 **수정 없이** 기본값(12 burst / burst당 6 / stride 12 / 72 cap)으로 실행.",
        f"  - `fixed12`(대조): flow의 패킷을 시간순으로 정확히 {S.FIXED_N}개씩 자름(끝에 남는 {S.FIXED_N}개 미만은 버림). burst는 원본 규칙(방향 + 10 ms)으로 나누고 6개를 넘는 burst는 6개 이하 조각으로 나눔.",
        f"  - **`fixed12`는 subflow당 패킷 수만 통제한다. 시간 길이(duration)와 burst 구조(burst 수, burst당 패킷 수, IAT) 차이는 그대로 남아 있다** (5절 분포, 6절 단일 특징 baseline).",
        "- 라벨: subflow의 원본 packet_idx에서 다시 만듦. 공격 패킷이 1개 이상이면 공격, 공격 유형은 공격 패킷 다수 유형, 공격 비율 기록.",
        "- 임베딩: netFound-small(frozen), GPU 1개. `masked` = attention_mask 평균(주 결과), `original` = padding 포함 평균(`src/netFoundInference.py:66`). "
        f"`original`은 같은 subflow라도 배치 구성에 따라 값이 달라지므로(배치 1에서 예전 값과 cosine 최소 0.39) 예전 결과를 그대로 재현하는 배치 {S.ORIGINAL_POOLING_BATCH}, arrow 순서로 계산.",
        f"- 점수: memory = train split의 정상 subflow(dump1+dump2). kNN = cosine 거리 평균, **k = {K} 고정**(검증 구간에 공격이 없어 k를 고를 수 없음). 다른 k는 3절 민감도로만 보고. Mahalanobis = LedoitWolf.",
        "- baseline: packet count, burst count, duration, bytes 합(각각 원값과 train 정상 중앙값으로부터의 거리), dport 신규성(1 − train 정상에서의 빈도), 메타데이터 9개(`metadata_all`)와 count 관련 2개를 뺀 7개(`metadata_no_count`) 특징의 kNN·Mahalanobis.",
        "- 지표: AUROC / AUPRC. `overall` = 모든 공격 vs Normal, `C_D_vs_Normal`, `C_R_vs_Normal`. test = 두 dump의 test split 합(per-dump는 4절).",
        "",
        "subflow 수 (split별, 주 공격 유형별)",
        "",
        md(split_counts, "{:.0f}"),
        "",
        "## 1. 주 결과 (new 분할, test pooled) — AUROC / AUPRC",
        "",
        md(wide(met, "new", "pooled", MAIN)),
        "",
        "## 2. 패킷 수를 맞춘 비교 (pktcap, new 분할, test pooled)",
        "",
        "같은 packet count를 가진 정상·공격 subflow끼리만 AUROC를 계산. `pair_weighted` = (정상 수 × 공격 수) 가중 평균, `macro` = 클래스별 30개 이상인 count의 단순 평균. "
        "`pos_covered/pos_total` = 비교에 들어간 공격 subflow 비율. fixed12는 모든 subflow가 12패킷이므로 1절 AUROC가 곧 패킷 수를 맞춘 결과.",
        "",
        md(cmn),
        "",
        "- C_D: 패킷 수가 정상과 겹치는 C_D subflow가 1개뿐이라(`pos_covered` 1/1,763) C_D의 패킷 수 매칭 AUROC는 해석하지 않는다.",
        "- `pair_weighted`는 정상이 가장 많은 count=12 구간의 쌍이 대부분을 차지한다. count별 값은 `04_count_matched.csv`.",
        "",
        "## 3. k 민감도 (new 분할, test pooled, AUROC) — 참고용, k는 10으로 고정",
        "",
        md(sens),
        "",
        "## 4. dump별 결과 (new 분할) — AUROC / AUPRC",
        "",
        "### dump1 test",
        "",
        md(wide(met, "new", "dump1", MAIN[:6] + ["dport_novelty", "metadata_no_count_Mahalanobis"])),
        "",
        "### dump2 test",
        "",
        md(wide(met, "new", "dump2", MAIN[:6] + ["dport_novelty", "metadata_no_count_Mahalanobis"])),
        "",
        "## 5. 클래스별 분포 (test split, 중앙값 [Q1, Q3])",
        "",
        md(dist_t),
        "",
        "## 6. fixed12에서 단일 특징 baseline (new 분할, test pooled) — AUROC / AUPRC",
        "",
        "fixed12에서 packet count는 모두 12라 AUROC 0.5. burst 수·duration·dport는 남아 있는 구조 차이를 보여줌.",
        "",
        md(fixed_single),
        "",
        "- fixed12에서 subflow당 burst 수 중앙값은 Normal 12, C_R 7, C_D 2이고(5절), `burst_count_abs_dev_from_train_median` 하나로 overall AUROC가 계산된다(위 표). "
        "즉 fixed12에서는 패킷 수 대신 burst 수가 클래스와 함께 달라진다.",
        "- `*_raw` 점수는 값이 클수록 이상으로 본다. burst 수·duration처럼 공격 쪽 값이 더 작은 특징은 `*_raw` AUROC가 0에 가깝고, `*_abs_dev_from_train_median`이 방향과 무관한 점수다.",
        "",
        "## 7. 경계로 제외된 subflow",
        "",
        "### 클래스별",
        "",
        md(bcls),
        "",
        "### flow별 (flow 패킷률 오름차순; 저속 flow가 위)",
        "",
        "flow 하나에서 경계로 제외되는 subflow는 최대 4개로 관찰됐다(split 경계마다 걸치는 subflow가 많아야 1개씩). "
        "그래서 subflow가 적은 저속 flow일수록 제외 비율이 높다(아래 표 위쪽).",
        "",
        md(bfl[["method", "dump", "dport", "flow_pkt_per_s", "subflows", "boundary", "boundary_ratio", "median_duration_s"]], "{:.4g}"),
        "",
        "## 8. 예전 감사 수치와 비교",
        "",
        "`this_pipeline_old_split` = 예전 분할(memory = dump1 전체 정상, test = dump2 전체)로 이 파이프라인을 돌린 값. "
        "예전 값과 같으면 파이프라인 차이는 없고, `this_pipeline_new_split`과의 차이는 분할 차이에서 온 것.",
        "",
        md(oldc),
        "",
        "- masked pooling: 예전 분할에서 예전 값과 같음(kNN k=50 0.9953 / 0.9946 / 0.9999) → 이 파이프라인과 예전 계산은 같은 결과를 낸다. new 분할과의 차이는 분할 차이.",
        "- original pooling: 예전 분할에서도 예전 값과 다름. original pooling은 배치 구성에 따라 값이 바뀌고, 이 파이프라인의 arrow 행 순서"
        "(source_file, start_time, subflow_index 정렬)는 예전 arrow 순서와 달라 같은 배치 크기(128)에서도 배치 구성이 다르다. "
        "예전 arrow 순서로 돌리면 예전 임베딩이 그대로 재현된다(9절 driver 검증). 따라서 original pooling의 차이는 분할이 아니라 행 순서(배치 구성) 차이에서 온다.",
        "- 패킷 수 매칭 값(0.9797 / 0.7367 vs 예전 0.981 / 0.754): 같은 임베딩이지만 예전 라벨의 packet count는 6개 제한으로 잘린 패킷까지 셌기 때문에(9절) count 그룹이 일부 다르다.",
        "- metadata Mahalanobis는 특징 정의가 달라 직접 비교하지 않는다(note 열).",
        "",
        "예전 분할에서의 패킷 수 매칭 비교 (pktcap)",
        "",
        md(cmo),
        "",
        "## 9. 검증",
        "",
        "### subflow 생성",
        "",
        md(pd.DataFrame(build).T.reset_index().rename(columns={"index": "dump"})),
        "",
        "### packet_idx 매핑",
        "",
        md(mchk),
        "",
        "### 1단계 필터 패킷 중 subflow에 들어가지 않은 패킷",
        "",
        "pktcap은 12-burst 창이 72패킷 이하일 때 burst마다 앞 6개만 남기므로 일부 패킷이 빠짐. fixed12는 flow 끝의 12개 미만 나머지가 빠짐.",
        "",
        md(cover),
        "",
        "### 예전 aligned_labels와 비교 (pktcap, 비교용)",
        "",
        "packet count·공격 패킷 수가 다른 행은 예전 라벨이 6개 제한으로 잘린 패킷까지 센 경우(이 파이프라인 값이 1~11 작음).",
        "",
        md(lab),
        "",
        "### 임베딩 행 순서 검증",
        "",
        md(echk),
        "",
        "### 임베딩 driver 검증 (예전 arrow로 예전 pickle 재현)",
        "",
        md(drv, "{:.6f}"),
        "",
        "## 10. 실행 정보",
        "",
        "`results/02_shortcut/manifest.json` 참고.",
    ]
    (O / "SHORTCUT.md").write_text("\n".join(lines) + "\n")

    inter = {}
    for p in sorted(S.DERIVED_DIR.rglob("*")):
        # skip HuggingFace datasets cache files (cache-*.arrow): name and content change on every run
        if p.is_file() and (p.suffix in (".arrow", ".npy", ".npz", ".parquet")) and "pktcap_shards" not in str(p) \
                and not p.name.startswith("cache-"):
            inter[str(p.relative_to(S.PROJECT_ROOT))] = dict(bytes=p.stat().st_size, sha256=S.C.sha256(p))
    git = subprocess.run(["git", "-C", str(S.PROJECT_ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    import torch
    S.write_json(O / "manifest.json", dict(
        generated_at=pd.Timestamp.now().isoformat(timespec="seconds"), project_git_head_at_run=git,
        split_function=dict(path="repro/00_dataset/splits.py", sha256=S.C.sha256(S.PROJECT_ROOT / "repro/00_dataset/splits.py")),
        tokenizer_under_study=dict(path=str(S.PKTCAP_TOKENIZER.relative_to(S.PROJECT_ROOT)), sha256=S.C.sha256(S.PKTCAP_TOKENIZER)),
        checkpoint=dict(path=str(S.CHECKPOINT.relative_to(S.PROJECT_ROOT)), model_sha256=S.C.sha256(S.CHECKPOINT / "model.safetensors")),
        settings=dict(K_FIXED=S.K_FIXED, K_SENS=S.K_SENS, FIXED_N=S.FIXED_N, ORIGINAL_POOLING_BATCH=S.ORIGINAL_POOLING_BATCH),
        gpu=torch.cuda.get_device_name(0) if torch.cuda.is_available() else None, torch=torch.__version__,
        intermediate_files=inter, python=sys.version.split()[0], platform=platform.platform()))
    print("[done]", O / "SHORTCUT.md")


if __name__ == "__main__":
    main()
