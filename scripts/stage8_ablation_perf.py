"""阶段 7 入口：消融实验汇总 + 性能评估（真实数据 + 真实模型）。

用法（工程根目录下）：
    python scripts/stage7_ablation_perf.py

输入（先跑过阶段 2/3/4）：
    data/processed/stage2_xgb_report.json
    data/processed/stage3_if_report.json
    data/processed/stage4_fusion_report.json
产物：
    data/processed/stage8_ablation_perf_report.json

消融口径（攻击 vs 正常二分类告警）：
    XGB 单模型：xgb_label != BENIGN
    IF 单模型：if_anomaly_score >= if_threshold
    融合：高风险 / 中+高风险 两级
性能口径：
    只测本机推理与模拟防御的执行耗时，不代表真实 nftables 内核封禁耗时。
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import CANONICAL_TO_RAW, FEATURE_SCHEMA  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.db.database import connect, init_db  # noqa: E402
from nids.db.seed import seed_fusion_rules, seed_whitelist  # noqa: E402
from nids.defense.backends import SimulatedBackend  # noqa: E402
from nids.defense.engine import DefenseService  # noqa: E402
from nids.models.iforest import ecdf_score, load_bundle as load_if_bundle  # noqa: E402
from nids.models.xgb import load_bundle as load_xgb_bundle  # noqa: E402
from nids.service import NIDSPipeline  # noqa: E402


def main() -> int:
    cfg = load_config()
    processed = resolve_path(cfg["paths"]["processed_data"])
    models = resolve_path(cfg["paths"]["models"])

    stage2 = json.loads((processed / "stage2_xgb_report.json").read_text(encoding="utf-8"))
    stage3 = json.loads((processed / "stage3_if_report.json").read_text(encoding="utf-8"))
    stage4 = json.loads((processed / "stage4_fusion_report.json").read_text(encoding="utf-8"))

    ablation = {
        "xgb_only": stage4["single_model_alert_metrics"]["xgb_attack"],
        "if_only": stage4["single_model_alert_metrics"]["if_anomaly"],
        "fusion_high_only": stage4["risk_alert_metrics"]["high_only"],
        "fusion_medium_or_high": stage4["risk_alert_metrics"]["medium_or_high"],
        "xgb_multiclass_test": {
            "accuracy": stage2["test"]["accuracy"],
            "macro_f1": stage2["test"]["macro"]["f1"],
            "weighted_f1": stage2["test"]["weighted"]["f1"],
            "best_iteration": stage2["best_iteration"],
        },
        "if_test": {
            "threshold": stage3["if_threshold"],
            "precision": stage3["test"]["precision"],
            "recall": stage3["test"]["recall"],
            "f1": stage3["test"]["f1"],
            "fpr": stage3["test"]["fpr"],
            "roc_auc": stage3["test"]["roc_auc"],
            "pr_auc": stage3["test"]["pr_auc"],
        },
        "note": "真实 CICIDS2017 测试集（566,063 行）；融合阈值为待验证初始配置。",
    }

    print("[1/4] 读取测试集样本用于计时 ...", flush=True)
    raw_df, _ = load_raw_dataset(resolve_path(cfg["paths"]["raw_data"]))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    test_df = df.iloc[splits["test"]].head(2000).reset_index(drop=True)

    xgb_bundle = load_xgb_bundle(models / "xgb_bundle.joblib")
    if_bundle = load_if_bundle(models / "if_bundle.joblib")

    print("[2/4] 推理耗时（2000 行批量模型打分）...", flush=True)
    xgb_prep = xgb_bundle["preprocessor"]
    if_prep = if_bundle["preprocessor"]
    t0 = time.perf_counter()
    x_mat = xgb_prep.transform(test_df).to_numpy(dtype=np.float32)
    t_prep_xgb = time.perf_counter() - t0
    t0 = time.perf_counter()
    proba = xgb_bundle["model"].predict_proba(x_mat)
    t_xgb = time.perf_counter() - t0
    t0 = time.perf_counter()
    x_if = if_prep.transform(test_df).to_numpy(dtype=np.float64)
    t_prep_if = time.perf_counter() - t0
    t0 = time.perf_counter()
    if_raw = if_bundle["model"].decision_function(x_if)
    t_if = time.perf_counter() - t0
    n = len(test_df)
    timing = {
        "sample_rows": n,
        "xgb_predict_proba_seconds": t_xgb,
        "xgb_predict_proba_ms_per_row": t_xgb * 1000 / n,
        "if_decision_function_seconds": t_if,
        "if_decision_function_ms_per_row": t_if * 1000 / n,
        "xgb_preprocess_seconds": t_prep_xgb,
        "if_preprocess_seconds": t_prep_if,
    }
    print(f"      XGB {timing['xgb_predict_proba_ms_per_row']:.4f} ms/行，IF {timing['if_decision_function_ms_per_row']:.4f} ms/行", flush=True)

    print("[3/4] 单条端到端耗时 + 模拟封禁耗时 ...", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "perf.db"
        init_db(db_path)
        conn = connect(db_path)
        try:
            seed_whitelist(conn, cfg["defense"].get("whitelist", []))
            seed_fusion_rules(conn)
            pipeline = NIDSPipeline(conn, xgb_bundle, if_bundle, defense_config=cfg["defense"], mode="simulated")
            # 选择 24 特征都为有限数值的行做单条检测
            numeric = test_df[FEATURE_SCHEMA].apply(pd.to_numeric, errors="coerce")
            finite_mask = np.isfinite(numeric.to_numpy(dtype=float)).all(axis=1)
            finite_rows = test_df.loc[finite_mask].head(30)
            single_times = []
            for i in range(len(finite_rows)):
                row = finite_rows.iloc[[i]][FEATURE_SCHEMA]
                feats = {c: float(row.iloc[0][c]) for c in FEATURE_SCHEMA}
                t0 = time.perf_counter()
                pipeline.detect_single(feats, meta={"src_ip": f"198.51.100.{(i % 200) + 1}"}, auto_defend=True)
                single_times.append(time.perf_counter() - t0)
            timing["single_detect_calls"] = len(single_times)
            timing["single_detect_avg_ms"] = float(np.mean(single_times) * 1000)
            timing["single_detect_p95_ms"] = float(np.percentile(single_times, 95) * 1000)

            # 批量端到端（200 行）
            batch_df = test_df.loc[finite_mask].head(200)[FEATURE_SCHEMA].reset_index(drop=True)
            t0 = time.perf_counter()
            summary = pipeline.detect_batch(batch_df[FEATURE_SCHEMA], auto_defend=False)
            t_batch = time.perf_counter() - t0
            timing["batch_rows"] = len(batch_df)
            timing["batch_total_seconds"] = t_batch
            timing["batch_ms_per_row"] = t_batch * 1000 / len(batch_df)
            timing["batch_risk_counts"] = summary["risk_counts"]

            # 模拟防御封禁耗时与成功率（100 个 IP）
            backend = SimulatedBackend()
            svc = DefenseService(conn, backend, cfg["defense"])
            ban_times = []
            success = 0
            for i in range(100):
                ip = f"203.0.113.{(i % 250) + 1}"
                t0 = time.perf_counter()
                res = svc.ban(ip, "high", f"perf test {i}", "manual", 60)
                ban_times.append(time.perf_counter() - t0)
                if res.get("action") == "banned":
                    success += 1
            timing["simulated_ban_count"] = 100
            timing["simulated_ban_success"] = success
            timing["simulated_ban_success_rate"] = success / 100
            timing["simulated_ban_avg_ms"] = float(np.mean(ban_times) * 1000)
            timing["simulated_ban_p95_ms"] = float(np.percentile(ban_times, 95) * 1000)
            timing["note"] = "模拟后端不调用 nftables，封禁耗时不代表真实内核执行时间"
        finally:
            conn.close()

    print("[4/4] 写阶段 7 报告 ...", flush=True)
    report = {
        "ablation": ablation,
        "timing": timing,
        "versions": stage2.get("versions", {}),
        "note": "真实数据真实模型；性能测试在本机进行，受 CPU/磁盘影响，可复现但不同机器绝对值会变。",
    }
    out_path = processed / "stage8_ablation_perf_report.json"
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("完成。")
    print(f"      报告: {out_path}")
    print(f"      单条端到端平均 {timing['single_detect_avg_ms']:.1f} ms；批量 {timing['batch_ms_per_row']:.2f} ms/行；模拟封禁平均 {timing['simulated_ban_avg_ms']:.2f} ms，成功率 {timing['simulated_ban_success_rate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
