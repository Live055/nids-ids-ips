"""实验：按采集日/文件切分（跨天泛化，真实 CICIDS2017）。

划分（按采集日期）：
- 训练：Monday、Tuesday、Wednesday、Thursday 上午、Thursday 下午（5 个文件）
- 验证：Friday Morning（Bot + BENIGN）
- 测试：Friday Afternoon PortScan + Friday Afternoon DDoS（2 个文件）
注意：Friday 的 Bot / PortScan / DDoS 三类在训练集中不存在，XGBoost 无法输出未见类别，
本实验如实展示“闭集分类器跨天/未见攻击类型”的局限（并可对比 IF 的异常提醒能力）。
输出 data/processed/exp_cross_day_report.json
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import CANONICAL_LABELS  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.data.preprocess import Preprocessor  # noqa: E402
from nids.data.split import split_by_source_file  # noqa: E402
from nids.models.iforest import train_if  # noqa: E402
from nids.models.metrics import multiclass_report  # noqa: E402
from nids.models.xgb import build_model  # noqa: E402

# 时间切分：训练 = 周一至周五上午；测试 = 周五下午（PortScan 与 DDoS，训练集未见）
TRAIN_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
]
TEST_FILES = [
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]


def _counts(series) -> dict:
    vc = series.value_counts().to_dict()
    return {name: int(vc.get(name, 0)) for name in CANONICAL_LABELS}


def main() -> int:
    cfg = load_config()
    processed = resolve_path(cfg["paths"]["processed_data"])
    print("[1/4] 读取原始数据并按文件切分 ...", flush=True)
    raw_df, _ = load_raw_dataset(resolve_path(cfg["paths"]["raw_data"]))
    df = labels_and_ids(raw_df)
    del raw_df
    # 先按文件分出测试集（周五下午），训练部分再按重复组分出验证集（仅用于早停）
    mask_train = df["source_file"].isin(TRAIN_FILES)
    mask_test = df["source_file"].isin(TEST_FILES)
    if (~(mask_train | mask_test)).any():
        raise ValueError("存在未分配文件")
    train_all = df[mask_train].copy()
    test_df = df[mask_test].copy()
    from nids.data.split import split_by_group
    train_df, val_df, _unused = split_by_group(train_all, test_size=0.2, val_size=0.2, seed=42)
    print(f"      train={len(train_df)} val={len(val_df)} test={len(test_df)}")

    present_ids = sorted(train_df["label_id"].unique().tolist())
    unseen_test = sorted(set(test_df["label_id"].unique()) - set(present_ids))
    print(f"      train 类别数={len(present_ids)}，测试集未见类别={[CANONICAL_LABELS[i] for i in unseen_test]}")

    print("[2/4] 仅训练集拟合预处理 + 训练 XGBoost（200 树上限）...", flush=True)
    prep = Preprocessor().fit(train_df)
    x_train = prep.transform(train_df).to_numpy(dtype=np.float32)
    x_val = prep.transform(val_df).to_numpy(dtype=np.float32)
    x_test = prep.transform(test_df).to_numpy(dtype=np.float32)
    y_train = train_df["label_id"].to_numpy()
    y_val = val_df["label_id"].to_numpy()
    y_test = test_df["label_id"].to_numpy()
    counts = train_df["label_id"].value_counts()
    n, k = len(train_df), len(counts)
    class_w = {c: n / (k * cnt) for c, cnt in counts.items()}
    sw = train_df["label_id"].map(class_w).to_numpy(dtype=float)
    # XGBoost 要求训练标签是连续 0..k-1：把训练集出现的原标签映射到连续编码，预测后再映射回去
    id_map = {orig: new for new, orig in enumerate(present_ids)}
    inv_map = {new: orig for orig, new in id_map.items()}
    y_train_m = np.array([id_map[int(v)] for v in y_train])
    y_val_m = np.array([id_map[int(v)] for v in y_val])
    model = build_model(n_estimators=200, max_depth=6, learning_rate=0.1,
                        early_stopping_rounds=20, random_state=42, n_jobs=8)
    t0 = time.perf_counter()
    model.fit(x_train, y_train_m, sample_weight=sw, eval_set=[(x_val, y_val_m)], verbose=False)
    xgb_seconds = time.perf_counter() - t0
    labels = list(range(len(CANONICAL_LABELS)))
    val_pred = np.array([inv_map[int(v)] for v in model.predict(x_val)])
    test_pred = np.array([inv_map[int(v)] for v in model.predict(x_test)])
    xgb_val = multiclass_report(y_val, val_pred, labels)
    xgb_test = multiclass_report(y_test, test_pred, labels)
    print(f"      XGB 耗时 {xgb_seconds:.1f}s；test acc={xgb_test['accuracy']:.4f} macro-F1={xgb_test['macro']['f1']:.4f}")

    print("[3/4] 训练 IF（只用训练集 BENIGN，验证集选阈值）...", flush=True)
    t0 = time.perf_counter()
    if_bundle = train_if(train_df, val_df, test_df, seed=42, n_estimators=200,
                         contamination="auto", random_state=42, n_jobs=8)
    if_seconds = time.perf_counter() - t0
    print(f"      IF 耗时 {if_seconds:.1f}s；test recall={if_bundle['metrics']['test']['recall']:.4f}")

    print("[4/4] 写报告 ...", flush=True)
    report = {
        "split": {"train_files": TRAIN_FILES, "val": "train_all 内按重复组随机 20%（仅用于早停）", "test_files": TEST_FILES},
        "train_classes": [CANONICAL_LABELS[i] for i in present_ids],
        "unseen_test_classes": [CANONICAL_LABELS[i] for i in unseen_test],
        "counts": {
            "train": _counts(train_df["canonical_label"]),
            "validation": _counts(val_df["canonical_label"]),
            "test": _counts(test_df["canonical_label"]),
        },
        "xgb": {
            "seconds": xgb_seconds,
            "best_iteration": int(getattr(model, "best_iteration", -1)),
            "validation": {"accuracy": xgb_val["accuracy"], "macro": xgb_val["macro"],
                           "weighted": xgb_val["weighted"],
                           "per_class": {CANONICAL_LABELS[int(k)]: v for k, v in xgb_val["per_class"].items()}},
            "test": {"accuracy": xgb_test["accuracy"], "macro": xgb_test["macro"],
                     "weighted": xgb_test["weighted"],
                     "per_class": {CANONICAL_LABELS[int(k)]: v for k, v in xgb_test["per_class"].items()}},
        },
        "if": {
            "seconds": if_seconds,
            "threshold": if_bundle["if_threshold"],
            "validation": if_bundle["metrics"]["validation"],
            "test": if_bundle["metrics"]["test"],
            "threshold_selection": if_bundle["metrics"]["threshold_selection"],
        },
        "note": "按采集日切分的真实数据实验；训练集未见类别 XGBoost 不可能预测，这是闭集分类器的真实局限，不是代码故障。",
    }
    out = processed / "exp_cross_day_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("完成：", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
