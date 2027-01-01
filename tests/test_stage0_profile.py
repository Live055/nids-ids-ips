"""阶段 0 数据画像测试（合成小 CSV，不依赖真实数据集）。"""

from pathlib import Path

import numpy as np
import pandas as pd

from nids.contracts import FEATURE_SCHEMA, RAW_TO_CANONICAL
from nids.data.profile import profile_csv, profile_directory


def _make_csv(path, rows=6):
    """构造 79 物理列的最小 CSV（24 特征 + Label + 占位列）。"""
    data = {c: [1.0] * rows for c in FEATURE_SCHEMA}
    data["Flow Duration"] = [100.0, 0.0, 100.0, 100.0, 200.0, 100.0][:rows]
    data["Flow Bytes/s"][1] = float("inf")  # 零时长产生的 inf
    data["Flow Packets/s"][2] = "NaN"       # 缺失记号
    data["Fwd IAT Mean"][3] = "not-a-number"  # 非数值字符串（D-23）
    df = pd.DataFrame(data)
    df["Label"] = ["BENIGN", "DoS Hulk", "DoS slowloris"] + ["BENIGN"] * (rows - 3)
    # 复制一行制造精确重复（D-22 特征哈希重复组）
    df.loc[rows - 1] = df.loc[0]
    # 补足物理列到 79（含重复表头改名列）
    df["Fwd Header Length.1"] = 0
    while df.shape[1] < 79:
        df[f"extra_{df.shape[1]}"] = 0
    df.to_csv(path, index=False)
    return df


def test_profile_csv_counts(tmp_path):
    csv = tmp_path / "sample.csv"
    _make_csv(csv)
    rep = profile_csv(csv, chunksize=2)

    assert rep["rows"] == 6
    assert rep["header"]["physical_column_count"] == 79
    assert rep["header"]["physical_count_matches"] is True
    assert "Fwd Header Length.1" in rep["header"]["pandas_auto_renamed_columns"]
    assert rep["header"]["label_column_present"] is True

    assert rep["inf_counts"]["Flow Bytes/s"] == 1
    assert rep["nan_counts"]["Flow Packets/s"] == 1
    assert rep["non_numeric_counts"]["Fwd IAT Mean"] == 1
    assert rep["non_numeric_examples"]["Fwd IAT Mean"] == ["not-a-number"]
    assert rep["zero_duration_rows"] == 1

    # 标签统计（未知标签为空）
    assert rep["label_counts"]["BENIGN"] == 4
    assert rep["label_counts"]["DoS Hulk"] == 1
    assert rep["label_counts"]["DoS slowloris"] == 1
    assert rep["unknown_labels"] == {}

    # 第 1 行与最后 1 行完全重复（特征全相同）→ 1 个重复组、1 条多余行
    assert rep["duplicate_groups"] == 1
    assert rep["duplicate_extra_rows"] == 1


def test_profile_unknown_label_reported(tmp_path):
    csv = tmp_path / "unknown.csv"
    df = _make_csv(csv)
    df["Label"] = df["Label"].astype(str)
    df.loc[0, "Label"] = "New Attack"
    df.to_csv(csv, index=False)

    rep = profile_csv(csv)
    assert rep["unknown_labels"] == {"New Attack": 1}
    assert "New Attack" not in rep["label_counts"]


def test_profile_directory_aggregates(tmp_path):
    d = tmp_path / "raw"
    d.mkdir()
    _make_csv(d / "a.csv")
    rep = profile_directory(d)
    assert rep["file_count"] == 1
    assert rep["total_rows"] == 6
    assert rep["missing_registered_labels"] == sorted(set(RAW_TO_CANONICAL) - set(rep["label_counts_total"]))
    assert len(rep["missing_registered_labels"]) == 12  # 15 类里只出现 3 类
    # 报告不得泄露本机绝对路径
    assert not Path(rep["raw_dir"]).is_absolute()
    assert "pytest" not in rep["raw_dir"]
