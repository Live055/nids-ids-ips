"""阶段 1 测试：加载 / 切分防泄漏 / 仅训练集拟合预处理 / 权重。"""

import numpy as np
import pandas as pd
import pytest

from nids.contracts import FEATURE_SCHEMA
from nids.data.loader import labels_and_ids, load_raw_csv
from nids.data.preprocess import Preprocessor, compute_sample_weight
from nids.data.split import duplicate_group_keys, split_by_group


def _write_csv(path, rows=60, corrupt_label=False):
    rng = np.random.default_rng(0)
    cols = {c: rng.random(rows) for c in FEATURE_SCHEMA}
    df = pd.DataFrame(cols)
    df["Flow Duration"] = 100.0
    df["Label"] = (["BENIGN"] * 40 + ["DoS Hulk"] * 10 + ["PortScan"] * 10)
    if corrupt_label:
        df.loc[0, "Label"] = "Web Attack \ufffd Brute Force"
    df["Label"] = df["Label"].astype(str)
    while df.shape[1] < 79:
        df[f"extra_{df.shape[1]}"] = 0
    # 原始表头带前导空格（模拟 CICIDS2017）
    df.columns = [f" {c}" for c in df.columns]
    df.to_csv(path, index=False)
    return df


def test_load_csv_handles_leading_spaces_and_label_alias(tmp_path):
    p = tmp_path / "a.csv"
    _write_csv(p, corrupt_label=True)
    out, meta = load_raw_csv(p)
    assert len(out) == 60
    assert "source_file" in out.columns
    assert list(out.columns[:24]) == FEATURE_SCHEMA
    assert meta["encoding_repaired_labels"] == {"Web Attack \ufffd Brute Force": 1}
    labeled = labels_and_ids(out)
    assert set(labeled["canonical_label"]) == {"BENIGN", "DOS_HULK", "PORTSCAN", "WEB_ATTACK_BRUTE_FORCE"}


def test_split_disjoint_and_no_group_leak(tmp_path):
    p = tmp_path / "a.csv"
    _write_csv(p)
    df = labels_and_ids(load_raw_csv(p)[0])
    # 人为复制 5 行，副本必须和原件落同一集合
    dup = df.sample(5, random_state=1)
    df = pd.concat([df, dup], ignore_index=True)

    train, val, test = split_by_group(df, seed=42)
    assert len(train) + len(val) + len(test) == len(df)
    keys = [set(duplicate_group_keys(x)) for x in (train, val, test)]
    assert not (keys[0] & keys[1]) and not (keys[0] & keys[2]) and not (keys[1] & keys[2])


def test_preprocessor_fit_on_train_only_and_all_missing_rejected():
    train = pd.DataFrame({
        "Flow Duration": [1.0, 2.0, 3.0],
        **{c: [1.0, np.inf, 2.0] for c in FEATURE_SCHEMA[1:]},
    })
    prep = Preprocessor().fit(train)
    # 填充值是训练集中位数 2.0；训练中的 inf 被替换成中位数
    assert prep.impute_values["Flow Duration"] == 2.0
    assert prep.fit_stats["replaced_inf_in_fit"] == len(FEATURE_SCHEMA) - 1

    # 全缺失列拒绝拟合
    bad = train.copy()
    bad[FEATURE_SCHEMA[0]] = np.nan
    with pytest.raises(ValueError, match="没有可用有限中位数"):
        Preprocessor().fit(bad)

    # 未 fit 禁止 transform
    with pytest.raises(RuntimeError):
        Preprocessor().transform(train)


def test_sample_weight_requires_all_classes():
    df = pd.DataFrame({"label_id": [0, 1, 1]})
    with pytest.raises(ValueError, match="缺少冻结类别"):
        compute_sample_weight(df)
    # 15 类齐备
    full = pd.DataFrame({"label_id": list(range(15))})
    w = compute_sample_weight(full)
    assert np.isfinite(w).all() and (w > 0).all()
