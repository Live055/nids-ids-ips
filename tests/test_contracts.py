"""契约常量一致性测试（15 类标签、24 特征、Web Attack EN DASH）。"""

from nids.contracts import (
    CANONICAL_LABELS,
    CANONICAL_TO_ID,
    FEATURE_SCHEMA,
    RAW_TO_CANONICAL,
)


def test_feature_count_and_unique():
    assert len(FEATURE_SCHEMA) == 24
    assert len(set(FEATURE_SCHEMA)) == 24


def test_label_count_and_unique():
    assert len(RAW_TO_CANONICAL) == 15
    assert len(CANONICAL_LABELS) == 15
    assert len(set(CANONICAL_LABELS)) == 15
    assert CANONICAL_TO_ID["BENIGN"] == 0


def test_web_attack_en_dash():
    for raw in RAW_TO_CANONICAL:
        if raw.startswith("Web Attack"):
            assert "\u2013" in raw, f"缺少 U+2013 EN DASH: {raw!r}"
    assert "Web Attack \u2013 Sql Injection" in RAW_TO_CANONICAL
    assert "DoS slowloris" in RAW_TO_CANONICAL


def test_encoding_alias_resolves_to_frozen_label():
    from nids.contracts import resolve_raw_label

    assert resolve_raw_label("Web Attack \ufffd Brute Force") == "Web Attack \u2013 Brute Force"
    assert resolve_raw_label("Web Attack \ufffd XSS") == "Web Attack \u2013 XSS"
    assert resolve_raw_label("Web Attack \ufffd Sql Injection") == "Web Attack \u2013 Sql Injection"
    # 未知标签不归正
    assert resolve_raw_label("New Attack") == "New Attack"
