"""阶段 4 测试：融合规则校验 / 标签空间 / 批量与单条一致 / 覆盖与可达性。"""

import numpy as np
import pytest

from nids.contracts import CANONICAL_LABELS
from nids.fusion.rules import (
    FusionRule,
    coverage_check,
    default_rules,
    evaluate,
    evaluate_batch,
    reachability_check,
    resolve_canonical_label,
    validate_rules,
)


def test_default_rules_valid_and_coverage():
    rules = default_rules()
    assert validate_rules(rules, CANONICAL_LABELS) == []
    cov = coverage_check(rules, CANONICAL_LABELS)
    assert cov["uncovered_count"] == 0
    reach = reachability_check(rules, CANONICAL_LABELS)
    assert reach["unreachable_on_grid"] == []


def test_conflict_and_missing_fallback_rejected():
    rules = default_rules()
    dup = list(rules) + [FusionRule(99, "dup", "attack", "any", "high", 10, True, None, None, [])]
    errors = validate_rules(dup, CANONICAL_LABELS)
    assert any("priority 重复" in e for e in errors)

    no_fb = [r for r in rules if r.name != "fallback"]
    errors = validate_rules(no_fb, CANONICAL_LABELS)
    assert any("兜底" in e for e in errors)

    # BENIGN 不得进 attack_classes
    bad = list(rules)
    bad[1] = FusionRule(2, "high-risk-class", "attack", "normal", "high", 20, True, None, None, ["BENIGN"])
    assert any("BENIGN" in e for e in validate_rules(bad, CANONICAL_LABELS))


def test_resolve_label_and_high_risk_class_matches_raw_label():
    assert resolve_canonical_label("Heartbleed") == "HEARTBLEED"
    assert resolve_canonical_label("Web Attack \u2013 Sql Injection") == "WEB_ATTACK_SQL_INJECTION"
    with pytest.raises(ValueError):
        resolve_canonical_label("Heartbleed", "INFILTRATION")

    rules = default_rules()
    # 低置信度但属于预设高风险类 → 规则 2 直接 high（标签空间对齐）
    out = evaluate(rules, "Heartbleed", 0.10, 0.0, 0.99)
    assert out["risk_level"] == "high"
    assert out["hit_rule"] == [2]
    assert out["hit_rule_name"] == "high-risk-class"


def test_any_attack_floor_and_threshold_boundaries():
    rules = default_rules()
    # 低置信度普通攻击 → 不得掉到 low（安全下限 medium）
    out = evaluate(rules, "DoS Hulk", 0.10, 0.0, 0.99)
    assert out["risk_level"] == "medium"
    assert out["hit_rule_name"] == "any-attack-floor"

    # 正常 + 异常度恰好等于阈值 0.95 → 判 anomaly → medium
    out = evaluate(rules, "BENIGN", 0.99, 0.95, 0.95)
    assert out["risk_level"] == "medium"
    assert out["hit_rule_name"] == "unknown-anomaly"

    # 两个都正常 → low
    assert evaluate(rules, "BENIGN", 0.99, 0.1, 0.99)["risk_level"] == "low"


def test_batch_matches_single_evaluate():
    rules = default_rules()
    labels = ["BENIGN", "BENIGN", "DOS_HULK", "HEARTBLEED", "WEB_ATTACK_XSS"]
    conf = np.array([0.99, 0.20, 0.95, 0.10, 0.65])
    anom = np.array([0.20, 0.98, 0.99, 0.10, 0.50])
    threshold = 0.99
    batch = evaluate_batch(rules, labels, conf, anom, threshold)
    for i, lab in enumerate(labels):
        single = evaluate(rules, lab, float(conf[i]), float(anom[i]), threshold)
        assert batch["risk_level"][i] == single["risk_level"]
        assert int(batch["hit_rule"][i]) == single["hit_rule"][0]
