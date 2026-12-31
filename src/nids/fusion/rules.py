"""结构化融合规则矩阵：匹配 / 冲突处理 / 兜底与覆盖检查。

约定（任务 15 已验收规格）：
- 不构造 fused_score，不做加权求和；
- 数值条件使用 >=，阈值边界包含在条件内；
- 仅 enabled 规则参与匹配，按 priority 升序，第一条匹配规则决定结果；
- 必须存在 unique 的 any/any 无条件兜底规则且 priority 为启用规则中最大；
- attack_classes 一律保存 canonical_label；单条 evaluate 接受原始标签并转换校验。
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

from nids.contracts import CANONICAL_LABELS, RAW_TO_CANONICAL

RISK_LEVELS = ("low", "medium", "high")
XGB_DECISIONS = ("any", "normal", "attack")
IF_DECISIONS = ("any", "normal", "anomaly")


def _probability(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} 必须是数值")
    result = float(value)
    if not math.isfinite(result) or not 0 <= result <= 1:
        raise ValueError(f"{name} 必须是有限的 0~1 数值")
    return result


def _threshold_grid(rules: Sequence["FusionRule"], base: Sequence[float]) -> Tuple[float, ...]:
    """包含每条规则阈值的左、等、右边界，避免只测粗网格。"""
    values = set(float(v) for v in base)
    for rule in rules:
        for threshold in (rule.min_xgb_confidence, rule.min_if_anomaly_score):
            if threshold is not None:
                t = float(threshold)
                values.update((max(0.0, t - 1e-9), t, min(1.0, t + 1e-9)))
    return tuple(sorted(values))


def resolve_canonical_label(xgb_label: str, xgb_canonical_label: Optional[str] = None) -> str:
    """统一规则匹配所用标签空间：规则存 canonical_label，API 可传原始标签或 canonical。"""
    if not isinstance(xgb_label, str):
        raise ValueError("xgb_label 必须是字符串")
    if xgb_label in RAW_TO_CANONICAL:
        resolved = RAW_TO_CANONICAL[xgb_label]
    elif xgb_label in CANONICAL_LABELS:
        resolved = xgb_label
    else:
        raise ValueError(f"xgb_label 不在任务 02 冻结映射中：{xgb_label!r}")
    if xgb_canonical_label is not None:
        if xgb_canonical_label not in CANONICAL_LABELS:
            raise ValueError(f"未登记的 canonical_label：{xgb_canonical_label}")
        if xgb_canonical_label != resolved:
            raise ValueError("xgb_label 与 xgb_canonical_label 相互矛盾")
    return resolved


@dataclass
class FusionRule:
    rule_id: int
    name: str
    xgb_decision: str
    if_decision: str
    risk_level: str
    priority: int
    enabled: bool = True
    min_xgb_confidence: Optional[float] = None
    min_if_anomaly_score: Optional[float] = None
    attack_classes: List[str] = field(default_factory=list)

    def matches(
        self,
        xgb_decision: str,
        if_decision: str,
        xgb_confidence: float,
        if_anomaly_score: float,
        xgb_canonical_label: str,
    ) -> bool:
        """xgb_canonical_label 必须是 canonical_label，不是原始标签字符串。"""
        if self.xgb_decision != "any" and self.xgb_decision != xgb_decision:
            return False
        if self.if_decision != "any" and self.if_decision != if_decision:
            return False
        if self.min_xgb_confidence is not None and xgb_confidence < self.min_xgb_confidence:
            return False
        if self.min_if_anomaly_score is not None and if_anomaly_score < self.min_if_anomaly_score:
            return False
        if self.attack_classes and xgb_canonical_label not in self.attack_classes:
            return False
        return True


def validate_rules(rules: Sequence[FusionRule], known_labels: Iterable[str]) -> List[str]:
    """保存前校验；返回错误列表，空列表表示通过。"""
    errors: List[str] = []
    known = set(known_labels)
    enabled = [r for r in rules if r.enabled]

    if not rules:
        errors.append("规则集合为空")
    ids = [r.rule_id for r in rules]
    names = [r.name for r in rules]
    if len(set(ids)) != len(ids):
        errors.append("rule_id 必须唯一")
    if len(set(names)) != len(names):
        errors.append("规则 name 必须唯一")

    for r in rules:
        if isinstance(r.rule_id, bool) or not isinstance(r.rule_id, int) or r.rule_id <= 0:
            errors.append(f"rule_id 必须是正整数：{r.rule_id!r}")
        if not isinstance(r.name, str) or not r.name.strip():
            errors.append(f"rule {r.rule_id}: name 必须是非空字符串")
        if isinstance(r.priority, bool) or not isinstance(r.priority, int):
            errors.append(f"rule {r.rule_id}: priority 必须是整数")
        if not isinstance(r.enabled, bool):
            errors.append(f"rule {r.rule_id}: enabled 必须是布尔值")
        if not isinstance(r.attack_classes, list) or any(not isinstance(c, str) for c in r.attack_classes):
            errors.append(f"rule {r.rule_id}: attack_classes 必须是字符串数组")
            continue
        if len(set(r.attack_classes)) != len(r.attack_classes):
            errors.append(f"rule {r.rule_id}: attack_classes 不得含重复标签")
        if "BENIGN" in r.attack_classes:
            errors.append(f"rule {r.rule_id}: BENIGN 不得放入 attack_classes")
        if r.attack_classes and r.xgb_decision != "attack":
            errors.append(f"rule {r.rule_id}: attack_classes 只允许与 xgb_decision=attack 联用")
        if r.xgb_decision not in XGB_DECISIONS:
            errors.append(f"rule {r.rule_id}: xgb_decision 非法 {r.xgb_decision}")
        if r.if_decision not in IF_DECISIONS:
            errors.append(f"rule {r.rule_id}: if_decision 非法 {r.if_decision}")
        if r.risk_level not in RISK_LEVELS:
            errors.append(f"rule {r.rule_id}: risk_level 非法 {r.risk_level}")
        for fname, val in (
            ("min_xgb_confidence", r.min_xgb_confidence),
            ("min_if_anomaly_score", r.min_if_anomaly_score),
        ):
            if val is not None:
                try:
                    _probability(fname, val)
                except (TypeError, ValueError) as exc:
                    errors.append(f"rule {r.rule_id}: {exc}")
        unknown = [c for c in r.attack_classes if c not in known]
        if unknown:
            errors.append(f"rule {r.rule_id}: attack_classes 含未登记标签 {unknown}")

    priorities = [r.priority for r in enabled]
    dup = {p for p in priorities if priorities.count(p) > 1}
    if dup:
        errors.append(f"启用规则 priority 重复：{sorted(dup)}")

    fallback = [
        r
        for r in enabled
        if r.xgb_decision == "any"
        and r.if_decision == "any"
        and r.min_xgb_confidence is None
        and r.min_if_anomaly_score is None
        and not r.attack_classes
    ]
    if not enabled:
        errors.append("至少需要一条启用规则")
    if not fallback:
        errors.append("缺少 any/any 兜底规则（无附加条件）")
    else:
        if len(fallback) != 1:
            errors.append("只能存在一条 any/any 无条件兜底规则")
        if max(priorities) != fallback[0].priority:
            errors.append("兜底规则的 priority 必须是启用规则中最大")
    return errors


def evaluate(
    rules: Sequence[FusionRule],
    xgb_label: str,
    xgb_confidence: float,
    if_anomaly_score: float,
    if_threshold: float,
    xgb_canonical_label: Optional[str] = None,
) -> Dict[str, object]:
    """单条融合：返回 risk_level 与命中规则；未命中任何规则属于配置错误，直接抛错。"""
    errors = validate_rules(rules, CANONICAL_LABELS)
    if errors:
        raise ValueError(f"融合规则配置非法：{errors}")
    canonical = resolve_canonical_label(xgb_label, xgb_canonical_label)
    confidence = _probability("xgb_confidence", xgb_confidence)
    anomaly_score = _probability("if_anomaly_score", if_anomaly_score)
    threshold = _probability("if_threshold", if_threshold)
    xgb_decision = "normal" if canonical == "BENIGN" else "attack"
    if_decision = "anomaly" if anomaly_score >= threshold else "normal"
    ordered = sorted((r for r in rules if r.enabled), key=lambda r: r.priority)
    for rule in ordered:
        if rule.matches(xgb_decision, if_decision, confidence, anomaly_score, canonical):
            return {
                "risk_level": rule.risk_level,
                "hit_rule": [rule.rule_id],
                "hit_rule_name": rule.name,
                "xgb_decision": xgb_decision,
                "if_decision": if_decision,
                "xgb_canonical_label": canonical,
            }
    raise RuntimeError("没有任何规则命中，说明缺少兜底规则或规则集合不完整")


def evaluate_batch(
    rules: Sequence[FusionRule],
    xgb_canonical_labels: Sequence[str],
    xgb_confidence: np.ndarray,
    if_anomaly_score: np.ndarray,
    if_threshold: float,
) -> Dict[str, np.ndarray]:
    """批量融合（与 evaluate 语义一致）：按 priority 升序取第一条命中规则。"""
    errors = validate_rules(rules, CANONICAL_LABELS)
    if errors:
        raise ValueError(f"融合规则配置非法：{errors}")
    labels = np.asarray(xgb_canonical_labels, dtype=object)
    conf = np.asarray(xgb_confidence, dtype=float)
    anom = np.asarray(if_anomaly_score, dtype=float)
    n = len(labels)
    if conf.shape != (n,) or anom.shape != (n,):
        raise ValueError("批量输入长度不一致")
    if not np.isfinite(conf).all() or ((conf < 0) | (conf > 1)).any():
        raise ValueError("xgb_confidence 必须是有限的 0~1 数值")
    if not np.isfinite(anom).all() or ((anom < 0) | (anom > 1)).any():
        raise ValueError("if_anomaly_score 必须是有限的 0~1 数值")
    threshold = _probability("if_threshold", if_threshold)
    known = set(CANONICAL_LABELS)
    bad = [x for x in np.unique(labels) if x not in known]
    if bad:
        raise ValueError(f"未登记的 canonical_label：{bad}")

    xgb_attack = labels != "BENIGN"
    if_anomaly = anom >= threshold
    risk = np.full(n, "", dtype=object)
    hit_rule = np.zeros(n, dtype=np.int64)
    unmatched = np.ones(n, dtype=bool)
    for rule in sorted((r for r in rules if r.enabled), key=lambda r: r.priority):
        mask = unmatched.copy()
        if rule.xgb_decision == "attack":
            mask &= xgb_attack
        elif rule.xgb_decision == "normal":
            mask &= ~xgb_attack
        if rule.if_decision == "anomaly":
            mask &= if_anomaly
        elif rule.if_decision == "normal":
            mask &= ~if_anomaly
        if rule.min_xgb_confidence is not None:
            mask &= conf >= rule.min_xgb_confidence
        if rule.min_if_anomaly_score is not None:
            mask &= anom >= rule.min_if_anomaly_score
        if rule.attack_classes:
            mask &= np.isin(labels, rule.attack_classes)
        risk[mask] = rule.risk_level
        hit_rule[mask] = rule.rule_id
        unmatched &= ~mask
    if unmatched.any():
        raise RuntimeError("没有任何规则命中，说明缺少兜底规则或规则集合不完整")
    return {"risk_level": risk, "hit_rule": hit_rule}


def coverage_check(
    rules: Sequence[FusionRule],
    known_labels: Sequence[str],
    confidence_grid: Sequence[float] = (0.0, 0.5, 0.9, 1.0),
    anomaly_grid: Sequence[float] = (0.0, 0.5, 0.9, 1.0),
) -> Dict[str, object]:
    """枚举判定组合与所有阈值的左/等/右边界，检查规则覆盖。"""
    errors = validate_rules(rules, known_labels)
    if errors:
        raise ValueError(f"覆盖检查前规则配置非法：{errors}")
    confidence_grid = _threshold_grid(rules, confidence_grid)
    anomaly_grid = _threshold_grid(rules, anomaly_grid)
    enabled = sorted((r for r in rules if r.enabled), key=lambda r: r.priority)
    total = 0
    uncovered: List[Dict[str, object]] = []
    for xgb_decision in ("normal", "attack"):
        labels = ["BENIGN"] if xgb_decision == "normal" else [l for l in known_labels if l != "BENIGN"]
        for label in labels:
            for if_decision in ("normal", "anomaly"):
                for conf in confidence_grid:
                    for anom in anomaly_grid:
                        total += 1
                        hit = None
                        for rule in enabled:
                            if rule.matches(xgb_decision, if_decision, conf, anom, label):
                                hit = rule
                                break
                        if hit is None:
                            uncovered.append(
                                {
                                    "xgb_decision": xgb_decision,
                                    "if_decision": if_decision,
                                    "xgb_label": label,
                                    "xgb_confidence": conf,
                                    "if_anomaly_score": anom,
                                }
                            )
    return {
        "checked_combinations": total,
        "uncovered_count": len(uncovered),
        "uncovered_examples": uncovered[:10],
    }


def reachability_check(
    rules: Sequence[FusionRule],
    known_labels: Sequence[str],
    confidence_grid: Sequence[float] = (0.0, 0.5, 0.6, 0.9, 0.95, 1.0),
    anomaly_grid: Sequence[float] = (0.0, 0.5, 0.9, 0.95, 0.99, 1.0),
) -> Dict[str, object]:
    """可达性（遮蔽）启发式检查：统计每条启用规则在网格上作为“首个命中”的次数。"""
    errors = validate_rules(rules, known_labels)
    if errors:
        raise ValueError(f"可达性检查前规则配置非法：{errors}")
    confidence_grid = _threshold_grid(rules, confidence_grid)
    anomaly_grid = _threshold_grid(rules, anomaly_grid)
    enabled = sorted((r for r in rules if r.enabled), key=lambda r: r.priority)
    first_hits = {r.rule_id: 0 for r in enabled}
    for xgb_decision in ("normal", "attack"):
        labels = ["BENIGN"] if xgb_decision == "normal" else [l for l in known_labels if l != "BENIGN"]
        for label in labels:
            for if_decision in ("normal", "anomaly"):
                for conf in confidence_grid:
                    for anom in anomaly_grid:
                        for rule in enabled:
                            if rule.matches(xgb_decision, if_decision, conf, anom, label):
                                first_hits[rule.rule_id] += 1
                                break
    unreachable = [rid for rid, cnt in first_hits.items() if cnt == 0]
    return {
        "first_hit_counts": {str(k): v for k, v in first_hits.items()},
        "unreachable_on_grid": unreachable,
        "note": "启发式网格检查，不等于形式化可达性证明",
    }


def default_rules() -> List[FusionRule]:
    """待验证的初始规则矩阵（不是 CICIDS2017 最佳阈值）。

    规则 45 是必要的保护：任何被 XGBoost 判为攻击的样本，即使置信度低于其他规则门槛，
    也不能直接落到 low 兜底，否则会出现“判为攻击却给低风险”的安全缺口。
    """
    return [
        FusionRule(1, "known-attack-and-anomaly", "attack", "anomaly", "high", 10, True, 0.60, 0.95, []),
        FusionRule(2, "high-risk-class", "attack", "normal", "high", 20, True, None, None,
                   ["HEARTBLEED", "INFILTRATION", "WEB_ATTACK_SQL_INJECTION"]),
        FusionRule(3, "confident-attack", "attack", "normal", "high", 30, True, 0.90, None, []),
        FusionRule(4, "uncertain-attack", "attack", "normal", "medium", 40, True, 0.60, None, []),
        FusionRule(7, "any-attack-floor", "attack", "any", "medium", 45, True, None, None, []),
        FusionRule(5, "unknown-anomaly", "normal", "anomaly", "medium", 50, True, None, 0.95, []),
        FusionRule(6, "fallback", "any", "any", "low", 100, True, None, None, []),
    ]


def rules_to_json(rules: Sequence[FusionRule]) -> str:
    return json.dumps([asdict(r) for r in rules], ensure_ascii=False, indent=2)
