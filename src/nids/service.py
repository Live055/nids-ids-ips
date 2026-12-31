"""阶段 6：端到端检测流水线（模型打分 → 融合 → 写库 → 自动防御）。

职责：
- 加载 XGBoost / Isolation Forest 产物与数据库中的融合规则；
- 对单条或批量特征做检测，输出与原契约一致的字段；
- 检测记录写入 detection 表（批量写入 detection_batch）；
- 高风险记录触发 DefenseService 自动封禁（simulated 模拟模式默认）。
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
import pandas as pd

from nids.contracts import (
    CANONICAL_LABELS,
    CANONICAL_TO_RAW,
    FEATURE_SCHEMA,
)
from nids.db.database import utc_now
from nids.db.seed import load_rules_from_db
from nids.defense.backends import FirewallBackend, SimulatedBackend
from nids.defense.engine import DefenseService
from nids.fusion.rules import evaluate, evaluate_batch
from nids.models.iforest import ecdf_score

_ALLOWED_META = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol"}


def validate_features_dict(features: Any) -> Dict[str, float]:
    """严格校验单条特征：必须恰好包含 24 个 FeatureSchema 键，值为有限数值。"""
    if not isinstance(features, dict):
        raise ValueError("features 必须是对象")
    keys = set(features)
    missing = [c for c in FEATURE_SCHEMA if c not in keys]
    extra = sorted(k for k in keys if k not in FEATURE_SCHEMA)
    if missing:
        raise ValueError(f"features 缺少特征：{missing}")
    if extra:
        raise ValueError(f"features 含未定义字段：{extra}")
    out: Dict[str, float] = {}
    for c in FEATURE_SCHEMA:
        v = features[c]
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"特征 {c} 必须是数值")
        fv = float(v)
        if not np.isfinite(fv):
            raise ValueError(f"特征 {c} 必须是有限数值")
        out[c] = fv
    return out


def validate_meta(meta: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """校验流元数据（可选）：端口 0~65535，protocol TCP/UDP。"""
    if meta is None:
        return {}
    if not isinstance(meta, dict):
        raise ValueError("meta 必须是对象")
    unknown = sorted(k for k in meta if k not in _ALLOWED_META)
    if unknown:
        raise ValueError(f"meta 含未知字段：{unknown}")
    out: Dict[str, Any] = {}
    for k in ("src_ip", "dst_ip"):
        v = meta.get(k)
        if v is None or (isinstance(v, float) and np.isnan(v)):
            out[k] = None
        elif isinstance(v, str):
            out[k] = v
        else:
            raise ValueError(f"{k} 必须是字符串")
    for k in ("src_port", "dst_port"):
        v = meta.get(k)
        if v is None or (isinstance(v, float) and np.isnan(v)):
            out[k] = None
        elif isinstance(v, bool):
            raise ValueError(f"{k} 必须是 0~65535 的整数")
        elif isinstance(v, (int, np.integer)):
            iv = int(v)
            if not 0 <= iv <= 65535:
                raise ValueError(f"{k} 必须是 0~65535 的整数")
            out[k] = iv
        elif isinstance(v, float) and v.is_integer() and 0 <= int(v) <= 65535:
            out[k] = int(v)
        else:
            raise ValueError(f"{k} 必须是 0~65535 的整数")
    proto = meta.get("protocol")
    if proto is not None and (not isinstance(proto, str) or proto not in ("TCP", "UDP")):
        raise ValueError("protocol 只能是 TCP 或 UDP")
    out["protocol"] = proto
    return out


class NIDSPipeline:
    """检测流水线：模型 + 融合规则 + 数据库 + 防御服务。"""

    def __init__(
        self,
        conn: sqlite3.Connection,
        xgb_bundle: Dict[str, Any],
        if_bundle: Dict[str, Any],
        defense_config: Optional[Dict[str, Any]] = None,
        backend: Optional[FirewallBackend] = None,
        mode: Optional[str] = None,
        xgb_model_id: Optional[int] = None,
        if_model_id: Optional[int] = None,
    ) -> None:
        self.conn = conn
        self.xgb_bundle = xgb_bundle
        self.if_bundle = if_bundle
        self.xgb_model_id = xgb_model_id
        self.if_model_id = if_model_id
        cfg = defense_config or {}
        self.mode = mode or cfg.get("mode", "simulated")
        if backend is None:
            if self.mode != "simulated":
                raise ValueError("real 模式必须显式提供真实防火墙后端")
            backend = SimulatedBackend()
        self.backend = backend
        self.defense = DefenseService(conn, backend, cfg, mode=self.mode)

    # ------------------------------------------------------------ 打分
    def score_frame(self, features_df: pd.DataFrame) -> Dict[str, np.ndarray]:
        """对一个特征 DataFrame（需含 24 特征列）执行双模型打分 + 融合。"""
        missing = [c for c in FEATURE_SCHEMA if c not in features_df.columns]
        if missing:
            raise ValueError(f"缺少 FeatureSchema 列：{missing}")
        x_df = features_df[FEATURE_SCHEMA]
        n = len(x_df)
        if n == 0:
            raise ValueError("输入特征为空")

        # XGBoost
        xgb_prep = self.xgb_bundle["preprocessor"]
        x_mat = xgb_prep.transform(x_df).to_numpy(dtype=np.float32)
        model = self.xgb_bundle["model"]
        proba = model.predict_proba(x_mat)
        class_ids = model.classes_.astype(int)
        class_names = np.array([CANONICAL_LABELS[i] for i in class_ids], dtype=object)
        pred_idx = np.argmax(proba, axis=1)
        xgb_canonical = class_names[pred_idx]
        xgb_confidence = proba[np.arange(n), pred_idx].astype(float)
        benign_col = CANONICAL_LABELS.index("BENIGN")
        benign_pos = int(np.where(class_ids == benign_col)[0][0])
        xgb_attack_score = (1.0 - proba[:, benign_pos]).astype(float)

        # Isolation Forest
        if_prep = self.if_bundle["preprocessor"]
        if_raw = self.if_bundle["model"].decision_function(
            if_prep.transform(x_df).to_numpy(dtype=np.float64)
        )
        if_anomaly_score = ecdf_score(self.if_bundle["ref_sorted"], -if_raw)
        if_threshold = float(self.if_bundle["if_threshold"])
        if_is_anomaly = if_anomaly_score >= if_threshold

        # 融合规则矩阵（从数据库读取最新规则）
        rules = load_rules_from_db(self.conn)
        fused = evaluate_batch(rules, xgb_canonical, xgb_confidence, if_anomaly_score, if_threshold)
        return {
            "xgb_canonical": xgb_canonical,
            "xgb_confidence": xgb_confidence,
            "xgb_attack_score": xgb_attack_score,
            "if_raw_score": if_raw,
            "if_anomaly_score": if_anomaly_score,
            "if_is_anomaly": if_is_anomaly,
            "risk_level": fused["risk_level"],
            "hit_rule": fused["hit_rule"],
            "if_threshold": if_threshold,
        }

    # ------------------------------------------------------------ 写库辅助
    def _insert_detection(
        self,
        scores: Dict[str, Any],
        idx: int,
        detect_time: str,
        meta: Dict[str, Any],
        batch_id: Optional[int],
        raw_features: Optional[str] = None,
    ) -> int:
        canonical = str(scores["xgb_canonical"][idx])
        xgb_label = CANONICAL_TO_RAW[canonical]
        cur = self.conn.execute(
            "INSERT INTO detection "
            "(detect_time, batch_id, xgb_model_id, if_model_id, src_ip, dst_ip, src_port, dst_port, "
            " protocol, xgb_label, xgb_confidence, xgb_attack_score, if_raw_score, if_anomaly_score, "
            " if_is_anomaly, risk_level, hit_rule, raw_features, run_mode) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                detect_time, batch_id, self.xgb_model_id, self.if_model_id,
                meta.get("src_ip"), meta.get("dst_ip"), meta.get("src_port"), meta.get("dst_port"),
                meta.get("protocol"), xgb_label,
                float(scores["xgb_confidence"][idx]),
                float(scores["xgb_attack_score"][idx]),
                float(scores["if_raw_score"][idx]),
                float(scores["if_anomaly_score"][idx]),
                1 if bool(scores["if_is_anomaly"][idx]) else 0,
                str(scores["risk_level"][idx]),
                json.dumps([int(x) for x in np.atleast_1d(scores["hit_rule"][idx])]),
                raw_features,
                self.mode,
            ),
        )
        return int(cur.lastrowid)

    @staticmethod
    def _result_dict(
        record_id: int,
        scores: Dict[str, Any],
        idx: int,
        detect_time: str,
        run_mode: str,
    ) -> Dict[str, Any]:
        canonical = str(scores["xgb_canonical"][idx])
        return {
            "record_id": int(record_id),
            "xgb_model_id": None,
            "if_model_id": None,
            "xgb_label": CANONICAL_TO_RAW[canonical],
            "xgb_confidence": float(scores["xgb_confidence"][idx]),
            "xgb_attack_score": float(scores["xgb_attack_score"][idx]),
            "if_raw_score": float(scores["if_raw_score"][idx]),
            "if_anomaly_score": float(scores["if_anomaly_score"][idx]),
            "if_is_anomaly": bool(scores["if_is_anomaly"][idx]),
            "risk_level": str(scores["risk_level"][idx]),
            "hit_rule": [int(x) for x in np.atleast_1d(scores["hit_rule"][idx])],
            "detect_time": detect_time,
            "run_mode": run_mode,
        }

    # ------------------------------------------------------------ 单条检测
    def detect_single(
        self,
        features: Dict[str, float],
        meta: Optional[Dict[str, Any]] = None,
        auto_defend: bool = True,
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """单条检测：校验 → 打分 → 融合 → 写库 → 高风险自动封禁。"""
        feat = validate_features_dict(features)
        meta_clean = validate_meta(meta)
        detect_time = now or utc_now()
        frame = pd.DataFrame([feat])

        # 单条用单条规则引擎（与批量同语义）
        scores = self.score_frame(frame)
        canonical = str(scores["xgb_canonical"][0])
        rules = load_rules_from_db(self.conn)
        fused = evaluate(
            rules,
            CANONICAL_TO_RAW[canonical],
            float(scores["xgb_confidence"][0]),
            float(scores["if_anomaly_score"][0]),
            float(scores["if_threshold"]),
            xgb_canonical_label=canonical,
        )
        if fused["risk_level"] != str(scores["risk_level"][0]):
            raise RuntimeError("单条与批量融合结果不一致")
        scores["hit_rule"] = np.array([fused["hit_rule"][0]], dtype=np.int64)

        record_id = self._insert_detection(
            scores, 0, detect_time, meta_clean, None,
            raw_features=json.dumps(feat, ensure_ascii=False),
        )
        self.conn.commit()
        result = self._result_dict(record_id, scores, 0, detect_time, self.mode)
        result["xgb_model_id"] = self.xgb_model_id
        result["if_model_id"] = self.if_model_id
        result["defense"] = None
        if auto_defend:
            result["defense"] = self.defense.handle_detection(
                record_id, result["risk_level"], meta_clean.get("src_ip"), now=detect_time
            )
        return result

    # ------------------------------------------------------------ 批量检测
    def detect_batch(
        self,
        features_df: pd.DataFrame,
        meta_df: Optional[pd.DataFrame] = None,
        auto_defend: bool = True,
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """批量检测：建批次 → 逐行写检测 → 高风险自动封禁 → 更新批次状态。"""
        if not isinstance(features_df, pd.DataFrame) or features_df.empty:
            raise ValueError("批量输入为空")
        missing = [c for c in FEATURE_SCHEMA if c not in features_df.columns]
        if missing:
            raise ValueError(f"缺少 FeatureSchema 列：{missing}")
        clean_features = features_df[FEATURE_SCHEMA].reset_index(drop=True)
        n = len(clean_features)
        created_at = now or utc_now()

        if meta_df is not None:
            if len(meta_df) != n:
                raise ValueError("meta_df 行数必须与 features 一致")
            metas = [validate_meta(meta_df.iloc[i].to_dict()) for i in range(n)]
        else:
            metas = [validate_meta(None) for _ in range(n)]

        cur = self.conn.execute(
            "INSERT INTO detection_batch "
            "(status, total_rows, accepted_rows, processed_rows, failed_rows, created_at, started_at) "
            "VALUES ('running', ?, ?, 0, 0, ?, ?)",
            (n, n, created_at, created_at),
        )
        batch_id = int(cur.lastrowid)
        self.conn.commit()

        try:
            scores = self.score_frame(clean_features)
            scores_single = {k: v for k, v in scores.items()}
            record_ids: List[int] = []
            for i in range(n):
                record_ids.append(
                    self._insert_detection(scores_single, i, created_at, metas[i], batch_id)
                )
            self.conn.execute(
                "UPDATE detection_batch SET processed_rows = ? WHERE id = ?",
                (n, batch_id),
            )
            self.conn.commit()
        except Exception as exc:
            self.conn.rollback()
            self.conn.execute(
                "UPDATE detection_batch SET status='failed', error_message=?, finished_at=? WHERE id=?",
                (str(exc), now or utc_now(), batch_id),
            )
            self.conn.commit()
            raise

        defense_actions: List[Dict[str, Any]] = []
        if auto_defend:
            high_idx = np.where(scores["risk_level"] == "high")[0]
            for i in high_idx:
                action = self.defense.handle_detection(
                    record_ids[int(i)], "high", metas[int(i)].get("src_ip"), now=created_at
                )
                defense_actions.append(action)

        finished = now or utc_now()
        self.conn.execute(
            "UPDATE detection_batch SET status='succeeded', finished_at=? WHERE id=?",
            (finished, batch_id),
        )
        self.conn.commit()

        risk_counts = {
            lv: int((scores["risk_level"] == lv).sum()) for lv in ("low", "medium", "high")
        }
        action_counts: Dict[str, int] = {}
        for a in defense_actions:
            key = f"{a.get('action')}:{a.get('reason', '')}"
            action_counts[key] = action_counts.get(key, 0) + 1
        return {
            "batch_id": batch_id,
            "total_rows": n,
            "accepted_rows": n,
            "processed_rows": n,
            "batch_status": "succeeded",
            "created_at": created_at,
            "finished_at": finished,
            "risk_counts": risk_counts,
            "defense_action_counts": action_counts,
            "defense_action_count_total": len(defense_actions),
        }
