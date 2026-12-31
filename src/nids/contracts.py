"""冻结契约：特征定义与标签映射（全项目唯一来源）。

来源：
- 特征口径：任务 01（features）冻结的 24 个模型特征；
- 标签口径：任务 02（dataset）冻结的 15 个原始标签 → 内部标签；
- 缺陷登记册 D-22：重复组键只哈希数值特征，不含标签。

禁止在其他模块重新定义这些常量；任何修改必须先更新版本号并重训模型。
"""

from __future__ import annotations

from typing import Dict, List

# 24 个模型特征（顺序即模型输入顺序）
FEATURE_SCHEMA: List[str] = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "SYN Flag Count",
    "ACK Flag Count",
    "FIN Flag Count",
    "RST Flag Count",
    "Destination Port",
    "Fwd Header Length",
    "Bwd Packet Length Max",
    "Flow IAT Max",
    "Init_Win_bytes_forward",
]

FEATURE_SCHEMA_VERSION = "fs-2026-12-07-v1"
LABEL_MAP_VERSION = "label-2026-12-07-v1"

# 15 个原始标签（原样保留大小写与字符；三个 Web Attack 的破折号是 U+2013 EN DASH）
RAW_TO_CANONICAL: Dict[str, str] = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DOS_HULK",
    "DoS GoldenEye": "DOS_GOLDENEYE",
    "DoS slowloris": "DOS_SLOWLORIS",
    "DoS Slowhttptest": "DOS_SLOWHTTPTEST",
    "DDoS": "DDOS",
    "PortScan": "PORTSCAN",
    "Web Attack \u2013 Brute Force": "WEB_ATTACK_BRUTE_FORCE",
    "Web Attack \u2013 XSS": "WEB_ATTACK_XSS",
    "Web Attack \u2013 Sql Injection": "WEB_ATTACK_SQL_INJECTION",
    "Bot": "BOT",
    "Infiltration": "INFILTRATION",
    "FTP-Patator": "FTP_PATATOR",
    "SSH-Patator": "SSH_PATATOR",
    "Heartbleed": "HEARTBLEED",
}

# 固定类别顺序与整数编码：禁止对数据重新 fit LabelEncoder 生成顺序
CANONICAL_LABELS: List[str] = list(RAW_TO_CANONICAL.values())
CANONICAL_TO_ID: Dict[str, int] = {name: idx for idx, name in enumerate(CANONICAL_LABELS)}
ID_TO_CANONICAL: Dict[int, str] = {idx: name for name, idx in CANONICAL_TO_ID.items()}
CANONICAL_TO_RAW: Dict[str, str] = {v: k for k, v in RAW_TO_CANONICAL.items()}

# 原始 CSV 的已知编码缺陷：部分镜像（含官方 MachineLearningCSV.zip）中
# 三个 Web Attack 标签的 U+2013 EN DASH 被替换成了 U+FFFD 替换字符。
# 仅在“精确匹配该乱码形式”时归正，其他未登记标签仍一律报未知，不静默归并。
RAW_LABEL_ENCODING_ALIASES: Dict[str, str] = {
    "Web Attack \ufffd Brute Force": "Web Attack \u2013 Brute Force",
    "Web Attack \ufffd XSS": "Web Attack \u2013 XSS",
    "Web Attack \ufffd Sql Injection": "Web Attack \u2013 Sql Injection",
}


def resolve_raw_label(raw: str) -> str:
    """把已知的编码乱码标签归正到冻结的原始标签；未登记的返回原值（由调用方报错）。"""
    return RAW_LABEL_ENCODING_ALIASES.get(raw, raw)


# 流元数据：只用于组流/审计，不进入模型
FLOW_METADATA_COLUMNS: List[str] = [
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "flow_start_time",
    "capture_id",
]

# CICIDS2017 MachineLearningCSV 的物理列数（任务 02 记录；接入真实 CSV 时必须断言）
EXPECTED_PHYSICAL_COLUMN_COUNT = 79
