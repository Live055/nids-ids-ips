# 项目进度总结（阶段 0–12，截至 2026-12-31）

> 所有数字均来自真实 CICIDS2017 全量数据运行，未编造。

## 已完成能力

| 阶段 | 能力 | 真实结果 | 关键产物 |
|---|---|---|---|
| 0 | 工程骨架 + 冻结契约（24 特征 / 15 标签）+ 数据画像 | 8 CSV / 2,830,743 行；修复 Web Attack 标签 U+FFFD 编码损坏 | `data/processed/profile_report.json` |
| 1 | 加载 + 防泄漏切分（特征重复组+分层）+ 仅训练集拟合预处理 | train 1,698,616 / val 566,064 / test 566,063 | `models/preprocessor.joblib`、`data/processed/split_indices.npz`、`stage1_report.json` |
| 2 | XGBoost 15 类分类 | 1000 树：test Accuracy 0.9985，macro-F1 0.8799，weighted-F1 0.9986（best_iteration=998）；300 树旧版备份对照 | `models/xgb_bundle.joblib`、`stage2_xgb_report.json`、`xgb_bundle_300.joblib` |
| 3 | Isolation Forest（仅正常流量）+ ECDF 校准 + 验证集阈值 + 上线门禁 | 阈值 0.99；test recall 0.1961，precision 0.8325，FPR 0.0097，ROC-AUC 0.7381 | `models/if_bundle.joblib`、`stage3_if_report.json` |
| 4 | 结构化融合规则矩阵 + 测试集评估 | 1000 树模型下高风险：P 0.9955 / R 0.9965 / 误报率 0.0011；中+高：P 0.9570 / R 0.9997 / 误报率 0.0110；覆盖 4320 组合 0 未覆盖 | `src/nids/fusion/rules.py`、`stage4_fusion_report.json` |
| 5 | SQLite 六表 + 模拟防御引擎 + nftables 命令构造（不执行） | pytest 全过；建库 6 表 / 2 白名单 / 7 融合规则 | `data/nids.db`、`src/nids/defense/` |
| 6 | 端到端检测流水线 + FastAPI 接口 | 1000 行真实测试流量：low 991 / medium 7 / high 2，自动封禁 2 条 + 审计；API 15 条路径 | `src/nids/service.py`、`src/nids/api/app.py`、`data/nids_demo.db` |
| 7 | Vue3 + TypeScript 管理界面 | 8 个页面；`npm run build` 通过（约 1s）；dev server + /api 代理联调通过 | `frontend/` |
| 8 | 消融实验汇总 + 性能评估 | 单条端到端 35.5 ms，批量 0.31 ms/行，模拟封禁 4.03 ms/条、成功率 100% | `scripts/stage8_ablation_perf.py`、`stage8_ablation_perf_report.json` |
| 9 | Scapy 实时链最小实现 | 双向组流 + 24 特征；合成演示 PCAP 2 流：正常形态 low，单 SYN 零时长按契约拒绝；5 个专项测试 | `src/nids/realtime/flow.py`、`scripts/stage9_realtime_demo.py` |
| 10 | 真实 nftables 隔离 VM 实测 | Ubuntu 24.04 / nftables 1.0.9：封禁/解封/超时过期/注入拒绝/真实丢包计数/白名单优先全部通过；重载持久化后可用；重复 add 不刷新 timeout | `scripts/vm_nft_test.py`、`docs/nftables_vm_test.md`、`data/processed/vm_nft_test_report.json` |
| 11 | API real 模式全链路 + 在线抓包最小服务 | 真实 DDoS 样本经 API：检测→高风险→真实 nftables 封禁→落库/审计→API 解封→删除内核元素；FlowTracker/capture_live 在 VM lo 实测捕获 1 条 UDP 流 | `data/processed/vm_real_mode_e2e_report.json`、`src/nids/realtime/live.py`、`scripts/stage11_live_capture.py` |
| 12 | 补充实验（权重/跨天/IF 敏感/PCAP 对照） | 权重三方案、跨天切分（未见类别识别失败的真实局限）、IF 敏感性与 contamination 不变性、六组 PCAP 对照 26/26 通过 | `docs/experiments.md`、`data/processed/exp_*.json` |

## XGBoost 300 树 vs 1000 树（真实测试集）

| 指标 | 300 树 | 1000 树 | 变化 |
|---|---:|---:|---|
| Accuracy | 0.9978 | 0.9985 | +0.0007 |
| macro-F1 | 0.8613 | 0.8799 | +0.0186 |
| weighted-F1 | 0.9981 | 0.9986 | +0.0005 |
| Brute Force F1 | 0.446 | 0.605 | +0.159 |
| XSS F1 | 0.363 | 0.464 | +0.101 |
| Bot F1 | 0.748 | 0.761 | +0.013 |

说明：1000 树 best_iteration=998 仍几乎用满上限，但 macro-F1 与 Web 攻击类明显改善；继续加树收益可能递减，本轮保留 1000 树为当前模型。

## 测试

`python -m pytest -q` → 41 passed；`cd frontend && npm run build` 通过。

## 对照毕设要求的完成度

| 要求 | 状态 |
|---|---|
| V1：环境 / 数据处理 / XGB / IF / 双模型检测 | ✅ |
| V1：检测→落库→自动封禁 端到端串联 | ✅ 已实现（`stage6_detect_pipeline.py`，模拟模式） |
| V1：nftables 基础联动 | ✅ 模拟模式 + 隔离 VM 真实 nftables 实测通过（2026-12-31） |
| V2：融合/风险评估/自动防御/白名单/过期解封/审计 | ✅ 引擎逻辑齐（定时解封需外部定时调用） |
| V2：FastAPI 后端接口 | ✅ 核心接口已实现（15 条路径，测试覆盖） |
| V2：Vue3 管理界面 | ✅ 已完成（8 页面：仪表盘/单条/批量/规则/封禁/白名单/审计/配置） |
| V2：系统测试/性能评估/消融实验 | ✅ 已完成（41 个 pytest 用例；单模型 vs 融合对比、单条/批量耗时与模拟封禁耗时见 `stage8_ablation_perf_report.json`，权重/跨天/IF 敏感性/PCAP 对照见 `docs/experiments.md`） |
| 实时流量采集（Scapy 组流→特征→推理） | ⚠️ 最小在线服务完成（离线回放 + VM lo 网卡实测）；未做常驻后台服务/消息队列/前端实时推送 |
| PCAP 与 CSV 双链路特征对照 | ✅ 主工程与六组小 PCAP 参考结果 26/26 通过；完整 CICIDS PCAP 逐流对照仍未做（范围已注明） |
| API real 模式真实防火墙 | ✅ 隔离 VM 全链路通过（需 `NIDS_ALLOW_REAL_FIREWALL=1`） |

**当前覆盖范围（按已交付物计，不使用主观百分比）**：阶段 0–12 全部完成，包含 24 特征 / 15 标签冻结契约、真实全量数据训练与评估、结构化融合、SQLite 六表与模拟防御、15 条 FastAPI 接口、Vue3 8 页面、隔离 VM 真实 nftables 全链路、消融与补充实验。尚未覆盖项见下方「后续可选工作」与「已知短板」。

## 已知短板（论文必须如实写）

- XGBoost 1000 树仍接近用满上限（best_iteration=998）；300→1000 树 macro-F1 0.8613→0.8799，Web 攻击类改善，但继续加树收益可能递减。
- Web Attack 三类与 Bot 识别仍偏弱：Brute Force F1 0.605、XSS F1 0.464、Bot F1 0.761（测试集，1000 树）。
- 稀有类 support 极少：SQL Injection 4、Infiltration 7、Heartbleed 2。
- 训练权重极端：Heartbleed 仅 7 条，sample_weight 最大约 16,177。
- IF 仅学正常流量，召回约 19.6%，只能作为“未知异常提醒”，不能单独当检测器。
- 真实 nftables 已在隔离 VM 实测通过（详见 `docs/nftables_vm_test.md`）；阿里云 ECS 上仍待部署；PCAP 逐流全量对照未完成；15 类标签计数已全量复验（阶段 0）。

## 后续可选工作（均未计入阶段 0–12 交付）

1. 阿里云 ECS 部署与真机 nftables 长期稳定性验证（隔离 VM 全链路已通过）
2. 完整 CICIDS2017 PCAP 逐流特征对照（当前仅六组小 PCAP 26/26 通过）
3. 常驻后台实时采集服务（消息队列 / 前端实时推送；当前为离线回放 + VM lo 最小在线服务）
4. 定时解封调度器（当前由外部定时调用 `DefenseEngine.release_expired()`）
5. 长尾类别（Heartbleed / Infiltration / SQL Injection）与 IF 召回改进
