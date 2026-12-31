# 基于机器学习的企业网络入侵检测与防御系统

毕业设计主工程。技术路线：Python 3.11 + XGBoost（已知攻击分类）+ Isolation Forest（仅正常流量训练的异常检测）+ 结构化融合规则 + FastAPI + SQLite + Vue3 + nftables（默认 simulated 模拟防御）。

## 界面截图

| 仪表盘（Bento 布局 + 雷达主视觉） | 封禁记录 |
|---|---|
| ![dashboard](docs/images/dashboard.png) | ![defense](docs/images/defense.png) |

| 风险规则矩阵 | 登录页 |
|---|---|
| ![fusion](docs/images/fusion.png) | ![login](docs/images/login.png) |

截图中的 1000 条检测记录来自真实 CICIDS2017 测试集抽样（演示 IP 为 RFC 5737 文档地址段）。

## 目录结构

```text
nids/
├─ config/default.json      集中配置（路径、防御模式、白名单等）
├─ src/nids/
│  ├─ contracts.py          冻结契约：24 特征 / 15 标签（唯一来源，禁止别处重定义）
│  ├─ config.py             配置加载
│  └─ data/profile.py       阶段 0：数据画像（只读诊断）
├─ scripts/stage0_profile.py 阶段 0 入口
├─ tests/                   pytest 测试
├─ data/raw/                CICIDS2017 原始 CSV 放这里（不进代码库）
├─ data/processed/          画像报告等中间产物
├─ models/                  训练产物（后续阶段）
└─ logs/                    运行日志（后续阶段）
```

## 环境

- Python 3.11（本机 `D:\python\python.exe`，3.11.8）
- 安装依赖：

```bash
cd nids
python -m pip install -r requirements.txt
```

## 阶段 0：数据画像

1. 下载 CICIDS2017 MachineLearningCSV 的 8 个 CSV，放到 `data/raw/`（步骤、镜像地址与 SHA-256 见 `docs/数据获取.md`）。
2. 运行：

```bash
python scripts/stage0_profile.py
```

3. 报告写入 `data/processed/profile_report.json`：物理列数(=79)、重复表头、各列 NaN/Inf/非数值字符串计数、零时长行数、各原始标签计数、未登记标签、重复组数。

## 测试

```bash
python -m pytest -q
```

## 阶段进度

| 阶段 | 内容 | 状态 |
|---|---|---|
| 0 | 工程骨架 + 契约 + 数据画像 | ✅ 已完成（8 个 CSV / 2,830,743 行真实画像，报告 data/processed/profile_report.json） |
| 1 | 加载 + 防泄漏切分 + 仅训练集拟合预处理 | ✅ 已完成（train 1,698,616 / val 566,064 / test 566,063；产物 models/preprocessor.joblib、data/processed/split_indices.npz、stage1_report.json） |
| 2 | XGBoost 15 类训练与评估 | ✅ 已完成（1000 树上限：test acc 0.9985 / macro-F1 0.8799 / weighted-F1 0.9986，best_iteration=998；300 树旧版备份在 models/xgb_bundle_300.joblib、stage2_xgb_report_300.json） |
| 3 | Isolation Forest 异常检测与校准 | ✅ 已完成（真实数据：仅正常流量 954k 训练 / 409k 校准；验证集选阈值 0.99，测试集 recall 0.1961 / precision 0.8325 / FPR 0.0097 / ROC-AUC 0.7381；产物 models/if_bundle.joblib、data/processed/stage3_if_report.json） |
| 4 | 结构化融合规则矩阵与测试集评估 | ✅ 已完成（1000 树模型下测试集：high 级 P 0.9955 / R 0.9965 / 误标率 0.0011；覆盖 4320 组合未覆盖 0；产物 data/processed/stage4_fusion_report.json） |
| 5 | SQLite 数据库 + 防御引擎（模拟模式） | ✅ 已完成（6 张表、白名单 ip/cidr、自动封禁/解封/过期/回滚/审计、nftables 命令构造安全校验；产物 data/nids.db） |
| 6 | 端到端检测流水线 + FastAPI 接口 | ✅ 已完成（检测→融合→写库→自动封禁串联；API 15 个路径；端到端演示 1000 行真实测试流量：low 991 / medium 7 / high 2，自动封禁 2 条并留审计） |
| 7 | Vue3 + TypeScript 管理界面 | ✅ 已完成（8 个页面：仪表盘/单条检测/批量检测/风险规则/封禁记录/白名单/日志审计/系统配置；`npm run build` 通过，前后端代理联调通过） |
| 8 | 消融实验汇总 + 性能评估 | ✅ 已完成（XGB 单 / IF 单 / 融合 high / 融合中+高 对比表；单条端到端 35.5ms、批量 0.31ms/行、模拟封禁 4.03ms/条成功率 100%；产物 data/processed/stage8_ablation_perf_report.json） |
| 9 | Scapy 实时链最小实现（PCAP 组流 → 24 特征 → 检测） | ✅ 已完成（按任务 06 规则：双向流/超时/RST/FIN/零时长 nan/拒绝近似；合成演示 PCAP 2 流，正常形态判低风险，单 SYN 零时长按契约拒绝） |
| 10 | 真实 nftables 隔离 VM 实测 | ✅ 已完成（Ubuntu 24.04 / nftables 1.0.9：封禁、解封、超时过期、注入拒绝、真实丢包计数、白名单优先通过；重载持久化后可用；见 docs/nftables_vm_test.md） |
| 11 | API real 模式全链路 + 在线抓包最小服务 | ✅ 已完成（VM 上真实 DDoS 样本经 API：检测→高风险→真实 nftables 封禁→审计→解封；FlowTracker/capture_live 在 VM lo 实测捕获 UDP 流） |
| 12 | 补充实验（权重/跨天/IF 敏感/PCAP 对照） | ✅ 已完成（见 docs/experiments.md；跨天实验暴露了闭集模型对未见类别的真实局限） |
| 后续 | 阿里云 ECS 部署 | 待开发（可选） |

## 前端（Vue3）

**推荐：单端口运行**（后端直接托管 `frontend/dist`，无需另开前端服务）：

```bash
cd nids
python -m uvicorn nids.api.app:create_app --factory --app-dir src --host 127.0.0.1 --port 8000
# 浏览器打开 http://127.0.0.1:8000/
```

也可直接双击 `start_nids.bat`。修改前端代码后执行 `cd frontend && npm run build` 刷新页面即可；
如需前端热更新开发，可另开 `npm run dev`（5173 端口，/api 代理到 8000）。

前端页面与接口：仪表盘（真实总数）、单条检测（24 特征 + 元数据）、批量检测（CSV 上传 + 进度 + 分页结果）、风险规则编辑器（canonical 标签选择 + 校验）、封禁记录（手动封禁/解封/回滚 dry_run）、白名单、日志审计（检测/防御）、系统配置（运行模式/封禁时长）。
前端按任务 12 布局方案执行：无模型管理接口故不提供模型页；无趋势聚合接口故不伪造趋势图；不做加权求和/分数滑块。

## 运行

```bash
# 测试（共 41 个）
python -m pytest -q

# 阶段 0 数据画像（需先放 CSV 到 data/raw）
python scripts/stage0_profile.py

# 阶段 1 切分 + 预处理
python scripts/stage1_prepare.py

# 阶段 2 XGBoost 训练（真实数据约 5 分钟）
python scripts/stage2_train_xgb.py

# 阶段 3 Isolation Forest 训练
python scripts/stage3_train_if.py

# 阶段 4 融合规则测试集评估
python scripts/stage4_fusion_eval.py

# 阶段 5 建库 + 默认白名单/规则
python scripts/stage5_init_db.py

# 阶段 6 端到端演示（1000 行真实测试流量，演示 IP 用 198.51.100.x）
python scripts/stage6_detect_pipeline.py --limit 1000 --demo-ips --db data/nids_demo.db

# 阶段 8 消融实验 + 性能评估（读阶段 2/3/4 报告 + 实测耗时）
python scripts/stage8_ablation_perf.py

# 阶段 9 实时链最小演示（不传 --pcap 用内置合成演示 PCAP）
python scripts/stage9_realtime_demo.py
python scripts/stage11_live_capture.py --pcap xxx.pcap   # 在线抓包/回放最小演示

# 补充实验（真实数据，耗时较长）
python scripts/exp_weight_compare.py --variant weighted
python scripts/exp_cross_day.py
python scripts/exp_if_sensitivity.py
python scripts/exp_pcap_compare.py
```

真实防火墙模式安全开关：API 切到 real 模式前需在 Linux 目标机设置环境变量 `NIDS_ALLOW_REAL_FIREWALL=1`（未设置时 real 请求会被拒绝）。

## API 核心路径

`/api/health`、`/api/detect/single`、`/api/detect/batch`、`/api/detect/results`、`/api/detect/batches/{id}`、`/api/fusion/rules`、`/api/defense/bans`、`/api/defense/rollback`、`/api/whitelist`、`/api/log/detection`、`/api/log/defense`、`/api/config/run-mode`、`/api/config/ban-duration`、`/api/auth/status`。

## 铁律（来自项目需求与缺陷登记册）

- 所有实验数字必须真实运行产生；合成数据数字不得写成 CICIDS2017 结果。
- Isolation Forest 只用训练集 BENIGN 训练，异常度不是攻击概率；阈值/校准不碰测试集。
- 两个模型输出语义不同，**不做加权求和**，走结构化规则矩阵。
- 防御默认 `simulated`，不把模型输出直接拼命令；真实 nftables 只在隔离 Linux VM 启用，必须过白名单/阈值/最大时长/去重/审计/回滚。

## 参与贡献

欢迎提 Issue 或 Pull Request！详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

- 许可证：[MIT License](LICENSE)
- 提交 Issue 前请阅读 `.github/ISSUE_TEMPLATE/` 中的模板
