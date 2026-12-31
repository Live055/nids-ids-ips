# 补充实验记录（真实数据，2026-12-31）

所有结果均来自真实 CICIDS2017 数据与项目实际脚本运行，报告文件在 `data/processed/`。

## 1. 类别权重方案对比（`exp_weight_compare.py`）

同一真实切分、同一预处理、固定 200 棵树 / 早停 20（与主模型 1000 树区分，用于策略对比）：

| 方案 | 测试 Accuracy | 测试 macro-F1 | Web Brute F1 | Web XSS F1 | Bot F1 | 权重范围 |
|---|---:|---:|---:|---:|---:|---|
| 标准加权 n/(k·count) | 0.9970 | 0.8381 | 0.346 | 0.250 | 0.730 | 0.083 ~ 16,177 |
| 不加权（全 1） | 0.9987 | 0.8563 | 0.615 | 0.144 | 0.809 | 1.0 |
| 加权封顶 100 | 0.9971 | 0.8154 | 0.396 | 0.210 | 0.718 | 0.083 ~ 100（截断 1,335 条） |

结论（如实）：200 树设置下，不加权整体最好且 Brute Force/Bot 更好，但 XSS 明显更差；标准加权对 XSS 有帮助但对极小类（如 Heartbleed）放大过猛会拖累整体。权重方案需要按目标指标取舍，后续可结合阈值/少数类重采样再调。主模型仍保留标准加权 1000 树版本，二者不混用。

## 2. 按采集日切分的跨天实验（`exp_cross_day.py`）

训练：周一至周五上午 6 个文件（13 类，含 BENIGN/Bot/Web/DoS/Patator 等）；验证：训练部分内按重复组随机 20%（早停用）；测试：周五下午 PortScan + DDoS 两个文件（512,212 行，含 158,930 PortScan、128,027 DDoS、225,255 BENIGN）。

- 训练集**没有** PortScan 与 DDoS 两个类别；
- XGBoost 测试：Accuracy 0.4373，macro-F1 0.0456，weighted-F1 0.301；
  PORTSCAN recall 0 / DDOS recall 0；BENIGN recall 0.994、precision 0.522、F1 0.685。
- IF：验证集阈值选到 1.0，测试 recall 0、FPR 0、告警 0（门禁记录 warning：验证 recall 低于 min_recall）。

结论（如实）：闭集 XGBoost 面对完全未见过的新攻击类别无法识别，跨天/新类型场景下性能大幅下降；严格 FPR 约束下 IF 在本切分上也没有告警。这是本方案的真实局限，说明后续需要未知攻击处理/更灵活阈值策略，不应在论文中夸大为“通用未知攻击防御”。主实验仍采用官方 15 类全类别场景的重复组分层切分。

## 3. Isolation Forest 参数敏感性（`exp_if_sensitivity.py`）

真实同一切分；n_estimators 扫描：

| n_estimators | 所选阈值 | 测试 recall | 测试 FPR | 测试 ROC-AUC | 测试 PR-AUC |
|---:|---:|---:|---:|---:|---:|
| 50 | 0.99 | 0.1055 | 0.0097 | 0.7156 | 0.4416 |
| 100 | 0.99 | 0.2140 | 0.0097 | 0.7430 | 0.4686 |
| 200（主模型） | 0.99 | 0.1961 | 0.0097 | 0.7381 | 0.4619 |
| 400 | 0.99 | 0.2534 | 0.0097 | 0.7380 | 0.4696 |

contamination（n_estimators=100）：auto / 0.01 / 0.05 / 0.1 四组的阈值、recall、FPR、ROC-AUC **完全一致**（0.99 / 0.2140 / 0.0097 / 0.7430）。原因是项目不使用 contamination 推出的 predict 切点，而是用 decision_function 的 ECDF 校准 + 验证集选阈值，contamination 只影响 offset_ 常数平移，经 ECDF 后不变。

结论：n_estimators 增大总体略有提升（50 明显偏弱），200 与 400 接近；contamination 对本项目流程不产生实质影响。

## 4. 主工程 PCAP 六场景对照（`exp_pcap_compare.py`）

按任务 06 已验收的六组小 PCAP 参考结果，用主工程 `src/nids/realtime/flow.py` 重新生成同场景小 PCAP 并核对关键字段：**26 项检查全部通过**。

- 01 单 SYN：本项目保留 1 条单包流（参考工具输出 0 行，属于已声明差异）；
- 02 TCP+FIN：4/3 包、载荷 8/3、Fwd Header 80、时长 600000 μs、ddof=1 标准差 4.0 与 √3 一致；
- 03 RST：3/1 包、Fwd Header 60、时长 300000 μs，RST 当前包计入后立即结算；
- 04 UDP 双向：2/2 包、载荷 6/8、头长 16、时长 750000 μs；
- 05 重传乱序：前向载荷总长 16，时间戳回退被记录为 timestamp_order_error；
- 06 五元组复用：RST 结算后同一五元组新连接形成 2 条流（各 2/1 包）。

边界：只对照六组小 PCAP；完整 CICIDS2017 PCAP 逐流一致性仍未验证。

## 5. 真实防火墙 real 模式全链路

见 `docs/nftables_vm_test.md` 第 5 节与 `data/processed/vm_real_mode_e2e_report.json`：
API 切换 real（需 `NIDS_ALLOW_REAL_FIREWALL=1`）→ 真实 DDoS 样本单条检测 → 高风险 → 自动写入 nftables 黑名单 → defense_rule/audit 落库 → 解封删除内核元素并写审计，全链路在隔离 VM 通过。

## 6. 在线抓包最小服务

- `src/nids/realtime/live.py`：FlowTracker 增量流跟踪 + capture_live（Scapy 网卡监听）+ capture_from_pcap 回放；
- 离线回放：`stage11_live_capture.py --pcap demo.pcap` 通过（2 流，正常形态 low，单 SYN 零时长按契约拒绝）；
- 实机监听：在隔离 VM 的 lo 网卡实测通过——发送 4 个 UDP 包，捕获报告 `packets_total=8, flows_total=1, mode=live_capture`，形成 1 条 UDP 流。
- 边界：只是最小在线演示；还没有常驻后台服务化、队列缓冲、持续写库与前端实时推送。
