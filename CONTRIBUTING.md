# 贡献指南（测试与改进）

感谢你愿意测试和改进这个项目！这是一个毕业设计项目（基于机器学习的网络入侵检测与防御系统），
欢迎通过 Issue 提问题和建议，或通过 Pull Request 提交改进。

## 先跑起来

```bash
git clone https://github.com/Live055/nids-ids-ips.git
cd nids-ids-ips

python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

python scripts/stage5_init_db.py     # 初始化本地数据库 data/nids.db
python -m pytest -q                  # 应通过全部 41 个测试
```

启动系统（前端 + 后端同一端口，仓库不含前端构建产物与依赖）：

```bash
cd frontend
npm install
npm run build
cd ..
python -m uvicorn nids.api.app:create_app --factory --app-dir src --host 127.0.0.1 --port 8000
# 浏览器打开 http://127.0.0.1:8000/
```

如需重训模型或复现实验，请按 `docs/数据获取.md` 自行下载 CICIDS2017 的 8 个 CSV 放到 `data/raw/`。
仓库已包含训练好的模型（`models/`），仅运行系统不需要原始数据集。

## 如何提 Issue

- 使用仓库的 Issue 模板（Bug 反馈 / 功能建议），尽量说明：复现步骤、期望行为、实际行为、环境（系统 / Python 版本）、日志或截图。
- 不要贴出真实密码、Token、私钥、生产环境 IP 或敏感数据。
- 涉及安全漏洞（如命令注入、越权）请不要公开细节，先通过仓库所有者私下联系。

## 如何提交 Pull Request

1. Fork 本仓库到你的 GitHub 账号；
2. 从 `main` 新建分支：`git checkout -b fix/xxx` 或 `feature/xxx`；
3. 修改代码 / 文档，保持中文注释与现有代码风格；
4. 运行测试并确保全部通过：`python -m pytest -q`；前端改动请确保 `cd frontend && npm run build` 通过；
5. 如修改模型或实验，请同步更新 `docs/PROGRESS.md` / `docs/experiments.md` 中的真实结果，**不得编造数据**；
6. 提交并推送到你的 Fork，然后在 GitHub 发起 Pull Request 到本仓库 `main`，写清改动目的与验证方式。

维护者审核通过后合并；通过 PR 方式你无法直接修改本仓库（除非被添加为 Collaborator）。

## 项目红线（改动前请阅读）

- XGBoost 做已知 15 类分类；Isolation Forest 只用训练集正常流量训练，异常度**不是攻击概率**；
- 两个模型输出语义不同，**禁止加权求和 / 构造 fused_score**，融合只走结构化规则矩阵；
- 任何学习式预处理/采样只在训练集拟合，禁止数据泄漏；
- 默认 `simulated` 模拟防御；真实 nftables 仅限隔离环境，且 API 需显式设置 `NIDS_ALLOW_REAL_FIREWALL=1`；
- 禁止把模型输出直接拼接 shell 命令；禁止伪造实验数据或把合成数据当真实结果。

## 许可证

本项目使用 MIT License，详见 [LICENSE](LICENSE)。提交贡献即表示同意以相同许可证发布。
