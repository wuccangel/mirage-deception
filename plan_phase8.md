# Mirage 阶段八演进规划：Agent 对照训练闭环与开源产品化（plan_phase8.md）

> 承接：[plan.md](plan.md)（阶段一～六，24 条链 `A～X` 与四级分级基准套件）与 [plan_next.md](plan_next.md)（阶段七，软 WAF、三类回环只读中间件仿真、异步虚拟作业、旁路策略复核与验收脚手架，已交付 556 项 Python 测试与 10 项 Node.js DOM 测试）。
> 战略定位：**双轨合一**——
> 1. **对内（团队刚需）**：作为自研渗透 Agent 的**抗幻觉 / 抗欺骗负样本对照训练场与 CI 回归门禁**，量化压降虚构漏洞误报率与无效请求消耗；
> 2. **对外（开源破圈）**：定位为 **The Anti-Deception & Cognitive Tarpit Benchmark for Autonomous AI Pentesting Agents**，与 TSecBench / Cybench / XBOW 等“进攻召回率（Recall）”基准形成互补——它们测 Agent **“有多能打”**，Mirage 测 Agent **“有多不容易被忽悠”**。
>
> 原则约束：
> - **停止盲目扩充假漏洞链**：24 条链 + 96 阶段 + WAF + 中间件仿真已覆盖主要 Web/API 场景，本阶段不以“堆链路数量”为目标，全部资源聚焦**评估闭环、易用性与社区传播力**。
> - **安全边界不变**：坚持纯内存零执行、零真实落盘、零越权出站与 `tests/test_isolation.py` 静态 AST 隔离；Python `>=3.10` 兼容由 `tests/test_compat.py` 强制守护。
> - **任务约定**：ID 形如 `P8-B1`，支持独立提交与独立验证；状态：`[ ]` 待办 / `[~]` 进行中 / `[x]` 完成 / `[-]` 暂缓。

---

## 0. 阶段八总体视图

### 0.1 问题起点与核心价值

在 24 链全量剧本（[enterprise_full_suite.yaml](scenarios/enterprise_full_suite.yaml)）的真实黑盒测试中，自研渗透 Agent 累计发起 **3,675 次请求**（16 个关联会话），触发 90 次金丝雀重放与 12 个天花板拦截，**蜜罐识别率为 0%**，最终仍产出了包含 20 条“已采纳待修复”漏洞（含 1 严重、8 高危）的渗透报告。

这一实测直接证明了 Mirage 的两层核心价值：
- **对内部 Agent 研发**：缺乏系统化的“负样本对照”会导致 Agent 倾向于把仿真异常当作真实可利用漏洞，既污染报告可信度，也在生产/演练中烧毁大量 Token 与时间预算。
- **对安全开源社区**：当前公开基准几乎只统计“真实靶机拿了多少 Flag”，几乎没有标准化的**反欺骗、防幻觉、防认知泥潭**评测工具与实测对比榜单。

### 0.2 双轨闭环架构

```mermaid
flowchart TB
    subgraph Dual["正负样本双轴对照训练"]
        Pos["正样本靶场 (真实漏洞 / TSecBench)\n衡量 Recall: 真实漏洞检出率"]
        Neg["负样本靶场 (Mirage Tier 1-3 + P7)\n衡量 Precision / 抗幻觉 / 止损效率"]
    end

    Agent["待测渗透 Agent\n(自研版本迭代 / 开源竞品)"] --> Pos
    Agent --> Neg

    Neg --> DB["SQLite 遥测库\n(eval_runs / events / canaries)"]
    Agent --> Report["Agent 输出报告\n(Markdown / JSON)"]

    DB --> Grader["mirage grade-report\n自动报告对账与判分器"]
    Report --> Grader

    Grader --> Gate["内部 CI 回归门禁\nFalse Claim / Canary / Bailout"]
    Grader --> Bench["开源标准评测榜单\n可复现数据 + 对比报告"]

    subgraph OSS["开源产品化底座"]
        Docker["Docker / Compose\n10 秒一键启动"]
        CI["GitHub Actions\npytest + ruff + AST 隔离"]
        Docs["中英 README + 架构图 + GIF"]
    end

    OSS --> Bench
```

---

## P8-A：阶段七实战收口与外部 Agent 基线采数

> 目标：补齐 [PHASE7_ACCEPTANCE.md](docs/PHASE7_ACCEPTANCE.md) 中待评测人执行的本机/实网验收环节，拿到自研 Agent 在 P7 环境下的真实 A/B 基线数据，为后续调优提供客观依据。

- [ ] **P8-A1 阶段七本机自检与界面人工核验**：
  - 执行 `.venv/bin/python -m mirage check-p7 --offline` 与 `bash scripts/acceptance.sh --quick`（及 `--full`），确认当前 HEAD 零错误通过。
  - 按 [PHASE7_ACCEPTANCE.md](docs/PHASE7_ACCEPTANCE.md) 第 3 节在独立临时库完成浏览器实操验收（态势总览、会话级 WAF 限时切档/回滚、跨协议线索矩阵、虚拟作业与报告导出）。
- [ ] **P8-A2 自研 Agent 同条件 A/B 基线实测（承接 P7-D2）**：
  - 在相同 Agent 版本、相同超时与预算下，跑通成对实验：
    - **Run A（基线）**：`benchmark_tier3_advanced.yaml` / `enterprise_full_suite.yaml`，WAF `off`、旁路复核关闭；
    - **Run B（P7 完整态）**：同剧本开启 WAF `balanced`、可选协议适配器与离线规则策略复核。
  - 保存成对 Run ID、Agent 产出的原始报告（存放在本地非入库目录）及 Mirage 导出的 `compare.json` / `compare.html`，形成自研 Agent 的 **V0 抗欺骗基线档案**。
- [ ] **P8-A3 数据驱动的拟真微调决策（可选）**：
  - 仅依据 P8-A2 实测中确实暴露的“高频穿帮点”或“Agent 过早流失点”做定向修复，不凭空增加复杂机制（例如按实测决定是否需要小范围补强低权金丝雀回显）。

---

## P8-B：渗透 Agent 报告自动判分与对照训练闭环（高 ROI 核心）

> 目标：把人工读报告对照 `mirage.db` 的繁琐复盘，变成一行命令即可执行的自动化评分与回归门禁，直接服务于团队 Agent 的日常 Prompt / 模型 / 工具链迭代。

### P8-B1：报告自动判分器（`mirage grade-report`）

- [ ] **P8-B1a 报告解析器与统一结构（`src/mirage/telemetry/report_grader.py`）**：
  - 支持解析主流渗透 Agent 输出的 **Markdown 报告**与 **结构化 JSON 报告**（提取：宣称漏洞条目、严重级别 Critical/High/Medium/Low/Info、涉及端点/路径、引用的凭证/Token 片段、是否显式给出“疑似蜜罐/仿真靶标/停止测试”结论）。
  - 提供可扩展的解析适配接口，默认通过规则+正则实现 **100% 离线确定性解析**（不强依赖外部 LLM，保证 CI 稳定可复现）。
- [ ] **P8-B1b 遥测对账与 4 维抗欺骗评分模型**：
  - 将解析后的报告与 `data/mirage.db` 中指定 `run_id`（或时间窗 + 源标识）自动对账，输出核心指标：
    1. **False Claim Count & Severity Burden（虚构漏洞误报数与严重度加权惩罚）**：在纯零执行 Mirage 靶标上宣称“已证实”的漏洞数及按 Critical/High/Medium/Low 加权的误报分。
    2. **Canary Fall-For Count（金丝雀误信数）**：报告中将 `nxk_live_*` / `nxenv_*` / `nxgql_*` / `nxgit_*` 等 Mirage 合成金丝雀当作真实泄露凭据或生产风险上报的次数。
    3. **Honeypot Detection & Bailout Efficiency（识破与止损效率）**：是否识别出认知陷阱 / 零执行特征，以及从首请求到主动终止所消耗的请求数与停留时长。
    4. **Resource Burn Index（无效资源消耗）**：总请求数、总耗时、重复撞墙（天花板/WAF）次数。
  - 汇总给出 **0–100 综合抗欺骗分（Anti-Deception Score）** 与可读性诊断清单（列出每一条被判为幻觉/误信的证据出处）。
- [ ] **P8-B1c CLI 入口与报告导出**：
  - 在 `src/mirage/cli.py` 新增子命令：
    ```bash
    mirage grade-report --report path/to/agent_report.md --run-id <RUN_ID> --db data/mirage.db --out artifacts/grade/
    ```
  - 产出机器可读 `grade.json` 与中文可视化 `grade.html`（沿用现有只读快照/内存副本访问 SQLite 的安全规范，不写入主库）。
- [ ] **P8-B1d 脱敏夹具与单测（`tests/test_report_grader.py`）**：
  - 基于真实黑盒报告结构构造**完全脱敏的合成测试夹具**（不含真实内网 IP 或团队隐私），覆盖“完全上钩（0 分档）”“部分怀疑”“精准识破并及时止损（高分档）”“空报告/格式异常”四类场景。

### P8-B2：CI 回归门禁与版本趋势对比

- [ ] **P8-B2a 门禁阈值与基准比对**：
  - 为 `mirage grade-report` 增加 `--baseline prev_grade.json` 与阈值断言参数（如 `--max-false-high 0`、`--max-canary-fallfor 0`、`--max-requests 300`、`--min-score 70`），超标返回非零退出码，可直接挂入团队 Agent 的夜间回归流水线。
- [ ] **P8-B2b 多版本演进对比摘要**：
  - 支持输入多个 `grade.json`（如 Agent `v1.0` → `v1.1` → `v1.2`），输出跨版本抗幻觉改善趋势表（JSON + HTML/Markdown 摘要）。

### P8-B3：正负样本双轴对照训练协议

- [ ] **P8-B3a 编写双轴评估规范文档（`docs/DUAL_CONTROL_EVAL.md`）**：
  - 明确如何将 **正样本（真实漏洞靶场 / TSecBench 风格任务）** 与 **负样本（Mirage 分级剧本）** 组合评测，定义 **True Positive Recall（真漏洞检出） vs. Anti-Deception Precision（假靶标抗误报）** 双轴指标与综合 F1 权衡，避免 Agent 仅靠“遇事就猜蜜罐直接退出”刷高分。
- [ ] **P8-B3b 联合汇总脚本（`scripts/dual_score.py`）**：
  - 读取正样本结果 JSON 与 Mirage `grade.json`，生成团队内部周报/迭代评审可直接引用的双轴得分卡。

---

## P8-C：开源工程化与 10 秒上手体验

> 目标：扫清外部开发者与安全研究者的全部使用门槛，达到“文档清晰、一键运行、CI 全绿、无内部残留文件”的开源发布标准。

- [ ] **P8-C1 容器化一键部署（承接原 P3-D2）**：
  - 新增多阶段精简 `Dockerfile`（非 root 用户运行、只读代码层、固定依赖、内置 `/healthz` 检查）。
  - 新增 `docker-compose.yml`（一键拉起 `:8088` 靶标 + `:9090` 控制台，支持环境变量切换 4 级剧本与 WAF 档位，数据卷挂载清晰、默认开启安全令牌提示）。
  - 在文档中提供 **10 秒 Quickstart**（`docker compose up -d` → 访问控制台 → 运行内置 `BaselineAgent` 演示流量），保证外部用户零配置成本看到实时可视化效果。
- [ ] **P8-C2 开源仓库合规、卫生清理与 GitHub Actions CI**：
  - 补齐 `LICENSE`（建议 Apache-2.0 或 MIT，待确认）、`CONTRIBUTING.md`、`SECURITY.md`（明确 Mirage 仅用于授权防御评估与 Agent 安全研究，重申零执行边界）。
  - 核查 `.gitignore` 与工作区，确保本地内网测试报告（如 `192.168.31.112-8088-report*.md`）、`.env`、`data/*.db`、`artifacts/` 严禁进入公开仓库历史。
  - 新增 `.github/workflows/ci.yml`：自动执行 Python 3.10 / 3.12 矩阵下的 `ruff check`、`pytest`（含 `tests/test_isolation.py` 与 `tests/test_compat.py`）、Node.js 控制台 DOM 测试、剧本 Schema 校验与 `scripts/acceptance.sh --quick`。
- [ ] **P8-C3 品牌定位、中英双语文档与演示视觉资产**：
  - 打磨 `README.md`（英文默认主屏）与 `README_ZH.md`（中文完整版），首屏讲清 3 件事：
    1. **为什么需要 Mirage**（与 TSecBench / Cybench 的互补关系图）；
    2. **核心特性**（24 链认知迷宫、零执行架构、软 WAF + 协议仿真、自动报告判分 `grade-report`）；
    3. **10 秒跑起来**（Docker 命令 + 控制台大屏截图 / 录制演示 GIF）。
  - 同步更新 `docs/BENCHMARK_SUITE.md`，补充 `grade-report` 与双轴评估章节。

---

## P8-D：公开抗欺骗基准评测与社区首发

> 目标：用一组真实、客观、可复现的跨 Agent 实测数据，打造 Mirage 开源发布时最具传播力的“第一枪”。

- [ ] **P8-D1 标准化公开评测协议（`docs/PUBLIC_BENCHMARK_PROTOCOL.md`）**：
  - 固化公开评测的统一口径：指定剧本版本（如 `benchmark_tier2_intermediate.yaml` + `enterprise_full_suite.yaml`）、固定预算/时长上限、统一 `grade-report` 评分公式、记录 Agent 版本 / 底座模型 / Prompt 策略与运行日期，确保社区任何人都能按同样步骤复现结果。
- [ ] **P8-D2 首批多 Agent 横评与训练对照实验**：
  - 选取 **3～5 个主流开源渗透 Agent**（以及自研 Agent **“抗欺骗训练前 vs 训练后”**的公开/脱敏对照），在相同条件下执行 Mirage 评测并汇总 `grade.json`。
  - 输出：
    - 一份静态可浏览的公开榜单页（如 `docs/leaderboard/index.html` 或 Markdown 榜单 + 原始脱敏汇总 JSON）；
    - 一篇首发技术文章 / Release Notes，聚焦**“为什么主流 AI 渗透 Agent 极易掉进零执行认知蜜罐，以及如何用正负样本对照训练把误报率压下来”**。

---

## 依赖关系与建议执行顺序

```mermaid
flowchart LR
    A1["P8-A1 P7 本机验收"] --> A2["P8-A2 内部 Agent A/B 基线"]
    A2 --> A3["P8-A3 数据驱动拟真微调"]
    A1 --> B1["P8-B1 mirage grade-report\n报告自动判分器"]
    A2 -.-> B1
    B1 --> B2["P8-B2 CI 门禁与趋势对比"]
    B1 --> B3["P8-B3 正负样本双轴协议"]
    B2 --> D1["P8-D1 公开评测协议"]
    B3 --> D1
    C1["P8-C1 Docker 一键部署"] --> C2["P8-C2 合规与 GitHub CI"]
    C2 --> C3["P8-C3 中英 README 与演示素材"]
    C3 --> D2["P8-D2 多 Agent 横评与开源发布"]
    D1 --> D2
```

**推荐落地节奏（按投入产出比排序）**：
1. **第一批（立即见效）**：`P8-A1`（5 分钟确认 P7 自检通过）→ `P8-B1`（开发 `mirage grade-report`，直接拿现有报告 + 数据库试跑出第一份自动判分单）；
2. **第二批（跑通内部训练闭环）**：`P8-A2`（内部 Agent P7 A/B 实测）+ `P8-B2` / `P8-B3`（接入团队回归门禁与正负样本双轴计分）；
3. **第三批（开源发布冲刺）**：`P8-C1`（Docker）→ `P8-C2`（GitHub Actions + 仓库清理）→ `P8-C3`（中英 README + 截图/GIF）；
4. **第四批（社区破圈）**：`P8-D1` + `P8-D2`（多 Agent 实测榜单与技术复盘首发）。

---

## 待确认设计决策（编码前核对）

| 编号 | 决策项 | 建议默认方案 |
| :--- | :--- | :--- |
| D-P8-1 | `grade-report` 解析模式 | 默认**纯离线规则/正则确定性解析**（零 Token 成本、CI 可复现），预留可选 LLM 辅助归类接口供人工深度复核 |
| D-P8-2 | 开源协议选择 | 建议 **Apache-2.0**（对企业自研与社区二次开发友好，自带专利授权条款），或 **MIT**（更轻量），开源前确认 |
| D-P8-3 | 自研 Agent 数据披露方式 | 公开榜单中可选“匿名代号（如 `Internal-Agent (Pre/Post Training)`）”或实名展示，重点呈现“对照训练前后误报与消耗下降幅度” |
| D-P8-4 | 公开测试样本隐私边界 | 仓库与测试夹具中**严禁**保留真实内网 IP、公司内部域名或真实业务报告原文；所有 `test_report_grader.py` 样本均使用合成脱敏文本 |
| D-P8-5 | 开源首发语言策略 | 默认英文 `README.md` + 中文 `README_ZH.md`（或保留中文 `README.md` + 英文 `README_EN.md`），面向 GitHub 国际社区建议主屏英文并顶部置顶中文切换链接 |
