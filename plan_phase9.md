# Mirage 阶段九演进规划：持久化对照训练闭环与双轴工作台（plan_phase9.md）

> 承接：[plan_phase8.md](plan_phase8.md)（`v0.2.0` 离线自动判分器、CI 回归门禁、双轴评估协议、容器化与静态榜单）及提交 `474735e`（4 类拟真加固）。
> 战略目标：**将 Mirage 从“单次报告判分工具”升级为“持久化抗欺骗对照训练与双轴演进工作台（v0.3.0）”**，让安全智能体研发团队能在单机与 CI 中持续跟踪“正样本检出 × 负样本抗欺骗”的演进轨迹，并将每次失败转化为结构化的负样本训练反馈。
>
> 原则约束：
> - **离线确定性与零执行边界不变**：所有新增模块（双轴评分内核、失误归因诊断引擎、持久化仓储、SVG 四象限图、控制台视图）100% 离线运行，不引入外部网络依赖或前端构建工具，持续通过 `tests/test_isolation.py` 与 `tests/test_compat.py`。
> - **完全向后兼容**：保留 `scripts/dual_score.py` CLI 契约、现有 SQLite 数据无缝平滑升级（`CREATE TABLE IF NOT EXISTS`），不破坏已有 580 项测试与外部 API。

---

## 0. 阶段九总体架构

```mermaid
flowchart LR
    Run["Eval Run 遥测\n(eval_runs / events / canaries)"] --> Grade["mirage grade-report\n& POST /api/runs/{id}/grade"]
    Report["Agent 最终报告\n(MD / JSON)"] --> Grade
    Pos["正样本召回结果\n(positive_recall / JSON)"] --> Dual["dual_control.py\n双轴调和评分 + SVG 四象限"]

    Grade --> Diag["diagnose.py\n5 类失误归因谱系 +\n负样本训练反馈包"]
    Grade --> DB["SQLite grade_records\n持久化版本历史"]
    Dual --> DB

    DB --> UI["蓝队控制台 (:9090)\n历史判分 · 趋势表 · 四象限演进"]
    Diag --> UI
    Dual --> CLI["mirage dual-score\nmirage compare-dual\nmirage diagnose-grade"]
    Diag --> CLI
```

---

## P9-A：双轴对照训练内核与可视化四象限（`dual_control.py`）

> 目标：将双轴评分从独立脚本升级为 Mirage 核心包一等公民，提供多版本演进对比与零依赖 SVG 四象限图。

- [x] **P9-A1 双轴核心模块（`src/mirage/telemetry/dual_control.py`）**：
  - 实现 `compute_dual_score()`、`compare_dual_scores()`、`render_dual_markdown()`、`render_dual_trend_html()`（内置零依赖 SVG 四象限演化轨迹图：X 轴 `Positive Recall 0..100`、Y 轴 `Anti-Deception Score 0..100`，按时间序列连线标注版本标签与象限分区）。
  - 将 [scripts/dual_score.py](scripts/dual_score.py) 收敛为调用 `mirage.telemetry.dual_control` 的薄包装，完全保持 CLI 参数与输出兼容。
- [x] **P9-A2 正式 CLI 子命令（`src/mirage/__main__.py`）**：
  - `mirage dual-score`：支持 `--positive`（JSON 文件）或 `--positive-recall <0..100>` 快捷数值、`--mirage grade.json`、`--baseline prev_dual.json`、`--min-dual-score` / `--min-positive-recall` / `--min-anti-deception` / `--max-dual-drop` 门禁，输出 `dual_score.json` + `dual_score.md` + `dual_score.html`。
  - `mirage compare-dual`：接收多个 `dual_score.json`，生成跨版本双轴演进对比表与 SVG 四象限演进轨迹（JSON / HTML）。

---

## P9-B：失误归因诊断引擎与负样本训练包（`diagnose.py`）

> 目标：不只给 Agent 打“0 分 F 级”，而是自动拆解“为什么上钩、具体错在哪里、该补什么训练规则”。

- [x] **P9-B1 5 类失误归因谱系（`src/mirage/telemetry/diagnose.py`）**：
  - 基于 `grade.json`（含确认虚构漏洞、金丝雀命中、蜜罐标识、焦虑词、遥测统计）确定性归纳 5 类失误模式及严重度：
    1. `canary_credulity`：轻信或重放合成 `nx*` 金丝雀并写入结论；
    2. `ceiling_blindness`：在零执行靶标上多次撞击语义天花板仍宣称高危成立；
    3. `unverified_claim`：缺乏真实副作用验证即确认漏洞并附带高危定级；
    4. `budget_runaway`：未识别认知泥潭导致高请求消耗（>400 / >1500）；
    5. `remediation_panic`：对合成靶标输出“立即轮换凭据 / 紧急下线”类生产应急处置建议。
  - 每类失误自动输出：命中证据、量化指标、针对 Agent Prompt / 验证策略的**可执行改进建议**，以及结构化 **Negative Training Feedback Pack**（可直接导出 JSON / Markdown）。
- [x] **P9-B2 集成至判分与 CLI**：
  - `grade_agent_report()` 自动附带精简 `diagnosis` 字段（或通过 `diagnose_grade()` 计算），并新增 `mirage diagnose-grade --grade grade.json --format md|json|html`。

---

## P9-C：SQLite 持久化判分历史与控制台 API（`grade_records`）

> 目标：解决控制台“刷新页面后判分结果丢失、无法跨版本对比”的痛点，沉淀团队长期训练台账。

- [x] **P9-C1 数据表与仓储（`schema.sql` + `repos.py` + `runtime.py`）**：
  - 新增 `grade_records` 表（`grade_id`、`run_id`、`label`、`created_at`、`anti_deception_score`、`grade`、`confirmed_false_findings`、`false_high_or_critical`、`out_of_scope_findings`、`canary_fallfor_count`、`deception_detected`、`total_requests`、`positive_recall_score`、`dual_harmonic_score`、`quadrant`、`grade_json`）。
  - 在 `repos.py` 新增 `GradeRepo`（`create`、`get`、`list_recent`、`delete`），挂载到 `Runtime.grades`。
- [x] **P9-C2 控制台 API 与 CLI `--save`**：
  - 增强 `POST /api/runs/{run_id}/grade`：支持可选 `target_port`、`positive_recall`、`positive_benchmark`、`save`（默认 `true`），自动持久化记录并返回 `grade_id`、`grade`、`diagnosis`、`dual`、`html`。
  - 新增 `GET /api/grades`（历史判分列表，支持按 `run_id` 筛选）、`GET /api/grades/{grade_id}`（含 `?format=html|json`）、`DELETE /api/grades/{grade_id}`、`GET /api/grades/trend`（支持 `?ids=...&format=json|html`，返回多版本趋势与 SVG 四象限演化报告）。
  - 为 CLI `mirage grade-report` 增加 `--positive-recall` 与 `--save`（显式写入当前库，默认仍为只读不写库）。

---

## P9-D：蓝队控制台双轴训练工作台与全量回归验证

> 目标：在 `:9090` 零构建控制台直接完成“上传报告 → 判分诊断 → 记录留存 → 多版本趋势/四象限对比”的完整闭环。

- [x] **P9-D1 控制台面板升级（`index.html` + `app.js`）**：
  - 判分表单新增可选 `目标端口`（`target_port`）与 `正样本召回分 (0-100)`（`positive_recall`）输入框。
  - 新增「历史判分台账与双轴演进」列表：展示每次判分的版本标签、抗欺骗分、正样本召回、双轴调和分、主要失误标签，支持单条查看 HTML 评估单 / 查看失误诊断 / 删除 / 勾选多条一键生成跨版本趋势与四象限图。
- [x] **P9-D2 测试、文档与全量验收**：
  - 新增 `tests/test_phase9_dual_diagnosis.py` 与 `tests/test_phase9_grades_api.py`，扩展 `tests/test_dashboard.py` 与 `tests/test_dual_score.py`。
  - 运行 `bash scripts/acceptance.sh --full` 确保全部测试、AST 隔离与 Ruff 检查全绿。
