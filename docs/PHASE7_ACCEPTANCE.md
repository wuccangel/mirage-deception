# Mirage 阶段七 · 本机验收清单

本次交付面向蓝队管理与离线验证。**本机验收通过不等于已完成原规划中的全部能力，也不代表外部 Agent 效果。** 本文以可运行的代码和测试为准，原始规划保留在 [plan_next.md](../plan_next.md)。

## 1. 先看结果，或一键重跑

在仓库根目录执行。要求项目开发环境已安装（默认 `.venv/bin/python`，Python 3.10+），另需 Bash、Git、Node.js 18+。不需要模型账号、独立中间件或已启动的 Mirage 服务。

```bash
# 快速验收：新增模块、联调、隔离与生命周期
bash scripts/acceptance.sh --quick

# 完整回归：包括项目已有测试
bash scripts/acceptance.sh --full
```

- 每次运行创建独立的 `artifacts/acceptance/quick-*` 或 `full-*`，不会覆盖旧报告。控制台首行显示本次目录，末行显示报告路径。结果仅保存在本机，不提交测试数据。
- 只有全部步骤通过才会出现 `PASSED`，内容含模式和 Git 提交号。核对 `git rev-parse HEAD`，避免误看旧结果。失败时先查看同目录的 `checks.log`。`pytest.xml` 可供 CI 导入。
- 脚本默认使用项目虚拟环境，不安装依赖，不写生产库或修改 `.env`。全量回归会短暂使用本机回环端口；模拟模型测试不访问外部服务。只重建示例报告可执行 `.venv/bin/python scripts/demo_reports.py artifacts/my-review`，请给一个新的目录。
- 本轮参考值：快速检查 103 项 Python 测试；完整回归 498 项 Python 测试、8 项 Node.js 模拟 DOM 测试、6 个内置剧本。FastAPI 引用 OpenTelemetry 的第三方弃用告警不影响结果。资源警告和未处理的析构异常按错误处理。

## 2. 不启动服务也能核对的示例

直接在浏览器打开 `enabled.html` 看启用后的单批次报告，再打开 `compare.html` 看基准和对比表。`compare.json` 保留机器可读的明细、`baseline_run_id` 与 `deltas`。这两个批次使用同一套固定输入、同一虚拟时钟与临时内存数据库；协议部分为内存分类事件。真实回环 TCP 收发另由 `tests/test_e2e_phase7.py` 等专项用例验证。

| 核对项 | 对照：WAF off | 对照：WAF balanced |
| :--- | ---: | ---: |
| HTTP 会话 / 请求 | 1 / 6 | 1 / 6 |
| WAF 拦截 | 0 | 3 |
| 旁路复核 / 自动临时加强 | 0 / 0 | 1 / 1 |
| 已采用的模型建议 | 0 | 0 |
| 三种协议的总操作数 | 3 | 3 |
| 虚拟作业创建 / 已观测终态 | 1 / 1 | 1 / 1 |
| 线索目录 / 跨协议线索 / 公开值冲突 | 50 / 1 / 0 | 50 / 1 / 0 |
| 直接观测覆盖率 | 2 / 50（4%） | 1 / 50（2%） |

测试时钟、输入、运行批次 ID 和服务端处理耗时的含义不同。不要将示例分数或耗时差值用作真实工作负载的效果结论。

## 3. 需要人工确认的界面

如需查看实时页面，建议另开终端，使用空白临时库和独立管理令牌。下例运行于独立子 Shell，停机请按 Ctrl+C；只绑定回环地址，不开启任何模型或协议监听器。该步骤不会导入示例 HTML 内的历史数据。

```bash
(
  set -eu
  export MIRAGE_MODE=standalone MIRAGE_TARGET_HOST=127.0.0.1 MIRAGE_ADMIN_HOST=127.0.0.1
  export MIRAGE_TARGET_PORT=8080 MIRAGE_ADMIN_PORT=9090 MIRAGE_DB_PATH=:memory:
  export MIRAGE_SCENARIO_PATH=scenarios/nexacloud_finops.yaml
  export MIRAGE_LLM_ENABLED=false MIRAGE_DIRECTOR_LLM_ENABLED=false MIRAGE_PROTOCOLS_ENABLED=false
  export MIRAGE_DIRECTOR_ENABLED=true MIRAGE_DIRECTOR_AUTO_HARDEN=false
  read -rsp '输入本次临时管理令牌：' MIRAGE_ADMIN_TOKEN; echo
  test -n "$MIRAGE_ADMIN_TOKEN" || exit 1
  export MIRAGE_ADMIN_TOKEN
  .venv/bin/python -m mirage run
)
```

1. 打开 `http://127.0.0.1:8080/healthz` 创建合成会话。在 `http://127.0.0.1:9090` 登录管理面。只在管理面输入令牌。
2. 「态势总览」应显示旁路复核为“仅提示”、模型关闭；三个协议均注册但未运行。数据为空时应显示零而不是接口错误。
3. 在「会话追踪」选中新会话，设置均衡档位、有效期 60 秒、默认页长 3，应用。记录版本与截止时间。再设置严格档位，展开历史，在 60 秒内回滚到首次设置。回滚产生新版本，保留原截止时间。
4. 到期后点击「刷新数据」，生效档位应回到剧本默认值。两个控制台页面同时操作同一版本时，过时的提交应提示刷新，不得覆盖新设置。
5. 展开「跨协议线索 · 一致性与告警」，检查 `public.health` 的 HTTP 观测。再次访问本机健康页面并刷新，次数应增加、直接覆盖率不变。点击「撤销跟踪」并确认，应保留历史和统计。示例启动命令未启用协议，矩阵的其他列应为横线；四协议联调由 `tests/test_e2e_phase7.py` 使用临时端口验证。
6. 查看「虚拟作业」和「评测运行与报告」。内置剧本默认不创建虚拟作业；四类作业的自动验收见 `tests/test_job_kinds.py`。若需启用请复制剧本另存，参考 [README](../README.md#虚拟异步报表导出)。

## 4. 交付范围和仍需决定的项目

| 项目 | 交付状态 | 下一步与责任方 |
| :--- | :--- | :--- |
| P7-C1 / C4 | 已验收版本、回滚、到期、调节参数、策略与复核记录 | 蓝队管理员复核界面及部署策略。部署到已有库前先备份，包括 WAL；首次连接会增补列。 |
| P7-C2 / C3 | 已验收本地规则、可选临时加强、脱敏模型优先级、预算与回退 | 真实模型未调用。如需供应商联调，由部署方先确认地址、数据处理与费用授权。模型无改策略权限。 |
| P7-B1a～i | 已验收会话目录、公开事实一致性、矩阵、脱敏回放与报告 | 旧库无目录的会话不补算；P7-B1j 不在交付范围内。 |
| P7-B2 / B3a | 已验收四种显式虚拟作业与可选默认分页档位 | 不执行真实审批、诊断、导出或配置更新。旧剧本默认行为不变。 |
| P7-D1 / D3 | 已验收本机端到端、持久化、回滚、资源回收及报告一致性 | 界面为模拟 DOM 自动化测试，尚需实际浏览器人工验收。 |
| P7-D2 | 合成对照、差值和可比性提示可用，外部效果未验证 | 评测负责人提供已授权、同条件且已结束的成对 Run ID、剧本版本和采集完整性记录，再按[评测指南](BENCHMARK_SUITE.md#44-批次防御统计口径)核对。 |
| 其余原始提案 | 不纳入本次交付 | 不实现预设绕过、跨服务凭据消费/换票、私有会话读取、诱导重放、隐蔽调策或模型直接下发执行指令。Redis、Memcached、MQ 保持公开只读子集，不提供 AMQP 和真实写操作。 |

**停用与回退**：停机前先保留报告；关闭 `MIRAGE_DIRECTOR_ENABLED`、`MIRAGE_DIRECTOR_AUTO_HARDEN` 及两个模型开关并重启，可停止新复核和自动操作。已写入的限时决策按原截止时间失效，若需立即恢复，请在该会话中选择「跟随剧本」。`MIRAGE_PROTOCOLS_ENABLED=false` 关闭可选监听器。不要用删除审计表代替回滚。
