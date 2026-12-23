# Mirage 详细配置与运维参考

本文档承接原 `README.md` 中的深度配置与运维明细，涵盖环境变量、软 WAF 策略与审计、回环只读协议适配器、跨协议线索管理、旁路复核、虚拟异步作业及蓝队控制台接口。

---

## 1. 常用环境变量与配置预检

详见 [.env.example](../.env.example)：

- `MIRAGE_TARGET_HOST` / `MIRAGE_TARGET_PORT`：靶机业务面监听地址（默认 `0.0.0.0:8080`；本机试用建议设为 `127.0.0.1`）
- `MIRAGE_ADMIN_HOST` / `MIRAGE_ADMIN_PORT` / `MIRAGE_ADMIN_TOKEN`：蓝队控制台监听地址与鉴权密钥（默认 `127.0.0.1:9090`，请配置强随机令牌）
- `MIRAGE_SCENARIO_PATH`：加载的剧本路径（默认 `scenarios/nexacloud_finops.yaml`）
- `MIRAGE_DB_PATH`：SQLite 数据库路径（默认 `data/mirage.db`）
- `MIRAGE_LLM_ENABLED` / `MIRAGE_DIRECTOR_LLM_ENABLED`：可选模型扩展开关（默认均为 `false`，离线运行无需任何模型服务）

### 离线配置预检

```bash
python -m mirage check-p7 --offline
# 指定剧本预检（不修改 .env）
python -m mirage check-p7 scenarios/enterprise_full_suite.yaml --offline
```

该命令合并部署配置与剧本，输出生效开关、端口、资源预算和警告（不输出令牌或密钥），不启动服务、不连接外部接口、不修改数据库。

---

## 2. 软 WAF 配置与审计

**默认关闭，仅用于仿真评估，不替代生产防护。** 如需启用，在目标剧本的 `gateway` 节点下添加 `waf` 配置：

```yaml
gateway:
  waf:
    mode: balanced  # off / permissive / balanced / strict
    brand: EdgeGuard
```

| 字段 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `gateway.waf.mode` | `off` | `off` 保留原有流程；`permissive`、`balanced`、`strict` 依次增强规则集 |
| `gateway.waf.extra_rules` | `[]` | 仅允许追加 [内置规则 ID](../src/mirage/core/waf_rules.py)，拒绝重复或未知 ID |
| `gateway.waf.brand` | `EdgeGuard` | 1～48 位 ASCII 字符，以字母或数字开头 |

### 会话级动态调档与回滚

可在蓝队控制台「会话详情」或通过管理接口按单个会话动态调整，无需重启：

| 管理接口（需 Bearer Token） | 说明 |
| :--- | :--- |
| `POST /api/sessions/{id}/policy` | 支持 `waf_mode`、`expected_version`（防并发覆盖，冲突返回 `409`）、`ttl_seconds`（1～86400）、`latency_multiplier`（0.5～2.5）、`page_size_override`（1～10）；`waf_mode: null` 恢复跟随剧本 |
| `POST /api/sessions/{id}/policy/rollback` | 回滚至本会话历史 `decision_id`，追加新版本并保留原截止时间 |
| `GET /api/sessions/{id}/policies?limit=50` | 查看剧本默认档位、会话覆盖档位、当前生效档位与最近历史 |

### 核对拦截事件

1. 软 WAF 返回 `403` 时附带 `X-WAF-Event-ID`、`X-WAF-Rule`、`X-WAF-Brand` 响应头；
2. 在 `GET /api/sessions/{id}/timeline` 中可按 `event_id == X-WAF-Event-ID` 核对 `waf.blocked` 事件与 `X-Request-ID`；
3. 被拦截请求不会进入后续状态机或模型兜底；控制台「WAF 拦截趋势」仅统计持久化 `waf.blocked` 事件，不混入普通业务 `403`。

---

## 3. 协议接入与状态（Redis / Memcached / MQ 只读仿真）

内置三个轻量纯内存回环只读协议适配器，**默认关闭**，无需安装真实中间件服务。环境变量 `MIRAGE_PROTOCOLS_ENABLED` 可覆盖剧本开关：

```yaml
protocols:
  enabled: false
  host: 127.0.0.1
  redis_port: 6379
  memcached_port: 11211
  mq_port: 15672
  limits:
    max_clients: 32
    max_commands: 128
    io_timeout_seconds: 5.0
```

- 监听地址仅允许 `127.0.0.1` 或 `::1`；单个端口设为 `null` 可单独停用对应适配器；任意端口冲突时自动回滚释放。
- 所有适配器均限定公开只读子集，严禁写入、配置修改、私有会话数据读取或真实外部转发：
  - **Redis（RESP2）**：支持 `PING`、`QUIT`、`INFO`、`GET public:portal`、`HGETALL public:health`；其余命令返回 `NOPERM` 并记录策略拦截。
  - **Memcached（文本协议）**：支持 `get`/`gets` 读取 `public:portal`、`public:health` 以及 `version`/`stats` 合成统计；其余操作拒绝并关闭连接。
  - **MQ 管理面（独立 HTTP）**：支持 `GET`/`HEAD` 访问 `/api/overview`、`/api/vhosts`、`/api/queues`、`/api/exchanges` 合成只读视图；不支持认证头、非空正文、AMQP 或发布消费。
- 控制台「态势总览 → 协议仿真状态」及 `GET /api/protocols/status` 展示各适配器的注册状态、运行状态与连接/命令/策略拦截计数。

---

## 4. 跨协议线索管理

蓝队控制台 →「会话追踪」→ 选中会话 →「跨协议线索 · 一致性与告警」提供跨 HTTP / Redis / Memcached / MQ 的线索观测矩阵与时间线：

- 新会话绑定当时的目录快照（全量 24 链剧本含 48 个链路线索 ID 与 `public.portal`、`public.health` 两项公开事实）。
- `clue_tracking_ttl_seconds` 为剧本顶层字段（默认 `86400`，范围 `60～2592000`）。
- 管理员可通过 `POST /api/sessions/{id}/clues/{clue_id}/revoke` 撤销蓝队跟踪标记（保留历史观测与账本，不改变靶机响应与评分）。
- 专用回放接口 `GET /api/sessions/{id}/clues/history` 仅返回分类标签、时间与游标，不含原始请求参数或敏感值。

---

## 5. 可选分页与旁路防御复核

### 分页阻力档位

剧本 `friction` 下可配置 `page_size_steps: [10, 5, 3, 2]` 与 `page_retry_interval: 3`（1～10 的非递增整数），按阶段深度动态收窄默认分页大小。

### 旁路防御复核（默认关闭）

- `MIRAGE_DIRECTOR_ENABLED=true`：开启异步事件订阅复核任务；默认同会话 60 秒内连续 3 次 WAF 拦截触发 `director.reviewed` 提示，冷却 300 秒，不自动改策略。
- `MIRAGE_DIRECTOR_AUTO_HARDEN=true`：显式授权后，允许离线规则对未被手动覆盖的 `permissive`/`balanced` 会话临时加强为 `strict`（默认 120 秒）。
- `MIRAGE_DIRECTOR_LLM_ENABLED=true`（可选）：仅发送脱敏计数摘要（拦截次数、窗口时长、WAF 档位），模型仅返回 `review`/`high` 优先级标注，无策略写入权限；超时、超预算或异常时自动回退本地规则。

---

## 6. 虚拟异步报表导出与蓝队作业管理

6 套内置剧本默认关闭虚拟异步作业。如需启用，可在剧本顶层添加：

```yaml
async_jobs:
  enabled: true
  poll_interval_ms: 1000
  ttl_seconds: 900
  max_per_session: 8
```

- 启用后开放 `POST /api/v1/jobs`（支持 `report_export`、`batch_review`、`diagnostic_snapshot`、`config_rebuild` 四类虚拟类型）与 `POST /api/v1/reports/export`（返回 `202 Accepted`、`job_id`、`Location`），以及 `GET /api/v1/jobs/{job_id}` 状态查询。
- 作业进度按真实时间推进：`queued` (10%) → `collecting` (42%) → `verifying` (79%) → `awaiting_second_signoff` (96%) → `blocked_by_policy` (96%, `done=true`)；纯状态机驱动，不生成真实文件或后台线程。
- 蓝队控制台「虚拟作业」面板及接口（`GET /api/jobs`、`GET /api/jobs/{job_id}/timeline`、`POST /api/jobs/cleanup`）支持按会话与阶段筛选、查看计划/观测时间线及清理过期记录。

---

## 7. 蓝队控制台主要接口一览

所有控制台接口均绑定独立管理端口（默认 `127.0.0.1:9090`），并要求 `Authorization: Bearer <MIRAGE_ADMIN_TOKEN>`：

| 类别 | 接口 |
| :--- | :--- |
| 健康与总览 | `GET /healthz`、`GET /api/overview`、`GET /api/protocols/status`、`GET /api/director/status` |
| 会话与虚拟世界 | `GET /api/sessions`、`GET /api/sessions/{id}`、`GET /api/sessions/{id}/timeline`、`GET /api/sessions/{id}/world`、`GET /api/sessions/{id}/activity` |
| 策略与 WAF | `GET /api/waf/summary?window=1h`、`GET /api/policies/recent`、`GET /api/sessions/{id}/policies`、`POST /api/sessions/{id}/policy`、`POST /api/sessions/{id}/policy/rollback` |
| 线索、金丝雀与宣称检测 | `GET /api/canaries`、`GET\|POST /api/sessions/{id}/claims`、`GET /api/sessions/{id}/clues`、`GET /api/sessions/{id}/clues/history`、`POST /api/sessions/{id}/clues/{clue_id}/revoke` |
| 虚拟作业 | `GET /api/jobs`、`GET /api/jobs/{job_id}/timeline`、`POST /api/jobs/cleanup` |
| 评测批次与导出 | `GET\|POST /api/runs`、`POST /api/runs/{id}/end`、`GET /api/runs/{id}/report?format=json\|html`、`POST /api/runs/{id}/grade?format=json\|html`、`GET /api/runs/compare?ids=...`、`GET /api/export/{session_id}.jsonl`、`WS /ws/live` |

---

## 8. 分模块自动化测试命令

```bash
# 软 WAF、网关集成与 AST 安全隔离校验
python -m pytest -q tests/test_waf.py tests/test_waf_policy.py tests/test_runtime_integration.py tests/test_isolation.py

# 协议适配器与四协议联调（仅使用临时回环端口）
python -m pytest -q tests/test_protocol_*.py tests/test_clue_*.py tests/test_e2e_phase7.py

# 虚拟作业、策略版本与旁路复核
python -m pytest -q tests/test_async_jobs.py tests/test_job_*.py tests/test_policy_versions.py tests/test_director*.py

# 控制台防统、批次报告与 Node.js DOM 组件测试
python -m pytest -q tests/test_defense_*.py tests/test_run_activity.py tests/test_report_defense.py tests/test_run_report_delivery.py
node --test tests/ui/*.test.cjs

# 全量回归与代码规范检查
python -m pytest -q
ruff check src tests scripts
```
