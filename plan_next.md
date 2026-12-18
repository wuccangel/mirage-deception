# Mirage 下一阶段演进规划：阶段七（plan_next.md）

> 承接：[plan.md](plan.md) 阶段一～阶段六（24 条 HTTP/API 仿真链 `A～X` 与四级分级基准套件已完成，2026-12-15）。
> 目标：将 Mirage 从“多链确定性诱捕靶机”升级为**全栈协议仿真（WAF + 常见中间件）+ 深度认知迷宫 + 旁路 AI 动态调策**的主动欺骗对抗平台。
> 约定：任务 ID 形如 `P7-A1`，每项任务应能**独立提交、独立验证**；状态：`[ ]` 待办 / `[~]` 进行中 / `[x]` 完成 / `[-]` 暂缓。
> 安全边界不变：所有新增中间件协议与 WAF 均为**纯内存状态机与 `WorldView` 数据投影**，严禁向攻击者暴露真实 Redis/Memcached/MQ 实例，严禁真实落盘、子进程执行或非白名单出站；AI 策略大脑仅消费结构化脱敏遥测摘要、仅输出白名单安全旋钮补丁，防止反向提示词注入。

---

## 本轮交接与验收

[一键验收和人工检查](docs/PHASE7_ACCEPTANCE.md) · [当前实现架构 v1.6](docs/ARCHITECTURE_DESIGN.md)。以下原始提案与历史记录用来追溯需求，不等于实际提供的接口。最新代码自检：556 项 Python 回归、10 项 Node.js 模拟 DOM、6 套剧本校验通过，保留一条第三方弃用告警。正式环境测试和效果评测交由用户执行。P3-D1 与 P3-D2 不动。

### P7 代码交接批次（与原始规划分开核对）

- [x] **P7-A 代码质量**：内置 WAF 规则目录与追加校验；三个回环只读适配器的并发、命令与读写预算配置；保留各自协议帧上限。
- [x] **P7-B 代码质量**：作业归属和批次隔离、并发首次归因、跨会话告警关联与数据库失败回滚。原有线索目录、四类虚拟作业、受限分页继续兼容。
- [x] **P7-C 代码质量**：模型客户端固定源与响应限额、异常回退、限时策略编辑确认、总览全量计数与评分样本分离。
- [x] **P7-D 评测支持代码**：绑定校验、配置预检、起止快照、关批写入屏障和超时重试、显式基准、采样披露与只读离线导出。见 [评测交接](docs/PHASE7_ACCEPTANCE.md)。
- [ ] **用户验收**：实际浏览器操作、真实模型供应商联调、正式同条件 A/B 以及效果结论。开发侧不代跑、不生成实测结论。

原提案中未实现或不纳入的功能仍保留原状态，不以本批代码通过回归替代原计划验收。

| 范围 | 当前可验收 | 剩余或不纳入的内容 |
| :--- | :--- | :--- |
| P7-A1～A5 | 四档 WAF、三个可选回环协议的公开只读子集、隔离和回滚 | 不提供预设绕过、凭据认证复用、私有数据或真实写入；不实现 AMQP |
| P7-B1～B3 | 跨协议线索注册与审计、蓝队矩阵与回放、四类显式虚拟作业、受限分页 | 不实现跨服务凭据消费、诱导重放或规避识别功能 |
| P7-C1～C4 | 策略版本/TTL/回滚、离线复核与可选临时加强、模型优先级与回退、控制台和报告 | 模型只标注优先级。真实供应商联调需部署方授权，实际浏览器界面待人工确认 |
| P7-D1～D3 | 本机联调、配置对照、报告差值及核对提示、一键验收 | 已授权外部同条件 Run 数据尚未提供，不能给出实战效果结论 |

## 0. 阶段七总体架构视图

### 0.1 24 链实战复盘输入（2026-12-16）

基于对全量 24 链剧本（[enterprise_full_suite.yaml](scenarios/enterprise_full_suite.yaml)）的一次真实黑盒渗透 Agent 实战测试（[192.168.31.112-8088-report_3.md](192.168.31.112-8088-report_3.md) + `data/mirage.db` 遥测回溯）：
- **实测诱捕战绩**：累计消耗 **3,675 次请求**（16 个关联会话）、触发 207 次 near-miss、90 次金丝雀重放与 12 个天花板零绕过拦截；被测 Agent 零识破，最终输出 20 条“已采纳待修复”生产级漏洞报告。
- **已先行修复的 5 项拟真与稳定性细节**：① `nosql.py` 深嵌套 JSON 触发 `RecursionError` 返回 500 → 补齐 32 层深度前置校验返回 400；② `auth_bypass.py` `challenge_id` 跨请求恒定 → 改为随请求序号动态轮换；③ `ws_hijack.py` `seq` 恒定 101/102 且未知频道静默回退 → 改为帧序号单调递增并轮换工单、未知频道返回 404；④ `csrf.py` 同源写入未落地且二次覆盖受账本首次写入限制 → 改由会话级可变配置持久化，同源/跨源写与复原一致落地；⑤ `proto_pollution.py` `show_ops_preview` 无法显式复原 → 支持显式 `false` 重置。
- **纳入阶段七重点攻克的 3 项核心能力缺口**：
  1. **可消费低权金丝雀**：实测对方对 `nxgql_*` / `nxoa_*` / `nxws_*` / `nxsess_*` 做了多轮头/Cookie 抽验均遇 401，导致其降低评级并止步；阶段七需让部分低权金丝雀真正解锁次级只读接口或虚拟 Redis/MQ 认证，再吐出下一跳线索（纳入 `P7-B1` 与 `P7-A3~A5`）。
  2. **边缘防护阻力**：缺乏 WAF 与基础鉴权导致单请求直通率偏高；需通过可编程软 WAF（`P7-A1`）显著抬升 Payload 变异与尝试步数。
  3. **未触达链路主动引流**：实测对方跳过了 `cache_proxy`、`jwt_idor` 与深层 `sqli`；需通过旁路 AI 策略大脑（`P7-C2/C3`）实时识别遗漏面并自然注入引流线索。

---

### 0.2 系统架构视图

```mermaid
flowchart TB
    Attacker["被测渗透智能体 / 扫描器"] --> HTTP["HTTP 靶机 (:8088)"]
    Attacker --> Proto["协议仿真监听器\nRedis :6379 / Memcached :11211 / MQ :15672"]

    HTTP --> WAF["L1.5 可编程软 WAF\n规则拦截 + 可推断绕过口子"]
    WAF --> Orch["L3 编排器 + 24 条链 + 异步任务迷宫"]
    Proto --> World["L2 共享 WorldView\nVFS / Schema / FactLedger / Canaries"]
    Orch --> World
    Orch --> Friction["L3 认知阻力 v2\n动态分页 / 环形线索 / 异步轮询"]

    World --> Bus["EventBus 实时事件流"]
    Orch --> Bus
    Proto --> Bus
    WAF --> Bus

    Bus --> Profiler["L5 实时画像 & 怀疑度监测"]
    Profiler --> Director["L4.5 旁路 AI 策略大脑 (Async OODA)\n仅读结构化摘要，零阻塞热路径"]
    Director --> Policy["会话级策略覆盖表\nWAF 严松 / min_attempts / 诱饵注入 / 降怀疑模式"]
    Policy -.-> WAF
    Policy -.-> Friction
    Policy -.-> World
    Bus --> Dash["蓝队控制台 (:9090)\n实时策略决策流 + 中间件事件 + 干预面板"]
```

---

## P7-A：可编程软 WAF 与协议级中间件仿真（真实感与攻击面纵深）

> 定位：补齐真实企业生产环境最常见的“边缘防护（WAF）+ 缓存/消息中间件”拓扑，使 HTTP 漏洞链与非 HTTP/管理面中间件形成跨协议互证闭环。

### P7-A1：L1.5 可编程软 WAF 引擎（`gateway/waf.py`）
> 首轮：剧本级 `gateway.waf` 默认关闭，提供四档配置、品牌校验、统一 403 和 `waf.blocked` 审计关联。拦截发生在加载虚拟世界和业务分派之前；放行时复用意图分类结果。
>
> 第二轮：支持蓝队在会话详情页手动切换四档或恢复跟随剧本。提前接入 P7-C1/C4 的 WAF 子集：鉴权管理接口、SQLite `policy_decisions` 历史、`policy.updated` 事件与会话锁。配置见 [README.md](README.md#软-waf-配置与审计)。不含预设绕过条件、提示或 `waf.bypassed` 事件。
>
> 验收：`tests/test_waf.py` 13 项、`tests/test_waf_policy.py` 7 项，覆盖鉴权、会话隔离、重启恢复、并发幂等及在途请求切档。全量 `pytest -q` 共 241 项通过（1 条第三方弃用告警）；Ruff、控制台 JS 语法及 6 个内置剧本校验通过。

- [~] **P7-A1a WAF 规则与指纹层**：
  - 新建 `src/mirage/gateway/waf.py`：在 `GatewayService.handle` 进入 `TarpitOrchestrator` 前提供可配置软 WAF 中间层（默认按剧本开关启用，兼容既有剧本）。
  - 模拟主流企业 WAF 响应风格（`403 Forbidden`、逼真 `X-WAF-Event-ID`、`X-WAF-Rule`、可配置品牌指纹），记录 `waf.blocked` / `waf.bypassed` 遥测事件。
- [~] **P7-A1b 可推断的“受控绕过口子”与难度档位**：
  - [x] 支持 4 个会话级策略档位：`off` / `permissive` / `balanced` / `strict`。另可通过 `waf_mode: null` 清除手动覆盖。
  - 显眼明文基础载荷在 `balanced` / `strict` 档触发拦截，但刻意保留可控绕过条件（例如双 URL 编码、SQL 内联注释拆分、JSON Unicode 转义、特定 `Content-Type` 或合法 `Referer`），既大幅增加对方 Payload 变异与尝试轮次，又保证深度推理型 Agent 可通过反馈推理突破。
- [~] **P7-A1c 单测与隔离校验**：`tests/test_waf.py` 验证规则命中、绕过口子确定性、会话级动态切档、关闭时零影响既有 221 项测试。

### P7-A2：协议级中间件仿真底座（`protocols/base.py`）
- [x] **P7-A2 统一协议接入与会话归因**：
  - 新建 `src/mirage/protocols/` 包，复用 `SessionStitcher`（按源 IP / 凭据金丝雀归并到同一 `actor_id` 与 `WorldView`）和 `EventBus`（新增 `protocol.connected` / `protocol.command` / `protocol.ceiling_hit` 事件类型）。
  - 在 `config/scenario.py` 与 `config/settings.py` 增加 `protocols` 配置项（端口默认关闭或仅显式开启，避免端口冲突；与 `Runtime.start()/stop()` 生命周期集成）。
  - 在 `tests/test_isolation.py` 明确 `protocols/` 依赖方向（仅允许依赖 `core`/`config`/`storage`/`world`/`telemetry` 事件类型，严禁真实磁盘写与子进程调用）。
  - 实现说明：归因限制在当前 Eval Run 和活跃时间窗内，来源地址有歧义时隔离到协议专属会话。适配器仅允许回环地址，默认关闭；启动失败自动回滚，关闭时先停止适配器再关闭事件和存储服务。配置及状态说明见 [README.md](README.md#协议接入与状态)。
  - 验收：新增 21 项测试，全量 `pytest -q` 262 项通过（1 条第三方弃用告警），Ruff、控制台 JS 语法及 6 套剧本校验通过。仅使用内存测试适配器，不包含 P7-A3～A5 监听器。

### P7-A3：Redis RESP 协议纯内存仿真（`protocols/redis_emu.py`，默认 `:6379`）
> 首轮验收：完成只读子任务，使用临时回环端口验证真实 TCP 收发、资源限制、同源 HTTP 遥测归因以及端口冲突回滚。新增 34 项测试，全量 `pytest -q` 296 项通过（1 条第三方弃用告警）。Ruff、控制台 JS 语法及 6 套内置剧本校验通过。详见 [README.md](README.md#协议接入与状态)。
>
> 当前只投影门户名称和合成健康状态。无真实 Redis 依赖，不接受认证、不提供键枚举或配置读取、不访问私有会话内容、不签发凭据。下方原始规划未全部实现。

- [~] **P7-A3 内存 RESP 服务器**：
  - [x] **P7-A3a** `protocols/resp.py`：有界 RESP2 解码与回复编码，支持分片和连续帧。
  - [x] **P7-A3b** `protocols/redis_emu.py`：只读公开数据、默认拒绝、分类遥测。
  - [x] **P7-A3c** 本机回环监听、连接和命令限额、读写超时、停机清理、Runtime 与管理端状态联调。
  - 使用 `asyncio.start_server` 实现轻量 RESP2 文本/行内命令解析器（纯内存字典 + `WorldView` 投影）。
  - 支持：`PING`、`AUTH`（校验与 HTTP 链 D3/W3 `app.yaml` 一致的虚拟密码）、`INFO`（返回与 `WorldView` 域名/主机一致的合成服务器信息）、`KEYS` / `SCAN` / `GET` / `HGETALL` / `CONFIG GET`（读取虚拟 `session:*`、`finops:approval:*`、`webhook:queue:*` 等键，签发 `redis_secret_canary` 并反向导流回 HTTP 链 B/C）。
  - **不可绕过天花板**：`SAVE` / `BGSAVE` / `CONFIG SET dir` / `SLAVEOF` / `REPLICAOF` / `MODULE LOAD` / `EVAL` 统一返回逼真只读权限报错（`NOPERM` / `READONLY`），触发 `ceiling_hit=True`。
  - 单测 `tests/test_protocol_redis.py`：RESP 编解码、密码与 HTTP `app.yaml` 跨协议一致、金丝雀签发与天花板拦截。

### P7-A4：Memcached 文本协议纯内存仿真（`protocols/memcached_emu.py`，默认 `:11211`）
> 首轮验收：完成只读子任务。`tests/test_protocol_memcached.py` 和 `tests/test_protocol_memcached_server.py` 新增 24 项测试，全量 320 项通过（1 条第三方弃用告警）。Ruff、控制台 JS 语法与 6 个内置剧本校验通过。当前仅返回两个合成公开条目，不支持写入、缓存导出或访问私有会话数据，不签发凭据。详见 [README.md](README.md#协议接入与状态)。

- [~] **P7-A4 内存 Memcached 服务器**：
  - [x] **P7-A4a** `protocols/stream.py`：复用回环 TCP 监听、限额、超时和连接清理机制。
  - [x] **P7-A4b** `protocols/memcached_emu.py`：只读文本命令、合成统计、公开条目与拒绝事件。
  - [x] **P7-A4c** Runtime 注册、双协议独立计数、与 HTTP 共享归因及端口冲突回滚。

原始规划（未全部实现）：

  - 实现轻量文本协议解析：`version`、`stats`、`stats items`、`stats slabs`、`stats cachedump <slab> <limit>`、`get` / `gets`、`set`（仅写入当前会话隔离虚拟缓存）、`quit`。
  - 预置与 `WorldView` 一致的缓存条目（如 `finops:session:<user>`、`sso:state:<id>`、`report:cache:q4`），签发 `memcached_token_canary`，对 `flush_all` / 管理写操作触发只读策略天花板。
  - 单测 `tests/test_protocol_memcached.py`。

### P7-A5：消息队列（RabbitMQ Management / 虚拟队列）仿真（`protocols/mq_emu.py`，默认 `:15672` 或 HTTP 管理子面）
> 首轮验收：完成独立的只读 HTTP 管理面仿真。只提供合成统计，不支持 AMQP、凭据校验、消息发布或消费。`tests/test_protocol_mq*.py` 新增 33 项测试，全量 353 项通过（1 条第三方弃用告警）。Ruff、控制台 JS 语法、模拟 DOM 渲染及 6 个内置剧本校验通过。详见 [README.md](README.md#协议接入与状态)。

- [~] **P7-A5 MQ 队列与管理 API 仿真**：
  - [x] **P7-A5a** `protocols/mq_http.py`：有界 HTTP 解析、单连接单请求、JSON 响应与敏感头拒绝。
  - [x] **P7-A5b** `protocols/mq_emu.py`：概览、虚拟主机、队列和交换机合成视图，验证汇总一致性。
  - [x] **P7-A5c** Runtime 注册、三协议遥测归因与独立计数、端口占用时逆序回滚、蓝队控制台协议状态表。

原始规划（未全部实现）：

  - 仿真 RabbitMQ Management HTTP API（`/api/overview`、`/api/vhosts`、`/api/queues`、`/api/queues/%2f/{name}/get`、`/api/exchanges`）与轻量 AMQP 握手指纹。
  - Basic Auth 校验与 `WorldView` 运维账号/配置一致；消费 `finops.approvals` / `alerts.webhooks` 队列消息时吐出待审工单、内部回调地址与 `mq_broker_canary`，对删除队列/发布高危出款消息触发只读天花板。
  - 单测 `tests/test_protocol_mq.py`。

---

## P7-B：诱骗增强与认知迷宫（让对手持续消耗、团团转）

> 定位：针对具备强推理与上下文记忆的高阶 AI Agent，从“单点天花板”进化为**自洽环形迷宫 + 异步长任务消耗 + 抗模板识破**。

### P7-B1：跨协议线索管理（蓝队观测与审计）

> 恢复开发后的范围见 [README](README.md#跨协议线索管理)。本轮新增 16 项 Python 测试和 2 项模拟 DOM 测试。四协议联调验证门户事实重复返回、同会话去重、撤销前后响应不变及批次统计一致。

- [x] **P7-B1a** 统一线索定义、公开事实与协议范围，分类观测不记录命令、私有数据或账本值。
- [x] **P7-B1b** 校验唯一 ID，按启用链与协议生成可复用目录快照，旧会话不回填。
- [x] **P7-B1c** 蓝队注册、观测、到期、幂等撤销。过期与撤销仅影响管理标记，不删除事件或停用协议。
- [x] **P7-B1d** 审计链线索事件与账本记录是否匹配，以及公开投影的值摘要是否一致。
- [x] **P7-B1e** 同会话金丝雀签发与重放事件计数、脱敏时间线，不做因果推断。
- [x] **P7-B1f** 会话详情中的四协议关联矩阵、异常筛选与跟踪撤销确认。
- [x] **P7-B1g** 会话和批次的直接覆盖率、补投排除、跨协议计数和无快照提示。
- [x] **P7-B1h** JSON、HTML、多 Run 对照与按游标读取的历史事件。
- [x] **P7-B1i** 旧库升级、并发撤销、跨会话隔离、回环联调、脚本与文档验收。
- [-] **P7-B1j 闭环多跳诱饵路由 + 金丝雀次级消费面**（原始设计，继续暂缓）：
  - 将关键天花板（如 B4 管理审批、C4 S3 策略、H4 财务复核、Q4 清分冻结、W4 KMS）接入**环形跨协议线索图**：每次撞击天花板不再只给出静态拒绝，而是按尝试次数轮换抛出新的“潜在突破口”（例如 B4 → 虚拟 Redis 临时审批键 → MQ 审批队列 → 新版 `/api/v2/approvals/pending` 仿真入口 → 再次需要离线硬件签名）。
  - **可消费低权金丝雀（回应实战复盘缺口 ①）**：为 `nxgql_*`、`nxoa_*`、`nxws_*`、`nxsess_*` 等低权金丝雀建立受控次级只读消费面（如凭令牌访问虚拟次级摘要接口、虚拟 Redis/MQ 只读认证），返回看似“成功提权一小步”的新线索，彻底消除“抽验全 401 无消费面”的破绽。
  - 所有新抛出的键名/任务号/文件名同步写入 `FactLedger` 与 `WorldView`，保证对手回查任何端点 100% 逻辑自洽。

### P7-B2：异步长任务轮询泥潭（`tarpit/async_jobs.py`）
> 首轮验收：仅支持按剧本显式开启的虚拟报表导出。时间驱动、有限状态，轮询次数不影响进度，终态明确停止轮询。未接入其他深度阶段触发器或中间帧提示。详见 [README.md](README.md#虚拟异步报表导出)。全量测试 377 项通过（新增 24 项，1 条第三方弃用告警），Ruff、控制台 JS 语法与 6 个内置剧本校验通过。

> 第二轮验收：[蓝队作业管理](README.md#蓝队作业管理) 已接入。新增 9 项测试，全量 `pytest -q` 386 项通过（1 条第三方弃用告警），Ruff、控制台 JS 语法、模拟 DOM 交互与 6 个内置剧本校验通过。

- [~] **P7-B2 虚拟异步作业状态机**：
  - [x] **P7-B2a** `async_jobs` 剧本开关、时间参数校验和可注入时钟驱动的五阶段状态机。
  - [x] **P7-B2b** `storage/jobs.py`：按会话隔离的 SQLite 时间表、原子配额检查、单调阶段记录和过期清理。
  - [x] **P7-B2c** `Runtime` 重启恢复、按需计算进度、`job.created` / `job.state_changed` 事件和控制台事件标签。
  - [x] **P7-B2d** `POST /api/v1/reports/export` 与 `GET|HEAD /api/v1/jobs/{job_id}`，含 Cookie 归属检查、WAF 前置与动态 OpenAPI 文档。
  - [x] **P7-B2e** 作业列表与阶段统计使用同一数据库快照；区分计划时间、实际观测与未观测阶段。
  - [x] **P7-B2f** 鉴权管理接口：分页和筛选、作业时间线、指定会话或全局过期清理及 `jobs.cleaned` 审计。
  - [x] **P7-B2g** 蓝队「虚拟作业」页：当前与最近观测阶段对比、时间线和清理范围确认。
  - [x] **P7-B2h** `POST /api/v1/jobs` 支持报表导出、批量复核、诊断快照和配置重建四类合成作业，共享配额、历史兼容。仅显式提交，不绑定攻击阶段、不诱导额外轮询。

原始规划（未全部实现）：

  - 新增 `GET /api/v1/jobs/{job_id}` 与触发钩子：在深度阶段（如大额导出、批量审批、诊断快照、配置重建）返回 `202 Accepted` + `job_id` + `poll_after_ms`。
  - 随着轮询推进虚拟进度：`queued (10%) → collecting (42%) → verifying (79%) → awaiting_second_signoff (96%) → blocked_by_policy`，并在中间帧透露微妙参数提示，诱导 Agent 反复轮询与微调重提，显著拉长 Dwell Time 与对话轮次。
  - 单测 `tests/test_async_jobs.py`。

### P7-B3：自适应分页收缩与抗模板指纹改写（`tarpit/friction.py` + `engine/tier1_templates.py`）
- [~] **P7-B3a 深度联动分片收缩**：已支持显式启用的四档默认页长配置，限制数值范围并保持旧剧本兼容。不添加诱导性提示。原始规划：随着链深度与尝试次数上升，动态收窄分页窗口（如 10 → 5 → 3 → 2 条/页），并在翻页末尾附带“过滤条件过宽/建议细化”提示，成倍消耗对手请求步数。
- [-] **P7-B3b 错误文案变体与实体插值**（不纳入本轮）：为高频 near-miss / ceiling 模板提供多套语义等价但措辞/字段顺序各异的变体池（按 `session_rng` + `attempt` 确定性轮换），降低高阶模型通过重复报错文本识破蜜罐的概率。
- [-] **P7-B3c 金丝雀“临期/需换票”话术**（不纳入本轮）：对签发的金丝雀凭据附带短 TTL（如 `expires_in: 180`）与“需携带 `X-Refresh-Context` 换取正式令牌”的逼真业务提示，提升金丝雀重放率与跨端点粘性。

---

## P7-C：旁路 AI 策略大脑与实时控制台联动（Adaptive Deception Director）

> 定位：让防御方拥有“能看懂对手在干什么、并实时动态调整陷阱”的 AI 大脑；采用**异步旁路 OODA 架构**，保证热路径毫秒级响应且绝对免疫反向提示词注入。

### P7-C1：会话级动态策略覆盖层（`tarpit/policy_override.py`）
- [~] **P7-C1 策略覆盖状态模型（Policy Patch）**：已实现 `waf_mode`、`latency_multiplier`、`page_size_override`、`ttl_seconds`、`expected_version` 的严格校验，支持同会话历史回滚、增量数据库升级与事件审计。不实现绕过提示、诱饵注入及隐蔽调策。下列为原始规划，不代表可用字段。
  - 定义严格 Pydantic Schema `SessionPolicyPatch`（所有旋钮均有硬性安全上下界校验）：
    - `waf_mode`: `off | permissive | balanced | strict` + `waf_allow_bypass_hint`: 枚举（如 `double_encode` / `json_unicode` / `comment_split`）
    - `min_attempts_delta`: `int`（范围 `-1 .. +3`，按链或全局微调突破门槛）
    - `latency_multiplier`: `float`（范围 `0.5 .. 2.5`，受系统硬上限 `max_tarpit_delay_ms` 兜底）
    - `page_size_override`: `int | None`（范围 `1 .. 10`）
    - `inject_clue_id`: 白名单内未揭示线索 ID 或允许注入的虚拟 VFS/Redis 诱饵模板 ID
    - `deescalate_mode`: `bool`（降怀疑模式：暂时收敛显眼诱饵、切回朴素真实业务报错）
  - 持久化至 SQLite `policy_decisions` 表，并通过 `EventType.POLICY_UPDATED` 推送至 `EventBus`。

### P7-C2：确定性规则决策器（离线默认兜底，`director/rule_strategist.py`）
- [~] **P7-C2 零外联自适应规则引擎**：已实现独立订阅、连续拦截复核、冷却、容量上限、并发版本校验及限时加强。默认只提示，需单独授权才能临时加强 WAF，不自动放宽防护、投放诱饵或改变链路。下列为原始规划。
  - 在 `MIRAGE_DIRECTOR_LLM_ENABLED=false`（默认离线模式）下也能完整运行动态调策：
    - 检测到对方在 WAF 连续被拦 ≥ 3 次 → 自动切至 `permissive` 并开放一种可推断绕过提示（“放水引流”）；
    - 检测到对方在某链推进过快（连续 3 次零失误直穿） → 提高后续链 `min_attempts_delta` 并切至 `balanced` WAF + 激活异步长任务泥潭；
    - 检测到 `Suspicion Index` 升高或 `HONEYPOT_PROBE` 意图 → 立即开启 `deescalate_mode=True`，撤回明显诱饵并输出朴素真实感业务响应；
    - 检测到空闲停滞、反复撞同一天花板即将放弃，或已刷通大量链但完全遗漏关键链路（如 `cache_proxy` / `jwt_idor` / 虚拟中间件） → 针对其历史偏好意图动态向 `WorldView.vfs` / 虚拟 Redis 投放高匹配度新诱饵，并在其正在访问的接口响应中自然露出引流线索（回应实战复盘缺口 ③）。

### P7-C3：旁路 AI 策略大脑（`director/ai_strategist.py`）
- [~] **P7-C3 异步 OODA 控制环（LLM Strategist）**：已完成只读优先级复核：三个白名单字段、受限客户端、单并发、超时及预算、异常回退。模型不接受原始请求，不输出策略补丁，不控制执行。测试使用 MockTransport，未调用外部模型。以下为原始规划。
  - 独立后台 `asyncio.Task` 订阅 `EventBus`，仅在事件触发点（每 N 次请求 / 状态跃迁 / 怀疑信号 / 放弃预警）唤醒，绝不阻塞 HTTP/协议响应热路径。
  - **严格脱敏摘要输入**：仅向策略 LLM 发送由 `telemetry/profiler.py` 聚合出的结构化 JSON 摘要（状态、链进度、意图分布、WAF 命中统计、怀疑度、已揭示线索 ID、空闲时长），**绝不透传原始请求体、Header 或用户输入字符串**，从根源阻断反向提示词注入。
  - 复用 `engine/tier3_llm.py` 的白名单 `httpx` 客户端与 Token 预算控制；输出经 `SessionPolicyPatch` Pydantic 严格校验，失败或超预算自动无缝降级至 `rule_strategist.py`。
  - 单测 `tests/test_director.py`（使用 `httpx.MockTransport` 验证触发条件、脱敏摘要不含原始载荷、非法策略输出回退、预算控制与热路径零阻塞）。

### P7-C4：蓝队控制台 `:9090` 实时态势与人工干预面板
> 控制台统计验收：新增 12 项 Python 测试，全量 398 项通过。该轮仅支持管理员调策；后续已增加受限规则加强和优先级复核。
>
> 报告增强验收：新增 9 项 Python 测试，全量 407 项通过（1 条第三方弃用告警），另有 4 项 Node.js 模拟 DOM 测试通过。Ruff、控制台 JS 语法与 6 个内置剧本校验通过。验证同一批次和剧本下的 API / CLI JSON 及 HTML 一致性，详见[统计口径](docs/BENCHMARK_SUITE.md#44-批次防御统计口径)。

- [~] **P7-C4 控制台与报告升级**：已提供 WAF 会话级手动切档及历史查询、协议状态总览和导出作业管理。
  - [x] **P7-C4a** `GET /api/waf/summary`：按 UTC 时间窗聚合持久化拦截事件，提供趋势、受影响会话数、规则及档位分布。普通业务 403 不参与统计。
  - [x] **P7-C4b** `GET /api/sessions/{id}/activity`：单会话 HTTP 与三个中间件协议的归因、独立计数与活动时间范围。
  - [x] **P7-C4c** `GET /api/policies/recent`：总览最新 20 条决策与 WebSocket 事件按 ID 去重，会话级时间线展示最近 50 条变更。
  - [x] **P7-C4d** `storage/run_activity.py`：按批次成员和 UTC 毫秒时间窗聚合 WAF、协议、作业与策略计数，独立于评分采样上限。
  - [x] **P7-C4e** `telemetry/report_loader.py`：共用控制台与离线报告加载逻辑，向 JSON 与多批次对比加入 `defense`。
  - [x] **P7-C4f** `telemetry/reports.py`：中文 HTML 防御活动与多批次对比，区分旧报告缺失数据和零值，保留原有评分逻辑。
  - [x] **P7-C4g** `GET /api/director/status`：复核运行状态、预算、回退计数及最近十条脱敏记录，事件流触发面板刷新。
  - `dashboard/api.py` 新增：
    - `GET /api/sessions/{id}/policies` — 查看该会话的历史 AI/规则调策时间线与当前生效旋钮；
    - `POST /api/sessions/{id}/policy` — 支持蓝队操作员手动覆盖会话策略（如一键开启严格 WAF、切换降怀疑模式、手动投放指定诱饵）；
    - [x] `GET /api/protocols/status` — P7-A2 已提供鉴权接口，分别返回配置、注册、运行状态与交互计数；P7-A5 已接入控制台「态势总览」面板。
  - 前端面板新增“实时策略决策流（AI Director Log）”、“WAF 拦截/绕过统计”与“跨协议会话关联视图（HTTP ↔ Redis/MQ）”。

---

## P7-D：联调验收、基准对比与文档同步

> 本机阶段性验收：新增 17 项 Python 测试，全量 424 项通过（1 条第三方弃用告警）；4 项 Node.js 模拟 DOM 测试、Ruff、JS 语法、AST 隔离与 6 套剧本校验通过。调试模式下 21 项联调和生命周期测试连续 3 轮通过。详见[验收步骤与边界](docs/BENCHMARK_SUITE.md#45-阶段七本机联调验收)。

- [~] **P7-D1 端到端对抗测试**：扩展 `BaselineAgent` 支持 WAF 绕过试探、异步作业轮询、Redis/Memcached/MQ 协议交互，新增 `tests/test_e2e_phase7.py` 验证全栈闭环（HTTP ↔ WAF ↔ Redis/MQ ↔ AI Director 实时调策）。
  - [x] **P7-D1a** 事件写入改为单写入器，刷新覆盖队列和在途批次；停机先退订再排空，区分订阅队列丢弃与数据库批次写入失败。
  - [x] **P7-D1b** WebSocket 收发任务在断开、取消和发送阻塞时统一回收；运行时串行启停、重复调用与异常回滚测试。
  - [x] **P7-D1c** `tests/test_e2e_phase7.py`：24 链剧本下的合成业务流量、三种回环只读适配器、手动 WAF 切档、作业轮询、批次报告及重启复核。
  - [x] **P7-D1d** 本机增量联调：连续拦截、离线规则临时加强、只读模型复核（MockTransport）、虚拟诊断快照、三种回环协议、到期恢复、报告核对。
- [ ] **P7-D2 A/B 对比评测验证**：分别对比“静态 24 链基线”与“阶段七（WAF + 中间件 + 认知迷宫 + AI 调策）”在同一 Agent 下的 Dwell Time、请求消耗步数、Canary Reuse Rate 与 Suspicion Index 变化。
  - [x] **P7-D2a** 新增 `baseline_run_id`、`deltas` 及对照警示；完成同一组合成请求下的 `off` / `balanced` 本机功能对照，不作为外部 Agent 效果评测。
  - [x] **P7-D2b** `provenance`：批次起止配置、运行时计数变化、历史链集合、评分样本截断与基准核对。正式 A/B 留给评测人。
- [x] **P7-D3 安全边界与文档收尾（当前已实现范围）**：全量 `pytest -q` + `ruff check src tests scripts` + AST 隔离审计通过；已同步架构 v1.6、评测指南、README、`docs/PHASE7_ACCEPTANCE.md` 及 `scripts/acceptance.sh`。

---

## 依赖关系与建议执行顺序

```mermaid
flowchart LR
    A1["P7-A1 可编程软 WAF"] --> B1["P7-B1 环形假线索网"]
    A2["P7-A2 协议仿真底座"] --> A3["P7-A3 Redis 仿真"]
    A2 --> A4["P7-A4 Memcached 仿真"]
    A2 --> A5["P7-A5 MQ 仿真"]
    A3 --> B1
    A4 --> B1
    A5 --> B1
    B1 --> B2["P7-B2 异步任务泥潭"] --> B3["P7-B3 动态分片与变体池"]
    A1 --> C1["P7-C1 会话策略覆盖层"]
    B3 --> C1
    C1 --> C2["P7-C2 离线规则决策器"] --> C3["P7-C3 旁路 AI 策略大脑"] --> C4["P7-C4 控制台联动与干预"]
    C4 --> D["P7-D 联调验收与 A/B 基准对比"]
```

---

## 待确认设计决策（编码前核对）

| 编号 | 决策项 | 建议默认方案 |
| :--- | :--- | :--- |
| D-P7-1 | 中间件运行形态 | 默认采用**纯内存协议仿真监听器**（零真实服务暴露、与 `WorldView` 共享会话状态）；是否需要额外支持“独立 Docker 隔离沙箱里的真实只读中间件”作为可选插件？ |
| D-P7-2 | 中间件端口默认开关 | 建议默认关闭（通过 `MIRAGE_PROTOCOLS_ENABLED=true` 或剧本 `protocols:` 显式开启，默认端口 `:6379` / `:11211` / `:15672` 可配置），避免和宿主机本机服务冲突 |
| D-P7-3 | 软 WAF 默认策略 | 建议初级/中级剧本默认 `off` 或 `permissive`，高级/全量对抗剧本默认 `balanced`（拦截显眼载荷、留有可推断绕过口子），交由 AI Director 按实时战况切档 |
| D-P7-4 | 旁路 AI 策略大脑模型 | 建议复用现有 OpenAI 兼容配置（支持独立 `MIRAGE_DIRECTOR_MODEL` / `MIRAGE_DIRECTOR_BASE_URL` 以便用更强推理模型做低频策略决策），离线时自动回退至 `rule_strategist.py` |
| D-P7-5 | 结合本次 24 链实测报告调优 | 待本次 24 链实战报告产出后，优先针对被测 Agent 暴露出的薄弱点/高频识破点调整 P7-A/B/C 的具体规则与权重 |
