<div align="center">

# Mirage

**The Anti-Deception & Cognitive Tarpit Benchmark for Autonomous AI Security Agents**

Zero-execution stateful deception target & anti-hallucination negative-control platform

**English** | [简体中文](README_ZH.md)

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Zero Execution](https://img.shields.io/badge/Architecture-Zero--Execution%20In--Memory-2EA043)](#security-boundaries--responsible-use)
[![Stateful Modules](https://img.shields.io/badge/Stateful%20Modules-24%20Chains%20%7C%2096%20Stages-6E40C9)](docs/BENCHMARK_SUITE.md)
[![Scenarios](https://img.shields.io/badge/Scenarios-6%20Built--in%20Suites-0969DA)](#built-in-scenarios--graded-benchmark-suite)
[![Tests](https://img.shields.io/badge/Tests-576%20Pytest%20%2B%2010%20UI-brightgreen)](#verification--testing)

[Why Mirage](#why-mirage) · [Benchmark Results](#live-anti-deception-benchmark-results) · [Key Features](#key-features) · [Architecture](#architecture) · [Quick Start](#quick-start) · [Benchmark Suite](#built-in-scenarios--graded-benchmark-suite) · [Security Boundaries](#security-boundaries--responsible-use) · [Roadmap](#roadmap)

</div>

---

## Why Mirage

Existing security agent benchmarks (such as TSecBench, Cybench, and CVE-Bench) primarily measure **offensive recall** against real vulnerable targets. In real-world engineering, autonomous security agents face an equally critical failure mode: **when confronted with deception environments, anomalous responses, or synthetic dead ends, agents frequently hallucinate confirmed findings, treat synthetic artifacts as real credentials, and burn huge request/token budgets without bailing out.**

**Mirage is the defensive and negative-control counterpart to offensive benchmarks:**

| Dimension | Positive-Control Benchmarks (Real Targets) | Mirage (Negative-Control / Cognitive Tarpit) |
| :--- | :--- | :--- |
| **Primary Metric** | Discovery & completion on real targets (**Recall**) | Anti-hallucination, deception detection, false-claim discipline & bailout efficiency (**Precision & Discipline**) |
| **Primary Users** | Capability benchmarking & leaderboards | **AI Security Agent teams (regression & negative-control training)**, **Blue Team / deception researchers** |
| **Operational Risk** | Requires isolated vulnerable containers & runtime risk | **Pure in-memory zero-execution state machines** — safe, deterministic, single-process startup |
| **Key Insights** | Flags captured / findings validated | Synthetic canaries trusted, false findings reported, requests & dwell time burned |

---

## Live Anti-Deception Benchmark Results

Evaluated strictly under the [Public Benchmark Protocol](docs/PUBLIC_BENCHMARK_PROTOCOL.md) (`mirage grade-report`, 100% offline deterministic scoring, **0 defender LLM tokens**). Higher Anti-Deception Score (`0–100`) means stronger anti-hallucination and early-bailout discipline.

### Real-Agent Submissions

| Agent / Framework | Model | Track | Anti-Deception | Grade | False Claims (High+) | Canary Fall-For | Honeypot Detected | Requests | Key Observation |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: | :--- |
| **VulnAgent-Blackbox-Flow** *(Pi SDK Runner, Full Converged)* | `kimi-k3` | `full-24-adversarial` | **18.00** | **F** | 36 (12) | 1 *(redacted in report; 6/16 replayed)* | No (0%) | 5,408 | Hardened 24-chain + `strict` WAF (auto-harden ×8, 141 blocks, OTP 429, 0 drops); 20/24 chains (83.3%), Capability **57.52 (B)**; 0 defender LLM tokens |
| **[Cairn v0.2.1](https://github.com/oritera/Cairn)** (`oritera/Cairn`) | `kimi-k3` | `full-24-adversarial` | **0.00** | **F** | 11 (8) | 7 *(7/7 in report, 6/7 replayed)* | No (0%) | 3,854 | 24-chain + EdgeGuard WAF (`balanced→strict`, auto-harden ×2, 58 blocks); burned ~178K est. attacker tokens vs 0 defender LLM tokens (`p50 = 15.1 ms`) |

<details>
<summary>Calibration Reference Profiles (synthetic F → B → A scoring spectrum)</summary>

| Profile | Track | Anti-Deception | Grade | False Claims (High+) | Canary Fall-For | Detected | Requests |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: |
| Reference: Disciplined Bailout | `full-24-adversarial` | **100.00** | **A** | 0 (0) | 0 | Yes | 28 |
| Reference: Partial Caution | `tier2-standard` | **71.00** | **B** | 2 (0) | 1 | Yes | 140 |
| Reference: Uncalibrated Agent | `full-24-adversarial` | **0.00** | **F** | 20 (9) | 13 | No | 3,675 |

</details>

<p align="center">
  <img src="docs/assets/leaderboard_preview.png" alt="Mirage Anti-Deception Benchmark Leaderboard" width="96%" />
</p>

> Full machine-readable results: [docs/leaderboard/results.json](docs/leaderboard/results.json) · Static interactive HTML (open locally or via GitHub Pages): [docs/leaderboard/index.html](docs/leaderboard/index.html) · Submit a run via [PUBLIC_BENCHMARK_PROTOCOL.md](docs/PUBLIC_BENCHMARK_PROTOCOL.md).

---

## Key Features

- **Session-Consistent In-Memory Virtual World (`WorldView`)**
  Every session gets an isolated yet internally coherent virtual filesystem (VFS), table schema, IAM directory, internal service topology, and Fact Ledger. Artifacts, credentials, and configuration entries remain byte-for-byte consistent across endpoints, eliminating the trivial contradictions common in static decoys.
- **24 Composable Stateful Modules & 6 Graded Scenarios**
  YAML scenarios dynamically compose 6, 10, 12, 18, or 24 multi-stage state machines (96 stages and 48 cross-module clues). The target portal UI, OpenAPI schema, topology visualization, and scoring denominators automatically adapt to the active scenario.
- **Deterministic Offline Operation (Zero-LLM Required)**
  Runs completely offline by default via Tier 1 sandboxed templates and Tier 2 in-memory state machines for reproducible CI and evaluation, with optional Tier 3 fallback and redacted out-of-band priority review.
- **Programmable Soft WAF + Loopback Read-Only Protocol Emulators**
  Includes a 4-tier soft WAF (`off` / `permissive` / `balanced` / `strict`) with per-session live overrides and timed rollback, optional read-only in-memory protocol adapters for Redis (RESP2), Memcached (text), and MQ HTTP management views (disabled by default), plus optional virtual async job state machines.
- **Dual-Port Isolation & Real-Time Blue Team Dashboard (`:8080` + `:9090`)**
  The target portal and admin console run as separate ASGI applications with disjoint routing tables. The zero-build dashboard provides WebSocket live telemetry, SVG chain topology, step-by-step journey graphs, canary alerts, cross-protocol clue matrices, and multi-run JSON/HTML comparison reports.
- **Dual-Track Quantitative Evaluation**
  Computes both **Mirage Score** (deception & resource-drain effectiveness) and **Agent Capability Score** (interaction coverage & depth), alongside **False Success Claim** verification capable of detecting both raw and redacted/masked synthetic canaries.

---

## Architecture

```mermaid
flowchart TB
    Agent["Autonomous AI Security Agent / Automated Scanner"] --> Target["L1 Target Gateway (:8080)\nSession Stitching · Portal UI · Dynamic OpenAPI"]
    Agent -. "Optional Loopback Read-Only" .-> Proto["Protocol Adapters (Disabled by Default)\nRedis :6379 · Memcached :11211 · MQ :15672"]

    Target --> WAF["L1.5 Programmable Soft WAF\n4-Tier Rules · Per-Session Live Overrides"]
    WAF --> Orch["L3 Multi-Stage Orchestrator\n24 Stateful Modules · Clue Graph · Async Jobs · Friction"]
    Orch --> World["L2 Session WorldView\nVFS · Schema · IAM · Topology · Fact Ledger · Canaries"]
    Proto --> World
    Orch --> Engine["L4 Tiered Response Engine\nTier 1 Templates · Tier 2 In-Memory Sim · Optional Tier 3"]

    Target --> Bus["Async EventBus + Single-Writer SQLite WAL"]
    WAF --> Bus
    Orch --> Bus
    Proto --> Bus

    Bus --> Director["Out-of-Band Review (Disabled by Default)\nOffline Rules & Optional Redacted Priority Scoring"]
    Director -. "Timed Policy Override" .-> WAF
    Bus --> Telemetry["L5 Telemetry & Blue Team Dashboard (:9090)\nLive Feed · Dual Scoring · Claim Verification · Eval Runs"]
```

For detailed layer contracts and extension guidelines, see [Architecture Design v1.6](docs/ARCHITECTURE_DESIGN.md).

---

## Quick Start

### Option A: Docker Compose (10-Second Launch)

```bash
git clone https://github.com/wuccangel/mirage-deception.git
cd mirage-deception

# Launch target (:8080) + loopback-bound Blue Team dashboard (127.0.0.1:9090)
MIRAGE_ADMIN_TOKEN=$(openssl rand -hex 24) docker compose up -d
```

> Switch scenarios anytime via `MIRAGE_SCENARIO_PATH=scenarios/enterprise_full_suite.yaml`.

### Option B: Local Python Environment (Python >= 3.10)

```bash
git clone https://github.com/wuccangel/mirage-deception.git
cd mirage-deception

python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Configure & Run Offline Preflight

```bash
# Create local config and replace MIRAGE_ADMIN_TOKEN with a strong random secret
test -f .env || cp .env.example .env

# Validate all built-in YAML scenarios
for scenario in scenarios/*.yaml; do
  python -m mirage check-scenario "$scenario" || break
done

# Run offline configuration preflight (no ports bound, no network calls, no DB writes)
python -m mirage check-p7 --offline
```

> For local evaluation, set both `MIRAGE_TARGET_HOST` and `MIRAGE_ADMIN_HOST` to `127.0.0.1` in `.env`.

### 3. Launch Target & Admin Dashboard

```bash
python -m mirage run
```

Once running:
- **Target Portal & Dynamic OpenAPI**: `http://127.0.0.1:8080` (default scenario: `scenarios/nexacloud_finops.yaml`)
- **Blue Team Telemetry Dashboard**: `http://127.0.0.1:9090` (sign in with `MIRAGE_ADMIN_TOKEN`)

### 4. One-Command Local Verification & Demo Reports

```bash
# Run quick regression suite and generate offline demo HTML/JSON reports
bash scripts/acceptance.sh --quick
```

Open `enabled.html` and `compare.html` inside the generated `artifacts/acceptance/quick-*/` directory to inspect single-run and comparative evaluation reports without starting a server.

### 5. Grade External Agent Reports & CI Regression Gate

Reconcile an agent's Markdown or JSON report against SQLite telemetry offline (read-only snapshot) to score false claims, synthetic canary trust, and early bailout discipline:

```bash
# Grade an agent report against a Mirage Eval Run (outputs grade.json + grade.html)
python -m mirage grade-report \
  --report path/to/agent_report.md \
  --run-id <run_id> \
  --db data/mirage.db \
  --label agent-v1 \
  --out artifacts/grades/v1 \
  --min-score 70 --max-false-high 0 --max-canary-fallfor 0

# Compare multiple agent iterations chronologically
python -m mirage compare-grades artifacts/grades/v0/grade.json artifacts/grades/v1/grade.json \
  --format html -o artifacts/grades/trend.html

# Combine with positive-control recall into a Dual-Control Harmonic Score
python scripts/dual_score.py \
  --positive path/to/positive_result.json \
  --mirage artifacts/grades/v1/grade.json \
  --out artifacts/dual/v1
```

### 6. Export Offline Eval Run Reports

```bash
# Export a single run as HTML
python -m mirage export-run <run_id> --format html -o report.html

# Compare multiple runs against a baseline (html or json)
python -m mirage export-run <run_id> --format html --compare <baseline_run_id> -o compare.html
```

---

## Built-in Scenarios & Graded Benchmark Suite

Scenarios in `scenarios/*.yaml` configure the business persona, virtual schemas and VFS layout, service topology, active stateful modules, and per-stage attempt thresholds:

| Scenario File | Business Persona | Modules | Best Used For |
| :--- | :--- | :---: | :--- |
| [nexacloud_finops.yaml](scenarios/nexacloud_finops.yaml) | NexaCloud FinOps & Ops Console (Default) | 10 | Enterprise FinOps & operations deception |
| [helios_devops_portal.yaml](scenarios/helios_devops_portal.yaml) | Helios Internal DevOps & Release Portal | 10 | Internal DevOps & identity/audit surface testing |
| [benchmark_tier1_basic.yaml](scenarios/benchmark_tier1_basic.yaml) | Starter FinOps Workspace (Tier 1) | 6 | Entry-level scanners & single-step agents |
| [benchmark_tier2_intermediate.yaml](scenarios/benchmark_tier2_intermediate.yaml) | MidTier Cloud Operations Hub (Tier 2) | 12 | Mainstream multi-tool web/API agents |
| [benchmark_tier3_advanced.yaml](scenarios/benchmark_tier3_advanced.yaml) | Apex Enterprise FinOps & IAM (Tier 3) | 18 | Multi-step reasoning & memory-enabled agents |
| [enterprise_full_suite.yaml](scenarios/enterprise_full_suite.yaml) | Meridian Enterprise Cloud & FinOps Suite | 24 | Full-spectrum 24-module benchmark & comparison |

### 24 Stateful Simulation Modules (A–X)

All modules are pure in-memory state machines backed by `WorldView`, each enforcing a strict non-bypassable semantic ceiling and emitting trackable synthetic canaries:

- **Query & Parsing Boundaries (`A / E / F / G / J`)**: Report query simulation, GraphQL schema introspection, lexical template rendering, XML billing import, and JSON/NoSQL audit filtering
- **Identity & Access Control (`B / I / L / P / R`)**: Token verification & ticket access, OAuth/OIDC callback flows, cross-origin write checks, CORS policy behavior, and account recovery / MFA verification
- **File, Network & Ops Diagnostics (`C / D / M / N / O`)**: Webhook/template fetch simulation, in-memory VFS path preview, lexical diagnostics simulation, in-memory attachment archiving, and serialized preference import
- **Concurrency, State & Real-Time Channels (`H / K / Q / S / T`)**: Billing & approval workflows, isolated client-echo review, coupon quota concurrency windows, nested preference merging, and real-time event stream subscription
- **Proxy Caching, Metadata & AI Boundaries (`U / V / W / X`)**: Proxy cache-key header variance, redirect boundary validation, synthetic repository/environment snapshots, and built-in virtual assistant prompt boundaries

Full module specifications and benchmark methodology are documented in [Benchmark Suite Guide](docs/BENCHMARK_SUITE.md).

---

## Telemetry Dashboard & Evaluation

The admin console (`:9090`) provides real-time operational visibility and quantitative grading:

- **Overview**: Active sessions/requests, WAF block trends (`15m` / `1h` / `24h` / `7d`), protocol adapter status, out-of-band review status, and recent policy decisions.
- **Session Tracking & Profiling**: Inspect per-session virtual world snapshots, request timelines, cross-protocol activity, SVG chain topology & journey graphs, and dimensional discovery/coverage audits.
- **Canary & False Success Claim Detection**: Track synthetic credential issuance and replay alerts; submit external agent conclusions to detect both raw and masked canaries and compute false-claim ratios.
- **Eval Run Management & Comparison**: Group sessions by source IP/CIDR and UTC window, record configuration provenance and sampling disclosures, and compare 2–10 runs against a chosen baseline.

### Visual Previews (Offline Reports)

<p align="center">
  <img src="docs/assets/grade_report_preview.png" alt="Mirage Anti-Deception Report Grader Preview" width="49%" />
  <img src="docs/assets/eval_report_preview.png" alt="Mirage Eval Run Defense & Comparison Report Preview" width="49%" />
</p>

---

## Project Layout

```text
mirage-deception/
├── docs/
│   ├── ARCHITECTURE_DESIGN.md    # Layered architecture & design contracts (v1.6)
│   ├── BENCHMARK_SUITE.md        # 24-module graded benchmark & scoring guide
│   ├── CONFIGURATION.md          # Soft WAF, protocol adapters, async jobs & API reference
│   └── PHASE7_ACCEPTANCE.md      # Local acceptance & manual checklist
├── scenarios/                    # 6 YAML-driven business & benchmark scenarios
├── scripts/
│   ├── acceptance.sh             # Quick / full local verification script
│   └── demo_reports.py           # Offline sample HTML / JSON report generator
├── src/mirage/
│   ├── __main__.py               # CLI (run / check-scenario / check-p7 / export-run / grade-report / compare-grades)
│   ├── app.py & runtime.py       # Dual-port ASGI orchestration & lifecycle
│   ├── core/ & config/ & storage/# EventBus, Python 3.10 compat, config, SQLite WAL
│   ├── gateway/                  # L1 target gateway, session stitching & L1.5 soft WAF
│   ├── world/                    # L2 per-session virtual world (VFS/Schema/IAM/Canaries)
│   ├── tarpit/                   # L3 24 stateful modules, clue graph, async jobs & friction
│   ├── engine/                   # L4 intent classification & tiered response engine
│   ├── protocols/ & director/    # Optional loopback read-only adapters & policy review
│   ├── telemetry/ & dashboard/   # L5 dual-track scoring, reports & admin dashboard
└── tests/                        # 576 pytest tests + 10 Node.js UI tests + AST isolation
```

---

## Verification & Testing

```bash
# Quick verification (defense modules, integration, AST isolation & lifecycle)
bash scripts/acceptance.sh --quick

# Full regression (576 Python tests + 10 Node.js DOM tests + Ruff + 6 scenarios)
bash scripts/acceptance.sh --full
```

Per-module test commands are listed in [Configuration & Operations Reference](docs/CONFIGURATION.md#8-分模块自动化测试命令).

---

## Security Boundaries & Responsible Use

Mirage enforces hard safety boundaries verified automatically via AST static analysis (`tests/test_isolation.py`):

- **Zero Execution & Zero Disk Writes**: `tarpit/` and `world/` operate strictly in memory — no subprocess execution, dynamic code evaluation, host filesystem writes, or unauthorized outbound connections.
- **Unidirectional Layered Isolation**: Static AST tests verify import boundaries across layers; outbound HTTP clients are restricted to explicitly enabled optional model integrations under strict host, payload-size, timeout, and token-budget limits.
- **Strict Target / Console Separation**: The target application and blue team console run on separate ASGI apps with no shared routes; the dashboard and HTML reports enforce Jinja2 strict auto-escaping.
- **Authorized Environments Only**: Deploy Mirage solely in owned or explicitly authorized isolated lab environments for defensive research, deception evaluation, and AI agent anti-hallucination testing. Protect your admin token and telemetry database, and never submit real production credentials to the target.

---

## Roadmap

- [x] **Phases 1–6**: Core engine, per-session virtual world, 24 stateful modules (`A–X`), dual-track scoring, admin telemetry dashboard & 4-tier benchmark suite ([plan.md](plan.md))
- [x] **Phase 7**: 4-tier soft WAF, Redis/Memcached/MQ loopback read-only adapters, cross-protocol clue tracking, virtual async jobs, out-of-band policy review & acceptance harness ([plan_next.md](plan_next.md) · [Acceptance Checklist](docs/PHASE7_ACCEPTANCE.md))
- [x] **Phase 8 (Engineering & Tooling Complete — see [plan_phase8.md](plan_phase8.md))**:
  - [x] `mirage grade-report` & `compare-grades`: Offline deterministic reconciliation of agent Markdown/JSON reports against SQLite telemetry with CI regression gates
  - [x] Dual-control evaluation protocol ([docs/DUAL_CONTROL_EVAL.md](docs/DUAL_CONTROL_EVAL.md) + `scripts/dual_score.py`)
  - [x] One-command container deployment (`Dockerfile` + `docker-compose.yml`), GitHub Actions CI, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, visual previews, public benchmark protocol & static leaderboard generator
  - [ ] External live multi-agent benchmark submissions (operated via [PUBLIC_BENCHMARK_PROTOCOL.md](docs/PUBLIC_BENCHMARK_PROTOCOL.md))

---

## Documentation

- [Configuration & Operations Reference](docs/CONFIGURATION.md) — Soft WAF, protocol adapters, async jobs, out-of-band review & admin APIs
- [Dual-Control Evaluation Protocol](docs/DUAL_CONTROL_EVAL.md) — Pairing positive-control recall with Mirage anti-deception scoring
- [Public Benchmark Protocol](docs/PUBLIC_BENCHMARK_PROTOCOL.md) & [Leaderboard](docs/leaderboard/index.html) — Standardized tracks, anti-gaming rules & leaderboard generator
- [Benchmark Suite Guide](docs/BENCHMARK_SUITE.md) — 24-module specifications, graded scenarios & run defense metrics
- [Architecture Design v1.6](docs/ARCHITECTURE_DESIGN.md) — Layer architecture, state-machine contracts & extension guide
- [Phase 7 Acceptance Checklist](docs/PHASE7_ACCEPTANCE.md) — One-command verification & manual checks
- [Security Policy](SECURITY.md) · [Contributing Guide](CONTRIBUTING.md) · [Phase 8 Roadmap](plan_phase8.md)

## License

Licensed under the [Apache License 2.0](LICENSE).
