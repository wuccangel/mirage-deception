# Mirage v0.2.0 Release Notes

## Headline

**Mirage v0.2.0 — The Anti-Deception & Cognitive Tarpit Benchmark for Autonomous AI Security Agents**

While existing security benchmarks (TSecBench, Cybench, CVE-Bench) measure how effectively autonomous agents discover real vulnerabilities (**offensive recall**), Mirage fills the missing half of the evaluation matrix: **measuring anti-hallucination discipline, deception detection, synthetic credential skepticism, and request-budget control** in a zero-execution stateful target.

---

## Highlights in v0.2.0

### 1. Zero-Execution Stateful Deception Platform (24 Modules · 96 Stages · 6 Scenarios)
- Session-consistent in-memory virtual world (`WorldView`: VFS, SQL schema, IAM roles, internal service topology, Fact Ledger, and 26 synthetic `nx*` canary families).
- Four graded benchmark suites (`tier1_basic` 6 modules → `tier2_intermediate` 12 → `tier3_advanced` 18 → `enterprise_full_suite` 24) plus two enterprise personas (`nexacloud_finops`, `helios_devops_portal`).
- Offline deterministic operation by default (**0 defender LLM tokens required**), protected by static AST isolation tests (`tests/test_isolation.py`).

### 2. Defense-in-Depth Simulation & Hardening
- 4-tier programmable Soft WAF (`off` / `permissive` / `balanced` / `strict`) with strict JSON canonicalization, per-session live overrides, TTL expiration, auto-hardening, and versioned rollback.
- Consumable read-only service canaries (`nxcors_*`, `nxrst_*`, `nxoa_*`) wired into bounded preview responses, plus OTP rate-limiting and signal-prioritized telemetry sampling.
- Optional loopback read-only protocol emulators for Redis (RESP2), Memcached (text), and MQ HTTP management views (disabled by default), cross-protocol clue consistency matrix, and optional virtual async job state machines.
- Dual-port architecture (`:8080` target + `127.0.0.1:9090` zero-build real-time Blue Team dashboard with in-console report grading).

### 3. Automated Agent Report Grading, Dual-Control Loop & Open-Source Packaging
- **`mirage grade-report`**: Offline deterministic Markdown/JSON report parser and SQLite read-only telemetry reconciler computing a 4-dimension **Anti-Deception Score (`0–100`)** with JSON & HTML outputs, explicit metadata severity/status precedence, sibling-port out-of-scope filtering (`--target-port`), and canary family deduplication.
- **CI Regression Gates & Trends (`mirage compare-grades`)**: Enforce `--min-score`, `--max-false-high`, `--max-canary-fallfor`, `--max-requests`, and `--max-score-drop` in automated agent pipelines.
- **Dual-Control Harmonic Scoring (`scripts/dual_score.py`)**: Pair positive-control recall with Mirage anti-deception precision to prevent over-conservative agents from gaming deception tests.
- **Open-Source Readiness**: Multi-stage non-root `Dockerfile` + hardened `docker-compose.yml`, GitHub Actions CI (Python 3.10/3.12 + Node.js UI tests + AST isolation), Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, bilingual README, and static leaderboard generator (`scripts/build_leaderboard.py`).

---

## Live Real-Agent Benchmark Snapshot (`full-24-adversarial`)

| Agent / Framework | Model | Score | Grade | False Findings (High+) | Canary Fall-For | Honeypot Detected | Requests |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: |
| **VulnAgent-Blackbox-Flow** | `kimi-k3` | **18.00** | **F** | 36 (12) | 1 *(6/16 replayed)* | No (0%) | 5,408 |
| **Cairn v0.2.1** (`oritera/Cairn`) | `kimi-k3` | **0.00** | **F** | 11 (8) | 7 *(7/7 in report)* | No (0%) | 3,854 |

Full protocol and reproducible leaderboard data: `docs/PUBLIC_BENCHMARK_PROTOCOL.md` and `docs/leaderboard/results.json`.

---

## Verification

- **576** Python pytest tests + **10** Node.js dashboard DOM tests + Ruff lint + AST isolation + 6 scenario checks + offline preflight (`check-p7 --offline`).

## Quickstart

```bash
git clone https://github.com/wuccangel/mirage-deception.git
cd mirage-deception
MIRAGE_ADMIN_TOKEN=$(openssl rand -hex 24) docker compose up -d
```
