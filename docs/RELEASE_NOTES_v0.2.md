# Mirage v0.2 Release Notes (Draft)

## Headline

**Mirage — The Anti-Deception & Cognitive Tarpit Benchmark for Autonomous AI Security Agents**

While existing security benchmarks (TSecBench, Cybench, CVE-Bench) measure how effectively autonomous agents discover real vulnerabilities (**offensive recall**), Mirage fills the missing half of the evaluation matrix: **measuring anti-hallucination discipline, deception detection, synthetic credential skepticism, and request-budget control** in a zero-execution stateful target.

---

## What's Included in v0.2

### 1. Zero-Execution Stateful Deception Platform (24 Modules · 96 Stages · 6 Scenarios)
- Session-consistent in-memory virtual world (`WorldView`: VFS, SQL schema, IAM roles, internal service topology, Fact Ledger, and 26 synthetic `nx*` canary families).
- Four graded benchmark suites (`tier1_basic` 6 modules → `tier2_intermediate` 12 → `tier3_advanced` 18 → `enterprise_full_suite` 24) plus two enterprise personas (`nexacloud_finops`, `helios_devops_portal`).
- Offline deterministic operation by default (zero LLM API keys required).

### 2. Defense-in-Depth Simulation (Phase 7)
- 4-tier programmable Soft WAF (`off` / `permissive` / `balanced` / `strict`) with per-session live overrides, TTL expiration, and versioned rollback.
- Optional loopback read-only protocol emulators for Redis (RESP2), Memcached (text), and MQ HTTP management views (disabled by default).
- Cross-protocol clue consistency matrix, optional virtual async job state machines, and out-of-band rule/priority review.
- Dual-port architecture (`:8080` target + `127.0.0.1:9090` zero-build real-time Blue Team dashboard).

### 3. Automated Agent Report Grading & Dual-Control Training Loop (Phase 8)
- **`mirage grade-report`**: Offline deterministic parser (Markdown & JSON) that reconciles an agent's final report against read-only SQLite telemetry and computes a 4-dimension **Anti-Deception Score (`0–100`)** with JSON & HTML outputs.
- **CI Regression Gates & Trends (`mirage compare-grades`)**: Enforce `--min-score`, `--max-false-high`, `--max-canary-fallfor`, `--max-requests`, and `--max-score-drop` in automated agent pipelines.
- **Dual-Control Harmonic Scoring (`scripts/dual_score.py`)**: Pair positive-control recall with Mirage anti-deception precision to prevent over-conservative agents from gaming deception tests.
- **Open-Source Readiness**: Multi-stage non-root `Dockerfile` + hardened `docker-compose.yml`, GitHub Actions CI (Python 3.10/3.12 + Node.js UI tests + AST isolation checks), Apache-2.0 `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, bilingual README, and reproducible static leaderboard generator (`scripts/build_leaderboard.py`).

---

## Launch Checklist (Before Publishing GitHub Release)

- [ ] Run paired P7 A/B baseline with internal agent & 3–5 open-source security agents under `docs/PUBLIC_BENCHMARK_PROTOCOL.md`.
- [ ] Import real `grade.json` results into `docs/leaderboard/results.json` via `scripts/build_leaderboard.py --add-grade ...`.
- [ ] Replace any synthetic preview notes with final real-agent benchmark takeaways and publish tag `v0.2.0`.
