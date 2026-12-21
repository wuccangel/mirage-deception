# Contributing to Mirage

Thank you for your interest in contributing to **Mirage**!

## Development Setup

Mirage supports **Python >= 3.10** and requires **Node.js >= 18** for zero-build dashboard UI tests.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Engineering Guardrails

Before opening a pull request, please make sure your changes follow these core invariants:

1. **Python 3.10 Compatibility**: Import `StrEnum` and `UTC` from `mirage.core.compat` instead of Python 3.11+ stdlib additions (`tests/test_compat.py` enforces this).
2. **Zero-Execution & Static AST Isolation**: Never introduce subprocess calls, dynamic code evaluation, disk writes, or unauthorized network clients into `tarpit/`, `world/`, or `protocols/`. Always verify `pytest -q tests/test_isolation.py`.
3. **No Real Secrets or Local Reports**: Never commit `.env`, `data/*.db`, `artifacts/`, or internal target assessment reports. All unit test fixtures must be synthetic and sanitized.
4. **Offline Deterministic Default**: New evaluation features (including scenarios, state machines, and report graders) must work cleanly offline without requiring external LLM API keys.

## Pre-PR Verification Checklist

```bash
# 1. Lint
ruff check src tests scripts

# 2. Validate scenarios & offline config preflight
for s in scenarios/*.yaml; do python -m mirage check-scenario "$s"; done
python -m mirage check-p7 --offline

# 3. Run Python & UI test suites
pytest -q
node --test tests/ui/*.test.cjs

# 4. Run quick acceptance harness
bash scripts/acceptance.sh --quick
```
