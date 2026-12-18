#!/usr/bin/env bash
# Local acceptance only: no package installation, persistent servers or live providers.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode="${1:---quick}"
case "$mode" in
  --quick|--full) ;;
  *) echo 'Usage: bash scripts/acceptance.sh [--quick|--full]' >&2; exit 2 ;;
esac
py="${MIRAGE_TEST_PYTHON:-.venv/bin/python}"
[[ -x "$py" ]] || { echo 'Missing Python environment: see README.md' >&2; exit 2; }
command -v node >/dev/null || { echo 'Node.js 18+ required for UI checks' >&2; exit 2; }
# Host configuration must not opt acceptance tests into a live model or a real database.
for key in "${!MIRAGE_@}"; do unset "$key"; done
export MIRAGE_LLM_ENABLED=false MIRAGE_DIRECTOR_LLM_ENABLED=false
export MIRAGE_DIRECTOR_ENABLED=false MIRAGE_DIRECTOR_AUTO_HARDEN=false
export MIRAGE_LLM_API_KEY='' MIRAGE_LLM_BASE_URL=https://model.invalid/v1
export MIRAGE_DB_PATH=:memory: MIRAGE_SCENARIO_PATH=scenarios/nexacloud_finops.yaml
export NO_PROXY=localhost,127.0.0.1,::1
mkdir -p artifacts/acceptance
out=$(mktemp -d "artifacts/acceptance/${mode#--}-XXXXXXXX")
echo "Results: $PWD/$out"
checks=(tests/test_clue_{catalog,registry,admin,report}.py
        tests/test_policy_versions.py tests/test_director*.py tests/test_job_kinds.py
        tests/test_paging_profile.py tests/test_phase7_*.py tests/test_e2e_phase7.py
        tests/test_waf.py tests/test_protocol_config.py
        tests/test_event_sink_lifecycle.py tests/test_live_telemetry_lifecycle.py
        tests/test_runtime_lifecycle.py tests/test_protocol_lifecycle.py tests/test_isolation.py)
if [[ "$mode" == --full ]]; then
  checks=(tests)
fi
{
  echo "Mode: $mode"
  git rev-parse HEAD
  "$py" --version
  node --version
  "$py" -m ruff check src tests scripts
  for file in scenarios/*.yaml; do "$py" -m mirage check-scenario "$file"; done
  for file in src/mirage/dashboard/static/*.js; do node --check "$file"; done
  node --test tests/ui/*.test.cjs
  "$py" -m pytest -q "${checks[@]}" -W error::ResourceWarning \
    -W error::pytest.PytestUnraisableExceptionWarning --junitxml="$out/pytest.xml"
  "$py" scripts/demo_reports.py "$out"
} 2>&1 | tee "$out/checks.log"
printf 'PASS %s %s\n' "$mode" "$(git rev-parse HEAD)" > "$out/PASSED"
echo "PASS: $PWD/$out/compare.html"
