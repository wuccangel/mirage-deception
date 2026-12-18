"""Full-run defense aggregates, independent of dashboard and scoring sample limits."""

from __future__ import annotations

from mirage.storage.db import Database

# One statement gives all dimensions the same SQLite snapshot. Restrict both event
# and decision times: a long-lived HTTP session can outlive its original run.
# Use normalized UTC millisecond strings: older SQLite julianday() can collapse
# adjacent millisecond timestamps at the end of a run.
_RUN_COUNTS = """
WITH members AS (
    SELECT s.session_id, s.clue_catalog_id, strftime('%Y-%m-%dT%H:%M:%fZ', r.started_at) AS start,
           CASE WHEN r.ended_at IS NULL THEN '9999-12-31T23:59:59.999Z'
                ELSE strftime('%Y-%m-%dT%H:%M:%fZ', r.ended_at) END AS stop
    FROM sessions s JOIN eval_runs r ON r.run_id=s.run_id WHERE s.run_id=?
), activity AS (
    SELECT e.session_id, e.type,
           CASE WHEN json_valid(e.payload_json) THEN e.payload_json ELSE '{}' END AS data
    FROM members m JOIN events e ON e.session_id=m.session_id
    WHERE e.type IN ('waf.blocked', 'protocol.connected', 'protocol.command', 'canary.reused',
                     'protocol.ceiling_hit', 'job.created', 'job.state_changed', 'director.reviewed')
      AND strftime('%Y-%m-%dT%H:%M:%fZ', e.ts) BETWEEN m.start AND m.stop
), catalogs AS (
    SELECT c.catalog_id, c.catalog_json, COUNT(*) AS members_count
    FROM members m JOIN clue_catalogs c ON c.catalog_id=m.clue_catalog_id
    GROUP BY c.catalog_id
), eligible AS (
    SELECT c.catalog_id, json_extract(d.value,'$.clue_id') AS clue_id,
           json_extract(d.value,'$.source') AS source, p.value AS surface
    FROM catalogs c, json_each(c.catalog_json,'$.definitions') d, json_each(d.value,'$.surfaces') p
), observed AS (
    SELECT m.session_id, o.clue_id, COUNT(DISTINCT o.surface) AS surfaces,
           MIN(o.supplemental) AS supplemental,
           COUNT(DISTINCT CASE WHEN length(o.digest)=64 AND o.digest NOT GLOB '*[^a-f0-9]*'
                               THEN o.digest END) AS variants
    FROM members m JOIN clue_observations o ON o.session_id=m.session_id
    JOIN eligible d ON d.catalog_id=m.clue_catalog_id AND d.clue_id=o.clue_id
                   AND d.source=o.source AND d.surface=o.surface
    WHERE strftime('%Y-%m-%dT%H:%M:%fZ', o.ts) BETWEEN m.start AND m.stop
    GROUP BY m.session_id, o.clue_id
), waf AS (
    SELECT session_id, json_extract(data, '$.rule') AS rule_id,
           json_extract(data, '$.mode') AS mode_id
    FROM activity WHERE type='waf.blocked'
), protocols AS (
    SELECT session_id, type, json_extract(data, '$.protocol') AS name
    FROM activity WHERE type IN ('protocol.connected','protocol.command','protocol.ceiling_hit')
      AND json_extract(data, '$.protocol') IN ('redis','memcached','mq')
), jobs AS (
    SELECT session_id, json_extract(data, '$.job_id') AS job_id,
           MAX(type='job.created') AS created,
           SUM(type='job.state_changed') AS changes,
           MAX(CASE WHEN type='job.state_changed' AND json_extract(data, '$.done')=1
                    THEN 1 ELSE 0 END) AS terminal
    FROM activity WHERE type IN ('job.created','job.state_changed')
      AND json_type(data, '$.job_id')='text' AND length(json_extract(data,'$.job_id'))>0
    GROUP BY session_id, job_id
), policies AS (
    SELECT p.session_id, p.waf_mode, p.effective_mode, p.source, p.rollback_from_id
    FROM members m JOIN policy_decisions p ON p.session_id=m.session_id
    WHERE strftime('%Y-%m-%dT%H:%M:%fZ', p.ts) BETWEEN m.start AND m.stop
)
SELECT 'totals' AS kind, 'sessions' AS label, COUNT(*) AS n FROM members
UNION ALL SELECT 'clues', 'catalog_sessions', COALESCE(SUM(members_count),0) FROM catalogs
UNION ALL SELECT 'clues', 'registered',
          COALESCE(SUM(members_count * json_array_length(catalog_json,'$.definitions')),0)
          FROM catalogs
UNION ALL SELECT 'clues', 'observed', COUNT(*) FROM observed
UNION ALL SELECT 'clues', 'direct', COUNT(*) FROM observed WHERE supplemental=0
UNION ALL SELECT 'clues', 'cross_protocol', COUNT(*) FROM observed WHERE surfaces>1
UNION ALL SELECT 'clues', 'value_conflicts', COUNT(*) FROM observed WHERE variants>1
UNION ALL SELECT 'clues', 'sessions_with_reuse', COUNT(DISTINCT session_id) FROM observed
          WHERE session_id IN (SELECT session_id FROM activity WHERE type='canary.reused')
UNION ALL SELECT 'clues', 'revoked', COUNT(*) FROM members m
          JOIN clue_revocations r ON m.session_id=r.session_id
          WHERE strftime('%Y-%m-%dT%H:%M:%fZ', r.revoked_at) BETWEEN m.start AND m.stop
UNION ALL SELECT 'totals', 'waf_sessions', COUNT(DISTINCT session_id) FROM waf
UNION ALL SELECT 'waf_rules', CASE WHEN rule_id GLOB 'W[0-9][0-9][0-9]' THEN rule_id
                                  ELSE 'unknown' END, COUNT(*) FROM waf GROUP BY 2
UNION ALL SELECT 'waf_modes', CASE WHEN mode_id IN ('permissive','balanced','strict') THEN mode_id
                                  ELSE 'unknown' END, COUNT(*) FROM waf GROUP BY 2
UNION ALL SELECT 'totals', 'protocol_sessions', COUNT(DISTINCT session_id) FROM protocols
UNION ALL SELECT 'protocol.sessions', name, COUNT(DISTINCT session_id) FROM protocols GROUP BY name
UNION ALL SELECT type, name, COUNT(*) FROM protocols GROUP BY type, name
UNION ALL SELECT 'totals', 'jobs_created', COALESCE(SUM(created), 0) FROM jobs
UNION ALL SELECT 'totals', 'job_changes', COALESCE(SUM(changes), 0) FROM jobs
UNION ALL SELECT 'totals', 'jobs_terminal', COALESCE(SUM(terminal), 0) FROM jobs
UNION ALL SELECT 'totals', 'reviews', COUNT(*) FROM activity WHERE type='director.reviewed'
UNION ALL SELECT 'totals', 'high_priority', COUNT(*) FROM activity
          WHERE type='director.reviewed' AND json_extract(data, '$.priority')='high'
UNION ALL SELECT 'totals', 'model_reviews', COUNT(*) FROM activity
          WHERE type='director.reviewed' AND json_extract(data, '$.source')='llm'
UNION ALL SELECT 'totals', 'fallbacks', COUNT(*) FROM activity
          WHERE type='director.reviewed' AND json_extract(data, '$.fallback') IS NOT NULL
UNION ALL SELECT 'totals', 'automatic_changes', COUNT(*) FROM policies WHERE source='rule'
UNION ALL SELECT 'totals', 'rollbacks', COUNT(*) FROM policies WHERE rollback_from_id IS NOT NULL
UNION ALL SELECT 'totals', 'policy_sessions', COUNT(DISTINCT session_id) FROM policies
UNION ALL SELECT 'totals', 'policy_resets', COUNT(*) FROM policies WHERE waf_mode IS NULL
UNION ALL SELECT 'policy_modes', CASE WHEN effective_mode IN ('off','permissive','balanced','strict')
                                     THEN effective_mode ELSE 'unknown' END,
                 COUNT(*) FROM policies GROUP BY 2
"""


async def run_activity_counts(db: Database, run_id: str) -> dict[str, dict[str, int]]:
    """Return categorical counts only; no job IDs, request data, or event payloads."""
    counts: dict[str, dict[str, int]] = {}
    for row in await db.fetchall(_RUN_COUNTS, (run_id,)):
        counts.setdefault(row["kind"], {})[row["label"]] = row["n"]
    return counts
