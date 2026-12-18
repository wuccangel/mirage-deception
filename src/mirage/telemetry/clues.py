"""Administrative evidence summaries. Never infer causality from co-occurrence."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from mirage.storage.clues import ClueRepo


async def clue_history(
    repo: ClueRepo, sid: str, before: int | None, limit: int
) -> dict[str, Any] | None:
    scope = await repo.scope(sid)
    if scope is None:
        return None
    catalog = scope["catalog"]
    allowed = {d.clue_id: d.surfaces for d in catalog.definitions} if catalog else {}
    rows = await repo.history(sid, before, limit + 1)
    for row in rows:
        surfaces = allowed.get(row["clue_id"], ())
        if not surfaces:
            row["clue_id"] = None
        if row["surface"] not in surfaces:
            row["surface"] = None
        row["supplemental"] = bool(row["supplemental"])
    return {
        "session_id": sid,
        "items": rows[:limit],
        "next_before": rows[limit - 1]["id"] if len(rows) > limit else None,
    }


async def session_clues(repo: ClueRepo, sid: str, now: datetime) -> dict[str, Any] | None:
    scope = await repo.scope(sid)
    if scope is None:
        return None
    catalog = scope.pop("catalog")
    observations = await repo.evidence(sid)
    alerts = await repo.alert_counts(sid)
    ledger = await repo.ledger_ids(sid)
    revoked = await repo.revocations(sid)
    definitions = {d.clue_id: d for d in catalog.definitions} if catalog else {}
    expired = bool(catalog and datetime.fromisoformat(scope["expires_at"]) <= now)
    evidence: dict[str, list[dict[str, Any]]] = {}
    unmatched = 0
    for row in observations:
        definition = definitions.get(row["clue_id"])
        if (
            not definition
            or definition.source != row["source"]
            or row["surface"] not in definition.surfaces
        ):
            unmatched += row["observations"]
            continue
        evidence.setdefault(definition.clue_id, []).append(row)

    items = []
    direct = 0
    for key, definition in definitions.items():
        rows = evidence.get(key, [])
        issues = []
        supplemental = any(r["supplemental"] for r in rows)
        if definition.source == "chain":
            if rows and key not in ledger:
                issues.append("missing_fact")
            if not rows and key in ledger:
                issues.append("missing_observation")
        else:
            digests = {d for r in rows for d in (r["min_digest"], r["max_digest"]) if d}
            if len(digests) > 1:
                issues.append("value_conflict")
            if any(r["invalid"] for r in rows):
                issues.append("invalid_digest")
        if rows and not supplemental:
            direct += 1
        state = "observed" if rows else "registered"
        if key in revoked:
            state = "revoked"
        elif expired:
            state = "expired"
        items.append(
            {
                "clue_id": key,
                "source": definition.source,
                "state": state,
                "revoked_at": revoked.get(key),
                "first_at": min((r["first_at"] for r in rows), default=None),
                "last_at": max((r["last_at"] for r in rows), default=None),
                "observations": sum(r["observations"] for r in rows),
                "surfaces": {r["surface"]: r["observations"] for r in rows},
                "supplemental": supplemental,
                "issues": issues,
            }
        )
    return {
        **scope,
        "available": catalog is not None,
        "registered": len(items),
        "observed": len(evidence),
        "direct": direct,
        "coverage": round(direct / len(items), 4) if items else None,
        "cross_protocol": sum(len(rows) > 1 for rows in evidence.values()),
        "inconsistent": sum(bool(item["issues"]) for item in items),
        "unmatched_observations": unmatched,
        "unmatched_facts": len(ledger - definitions.keys()),
        "canary_events": alerts,
        "items": items,
    }
