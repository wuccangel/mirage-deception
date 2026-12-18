"""Reproducible, non-secret Eval Run configuration and capture integrity notes."""

from __future__ import annotations

from typing import Any


def provenance(
    start: dict[str, Any] | None, end: dict[str, Any] | None, *, ended: bool
) -> dict[str, Any]:
    notes: list[str] = []
    config = None
    drops = failures = None
    if start is None:
        notes.append("缺少创建时的配置快照，链集合按导出环境回退")
    else:
        fields = (
            "scenario_sha256",
            "enabled_chains",
            "waf_mode",
            "protocols",
            "async_jobs",
            "director",
            "auto_harden",
            "model_review",
            "tier3",
        )
        config = {key: start[key] for key in fields}
        if end is None:
            notes.append("缺少结束时的采集快照" if ended else "采集尚未结束")
        else:
            if any(start[key] != end[key] for key in fields):
                notes.append("批次起止配置不同")
            if start["capture_id"] != end["capture_id"]:
                notes.append("跨运行时，无法计算进程计数差值")
            else:
                drops = end["event_drops"] - start["event_drops"]
                failures = end["event_write_failures"] - start["event_write_failures"]
                if drops:
                    notes.append("同进程订阅队列出现丢弃")
                if failures:
                    notes.append("同进程存在遥测写入失败")
    return {
        "configuration": config,
        "process_event_drops": drops,
        "process_event_write_failures": failures,
        "notes": notes,
    }
