"""把台账、开放问题、冻结项和历史记录聚合为单资产态势。"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import datetime, timezone

from .. import schema
from ..log import get_logger
from ..store import Store
from ..timeutil import time_ns
from . import adapters, findings
from .common import FRESH_DAYS, LEVELS, as_utc, freshness
from .history import histories
from .identity import IdentityIndex

log = get_logger("posture")
_ASSETS = """
    SELECT asset_id, ip, hostname, role, criticality, enabled, is_self, os_family,
           os_version, group_name, first_seen, last_seen
    FROM asset WHERE asset_id IS NOT NULL AND trim(asset_id)<>'' ORDER BY asset_id
"""


def _read(source: str, loader: Callable, fallback, errors: list[str]):
    try:
        return loader()
    except sqlite3.DatabaseError as exc:
        # 单个旧来源损坏时保留其他维度，不回传 SQLite 的内部路径或 SQL。
        log.warn("态势来源读取失败", source=source, error=type(exc).__name__)
        errors.append(source)
        return fallback


def _last_tasks(store: Store, keys: list[str]) -> dict:
    marks = ",".join("?" for _ in keys)
    rows = store.query(
        f"""
        WITH tasks AS (
           SELECT t.asset_id, t.snapshot_id, t.status,
                  coalesce(t.finished_at,t.started_at,s.ts) AS ts, s.ts AS snapshot_ts,
                  CASE WHEN t.error IS NULL OR t.error='' THEN
                    CASE WHEN json_valid(t.checkpoint) THEN t.checkpoint END END AS doc
           FROM scan_task t LEFT JOIN scan_snapshot s ON t.snapshot_id=s.snapshot_id
           WHERE t.asset_id IN ({marks})
        )
        SELECT asset_id, hw_max_ts(CASE WHEN snapshot_ts IS NULL THEN ts END) AS unmatched_at,
            hw_max_ts(CASE WHEN status='done' AND snapshot_ts IS NOT NULL
                AND EXISTS (SELECT 1 FROM json_each(doc,'$.domains') d
                            WHERE d.type='object' AND json_extract(d.value,'$.status')='done')
                AND NOT EXISTS (SELECT 1 FROM json_each(doc,'$.engines') e
                                WHERE e.type='object' AND json_extract(e.value,'$.status')
                                IN ('error','timeout','dry_run','failed'))
                THEN ts END) AS last_success
        FROM tasks GROUP BY asset_id
    """,
        keys,
    )
    return {row["asset_id"]: row for row in rows}


class PostureService:
    """单次请求使用一组台账事实和同一时点。只读路径不初始化可选模块或状态目录。"""

    def __init__(self, store: Store, cfg: dict, now: datetime | None = None):
        self.store, self.cfg = store, cfg
        self.now = now or datetime.now(timezone.utc)
        self.ts = schema.to_utc(self.now)
        self.tables = {
            r["name"]
            for r in store.query("SELECT name FROM sqlite_schema WHERE type='table'")
        }
        self.errors: list[str] = []
        rows = (
            _read("asset", lambda: store.query(_ASSETS), [], self.errors)
            if "asset" in self.tables
            else []
        )
        self.assets = {row["asset_id"]: row for row in rows}
        self.aliases = (
            store.query(
                "SELECT alias_id,asset_id,namespace,alias,actor,ts,reason FROM asset_alias WHERE revoked_at IS NULL ORDER BY rowid"
            )
            if "asset_alias" in self.tables
            else []
        )
        self.identity = IdentityIndex(rows, cfg, self.aliases)

    def _batch(self, assets: dict, harden: dict, *, detail: bool = False) -> list[dict]:
        if not assets:
            return []
        store, keys = self.store, list(assets)
        errors = list(self.errors)
        risks = (
            _read(
                "findings", lambda: findings.counts(store, keys, self.now), {}, errors
            )
            if "scan_finding" in self.tables
            else {}
        )
        snapshots, _ = _read(
            "scan",
            lambda: histories(
                store, assets, self.cfg, self.now, self.tables, live=True
            ),
            ({}, {}),
            errors,
        )
        tasks = (
            _read("tasks", lambda: _last_tasks(store, keys), {}, errors)
            if {"scan_snapshot", "scan_task"} <= self.tables
            else {}
        )
        cache = (
            _read(
                "cve",
                lambda: store.query_one("SELECT 1 FROM cve_cache LIMIT 1"),
                None,
                errors,
            )
            if "cve_cache" in self.tables
            else None
        )
        if not hasattr(self, "_incident_links"):
            self._incident_links = {}
            if "case_link" in self.tables:
                links = _read(
                    "incidents",
                    lambda: store.query("""
                    SELECT DISTINCT c.case_id, c.status, json_extract(l.evidence_snapshot,'$.host_id') AS host
                    FROM case_link l JOIN case_ c ON c.case_id=l.case_id
                    WHERE l.status='confirmed' AND l.ref_type='alert' ORDER BY c.case_id
                """),
                    [],
                    self.errors,
                )
                for link in links:
                    owner = self.identity.resolve(link.pop("host"))
                    if owner:
                        self._incident_links.setdefault(owner, {})[link["case_id"]] = (
                            link
                        )
        if "incidents" in self.errors and "incidents" not in errors:
            errors.append("incidents")
        latest_frames = {}
        marks = ",".join("?" for _ in keys)
        if not detail and "posture_snapshot" in self.tables:
            frames = _read(
                "posture_snapshot",
                lambda: store.query(
                    f"""
                SELECT asset_id,ts,snapshot_id,json_extract(delta_json,'$.state') AS state
                FROM posture_snapshot WHERE rowid IN (
                    SELECT max(rowid) FROM posture_snapshot WHERE asset_id IN ({marks}) GROUP BY asset_id
                )
            """,
                    keys,
                ),
                [],
                errors,
            )
            latest_frames = {f["asset_id"]: f for f in frames}
        latest_reviews = {}
        if "review_record" in self.tables:
            rows = _read(
                "reviews",
                lambda: store.query(
                    f"""
                SELECT subject_id, outcome, next_due, ts FROM review_record WHERE rowid IN (
                    SELECT max(rowid) FROM review_record WHERE subject_type='asset'
                    AND subject_id IN ({marks}) GROUP BY subject_id)
            """,
                    keys,
                ),
                [],
                errors,
            )
            latest_reviews = {r["subject_id"]: r for r in rows}
        results = []
        for key, asset in assets.items():
            row_errors = list(errors)
            identity = self.identity.describe(key)
            latest = (snapshots.get(key) or [{}])[0]
            task = tasks.get(key, {})
            last = as_utc(task.get("last_success"))
            scan = {
                k: latest.get(k)
                for k in ("snapshot_id", "ts", "task_status", "domains")
            }
            scan["state"] = latest.get("state", "not_covered")
            last_ns, now_ns = time_ns(last), time_ns(self.ts)
            scan["last_success"] = (
                last
                if last_ns is not None and now_ns is not None and last_ns <= now_ns
                else None
            )
            ratio = latest.get("coverage", 0)
            completion = latest.get("task_completion_rate", 0)
            scan["task_completion_rate"] = completion
            reasons = []
            if not cache and "D3" in (scan["domains"] or {}):
                reasons.append("cve_unavailable")
                if scan["domains"]["D3"] == "done":
                    # 当前缺失知识库，不把历史 D3 覆盖当成实时证明。
                    scan["state"] = "partial"
                    ratio = 0
            if latest and latest["freshness"] != "fresh":
                scan["state"], ratio = latest["freshness"], 0
            unmatched = task.get("unmatched_at")
            snapshot_ns = time_ns(scan["ts"])
            unmatched_ns = time_ns(unmatched)
            if unmatched and (
                snapshot_ns is None
                or unmatched_ns is None
                or unmatched_ns >= snapshot_ns
            ):
                scan["state"], ratio = "unknown", 0
                reasons.append("task_without_snapshot")
            if "scan" in errors or "tasks" in errors:
                scan["state"], ratio = "source_error", 0
            if asset["enabled"] != 1:
                scan["state"], ratio = "disabled", 0
            if identity["state"] != "resolved":
                reasons.append("identity_unresolved")
                if scan["state"] == "covered":
                    scan["state"] = "unknown"
                ratio = 0
            if scan["state"] != "covered":
                reasons.append("scan_" + scan["state"])
            risk = risks.get(key, {})
            buckets = risk.get("by_severity", {})
            highest = min(buckets, key=LEVELS.index, default="unknown")
            count = sum(buckets.values())
            finding_state = (
                "available"
                if risk
                else ("source_error" if "findings" in errors else "not_covered")
            )
            if not risk:
                reasons.append("findings_unavailable")
            if risk.get("historical"):
                reasons.append("historical_findings")
            if buckets.get("unknown"):
                reasons.append("severity_unknown")
            fim, events = _read(
                "fim",
                lambda asset=asset: adapters.file_integrity(
                    store, asset, self.identity, self.cfg, self.now
                ),
                ({"state": "source_error"}, []),
                row_errors,
            )
            if harden["state"] == "source_error":
                row_errors.append("hardening")
            overall = "unknown" if reasons or row_errors else highest
            if events and overall not in ("critical", "high"):
                overall = "unknown"
            delta = dict(latest.get("delta", {"state": "unknown"}))
            if reasons and delta["state"] in ("comparable", "partial"):
                delta["state"] = "partial"
                delta["unverified"] += delta["fixed"]
                delta["fixed"] = 0
            sources = dict(
                identity=identity,
                scan=scan,
                findings={
                    "state": finding_state,
                    "historical": risk.get("historical", 0),
                },
                configuration={
                    "state": "recorded" if risk.get("config") else "not_covered",
                    "open": risk.get("config", 0),
                },
                fim=fim,
                hardening=adapters.for_asset(harden, self.identity, key),
                incidents={
                    "state": "recorded",
                    "items": list(self._incident_links[key].values()),
                }
                if key in self._incident_links
                else {
                    "state": "source_error"
                    if "incidents" in self.errors
                    else "not_covered"
                },
                reviews={"state": "recorded", **latest_reviews[key]}
                if key in latest_reviews
                else {
                    "state": "source_error" if "reviews" in errors else "not_covered"
                },
            )
            result = dict(
                asset=asset,
                last_posture_snapshot=latest_frames.get(key),
                overall=overall,
                highest_known=highest,
                open_count=count,
                by_severity=dict(buckets),
                coverage=ratio,
                task_completion_rate=completion,
                confidence="low" if reasons or row_errors or not count else "medium",
                pending_count=count + len(events),
                sources=sources,
                delta=delta,
                last_success=scan["last_success"],
                uncertainty={"reasons": reasons, "source_errors": row_errors},
            )
            if detail:
                result["_events"] = events
                result.pop("last_posture_snapshot", None)
            results.append(result)
        return results

    def list(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        q: str = "",
        enabled: str = "",
        criticality: str = "",
        status: str = "",
        severity: str = "",
        coverage: str = "",
        pending: str = "",
    ) -> dict:
        """先过滤台账再按页批量聚合。仅跨源过滤时才按批遍历其余资产。"""

        def accepts(asset: dict) -> bool:
            return (
                (not enabled or str(asset["enabled"]) == enabled)
                and (not criticality or str(asset["criticality"]) == criticality)
                and (
                    not q
                    or any(
                        q.casefold() in str(asset[k] or "").casefold()
                        for k in ("asset_id", "hostname", "ip", "role")
                    )
                )
            )

        def matches(row: dict) -> bool:
            return (
                (not status or row["overall"] == status)
                and (not severity or row["highest_known"] == severity)
                and (not coverage or row["sources"]["scan"]["state"] == coverage)
                and (not pending or bool(row["pending_count"]) == (pending == "yes"))
            )

        ids = [k for k, a in self.assets.items() if accepts(a)]
        total = len(ids)
        filtering = bool(status or severity or coverage or pending)
        if not filtering:
            ids = ids[offset : offset + limit]
        harden = adapters.hardening(self.cfg) if ids else {}
        items = []
        matched = 0
        for start in range(0, len(ids), 200):
            rows = self._batch(
                {k: self.assets[k] for k in ids[start : start + 200]}, harden
            )
            for row in rows:
                if matches(row):
                    if not filtering or offset <= matched < offset + limit:
                        items.append(row)
                    matched += 1
        if filtering:
            total = matched
        state = (
            "source_error"
            if self.errors
            else "available"
            if "asset" in self.tables
            else "not_covered"
        )
        return dict(
            ts=self.ts,
            items=items,
            total=total,
            count=len(items),
            limit=limit,
            offset=offset,
            inventory_state=state,
            fresh_days=FRESH_DAYS,
        )

    def detail(self, key: str, *, limit: int = 20, offset: int = 0) -> dict | None:
        """按风险排序并分页。FIM 只列已有的偏差记录。"""
        if key not in self.assets:
            return None
        (row,) = self._batch(
            {key: self.assets[key]}, adapters.hardening(self.cfg), detail=True
        )
        events = row.pop("_events")
        errors = row["uncertainty"]["source_errors"]
        count = row["open_count"]

        def pending(archive: bool) -> list[dict]:
            return findings.pending(
                self.store, key, min(limit, max(0, count - offset)), offset, archive
            )

        todos = (
            _read("advice", lambda: pending(True), None, errors)
            if "vuln_record" in self.tables
            else None
        )
        if todos is None:
            todos = _read("todos", lambda: pending(False), [], errors)
        for item in todos:
            item["freshness"] = freshness(item["ts"], self.now)
        begin = max(0, offset - count)
        todos += events[begin : begin + max(0, limit - max(0, count - offset))]
        return dict(
            **row,
            ts=self.ts,
            limit=limit,
            offset=offset,
            todos=todos,
            fresh_days=FRESH_DAYS,
            capabilities={"posture": "read_only", "governance": "manual"},
        )

    def history(self, key: str, *, limit: int = 20, offset: int = 0) -> dict | None:
        """仅返回能归属该资产的历史扫描快照。"""
        if key not in self.assets:
            return None
        errors = []
        grouped, totals = _read(
            "scan",
            lambda: histories(
                self.store,
                {key: self.assets[key]},
                self.cfg,
                self.now,
                self.tables,
                limit,
                offset,
            ),
            ({}, {}),
            errors,
        )
        items = grouped.get(key, [])
        state = "source_error" if errors else "available" if totals else "not_covered"
        return dict(
            ts=self.ts,
            items=items,
            count=len(items),
            total=totals.get(key, 0),
            limit=limit,
            offset=offset,
            source="scan",
            state=state,
        )
