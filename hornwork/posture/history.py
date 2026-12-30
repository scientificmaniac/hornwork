"""单资产扫描记录的历史覆盖与差异。整批 scan_diff_stat 不能作为任一资产的计数。"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime

from ..scan import coverage
from ..store import Store
from .common import ISSUE_TYPES, LEVELS, OPEN_STATES, as_utc, freshness, level, objects

_BAD = {"failed", "error", "timeout", "partial", "aborted", "dry_run", "running", "queued"}


def _failed(data: dict) -> bool:
    """兼容任务级状态与整批快照的计数字典。"""

    def broken(item: object) -> bool:
        if isinstance(item, str):
            return item in _BAD
        if not isinstance(item, dict):
            return True
        return str(item.get("status")) in _BAD or any(item.get(k) for k in _BAD)

    if broken(data) or data.get("ok") is False or data.get("error"):
        return True
    for field in ("engines", "engine_status"):
        source = data.get(field, {})
        if not isinstance(source, dict) or any(broken(v) for v in source.values()):
            return True
    tasks = data.get("tasks", {})
    return not isinstance(tasks, dict) or broken(tasks.get("by_status", {}))


def _frame(row: dict, asset: dict, cfg: dict, now: datetime) -> dict:
    checkpoint, stats = objects(row["checkpoint"]), objects(row["stats_json"])
    domains = objects(checkpoint.get("domains"))
    codes = coverage.domains_for(asset["role"], coverage._role_domains(cfg))
    weights = coverage._weights(cfg)
    denominator = sum(weights[k] for k in codes)
    values = {}
    for code in codes:
        status = objects(domains.get(code)).get("status")
        values[code] = status if status in ("done", "partial", "error", "skipped") else "missing"
    numerator = sum(weights[k] * {"done": 1, "partial": 0.5}.get(v, 0) for k, v in values.items())
    fraction = (
        round(numerator / denominator, 4) if denominator and math.isfinite(denominator) else 0
    )
    dry = any(
        objects(v).get("status") == "dry_run" for v in objects(checkpoint.get("engines")).values()
    )
    invalid = (
        row["tasks"] != 1
        or not checkpoint
        or dry
        or not as_utc(row["ts"])
        or (row["stats_json"] not in (None, "", "{}") and not stats)
        or checkpoint.get("task_id") not in (None, row["task_id"])
        or checkpoint.get("asset_id") not in (None, asset["asset_id"])
        or (
            checkpoint.get("done_assets")
            and asset["asset_id"]
            not in (
                checkpoint["done_assets"] if isinstance(checkpoint["done_assets"], list) else []
            )
        )
    )
    if invalid or row["task_status"] not in ("done", "partial"):
        state = "failed" if row["task_status"] in ("failed", "aborted") else "unknown"
        completion = 0
    else:
        completion = fraction
    if invalid or row["task_status"] not in ("done", "partial"):
        trusted = 0
    elif _failed(checkpoint) or _failed(stats) or row["has_error"] or row["task_status"] != "done":
        state = "partial"
        # 任务声明的完成情况单独保留；失败影响范围不明时，任何已填满的域都不能作为可信证据覆盖。
        trusted = 0
    else:
        state = (
            "covered" if fraction == 1 and all(v == "done" for v in values.values()) else "partial"
        )
        trusted = fraction
    when = freshness(row["ts"], now)
    if row["finished_at"] and freshness(row["finished_at"], now) != "fresh":
        when = freshness(row["finished_at"], now)
    return dict(
        snapshot_id=row["snapshot_id"],
        ts=as_utc(row["ts"]),
        state=state,
        freshness=when,
        coverage=trusted,
        task_completion_rate=completion,
        task_status=row["task_status"],
        domains=values,
        profile=row["profile"],
        plan_id=row["plan_id"],
        highest="unknown",
        open_count=0,
        _missing=bool(objects(checkpoint.get("lifecycle")).get("missing")),
    )


def difference(current: dict, previous: dict | None) -> dict:
    """比较同资产冻结项。覆盖下降、不完整或原问题仍开放时不确认修复。"""
    if previous is None:
        return {"state": "baseline"}
    complete = (
        current["state"] == previous["state"] == "covered"
        and current["domains"] == previous["domains"]
        and current["profile"] == previous["profile"]
        and current["plan_id"] == previous["plan_id"]
    )
    old, new = previous["_issues"], current["_issues"]
    counts = dict(new=0, fixed=0, persisting=0, regressed=0, unverified=0)
    for key, item in new.items():
        if item["status"] not in OPEN_STATES:
            continue
        before = old.get(key, {}).get("status")
        if item["status"] == "reopened" or before == "fixed":
            counts["regressed"] += 1
        elif before in OPEN_STATES:
            counts["persisting"] += 1
        else:
            counts["new"] += 1
    for key, item in old.items():
        if item["status"] not in OPEN_STATES:
            continue
        status = new.get(key, {}).get("status")
        if status in OPEN_STATES or status == "false_positive":
            continue
        if (
            complete
            and not item["still_open"]
            and (status == "fixed" or (status is None and not current["_missing"]))
        ):
            counts["fixed"] += 1
        else:
            counts["unverified"] += 1
    return {
        "state": "comparable" if complete and not counts["unverified"] else "partial",
        "previous_id": previous["snapshot_id"],
        "previous_highest": previous["highest"],
        "highest": current["highest"],
        "coverage_change": round(current["coverage"] - previous["coverage"], 4),
        **counts,
    }


def _snapshot_rows(
    store: Store, assets: dict, tables: set[str], limit: int, offset: int
) -> list[dict]:
    # 先按资产和快照去重、排名，再读选中页的 checkpoint。无发现的成功任务仍然有历史。
    marks = ",".join("?" for _ in assets)
    sources, args = [], []
    if "scan_task" in tables:
        sources.append(f"""
            SELECT t.asset_id, t.snapshot_id, max(t.rowid) AS task_row, count(*) AS tasks
            FROM scan_task t WHERE t.asset_id IN ({marks}) AND t.snapshot_id IS NOT NULL
            GROUP BY t.asset_id, t.snapshot_id
        """)
        args.extend(assets)
    if "scan_snapshot_item" in tables:
        sources.append(f"""
            SELECT DISTINCT asset_id, snapshot_id, NULL, 0
            FROM scan_snapshot_item WHERE asset_id IN ({marks})
        """)
        args.extend(assets)
    if not sources or "scan_snapshot" not in tables:
        return []
    join = "LEFT JOIN scan_task t ON t.rowid=r.task_row" if "scan_task" in tables else ""
    fields = (
        """t.task_id, t.status AS task_status, t.profile, t.finished_at,
                CASE WHEN length(t.checkpoint)<=262144 THEN t.checkpoint END AS checkpoint,
                coalesce(t.error,'') != '' AS has_error"""
        if join
        else """
                NULL AS task_id, NULL AS task_status, NULL AS profile, NULL AS finished_at,
                NULL AS checkpoint, 0 AS has_error"""
    )
    return store.query(
        f"""
        WITH members(asset_id,snapshot_id,task_row,tasks) AS ({" UNION ALL ".join(sources)}),
        ranked AS (
            SELECT m.asset_id, m.snapshot_id, max(m.task_row) AS task_row, max(m.tasks) AS tasks,
                   row_number() OVER (PARTITION BY m.asset_id ORDER BY
                                      (hw_time_ns(s.ts) IS NULL) ASC, hw_time_ns(s.ts) DESC, s.ts DESC,
                                      m.snapshot_id DESC) AS pos,
                   count(*) OVER (PARTITION BY m.asset_id) AS total
            FROM members m JOIN scan_snapshot s ON s.snapshot_id=m.snapshot_id
            GROUP BY m.asset_id, m.snapshot_id
        )
        SELECT r.*, s.ts, s.plan_id,
               CASE WHEN length(s.stats_json)>262144 THEN 'invalid' ELSE s.stats_json END AS stats_json,
               {fields}
        FROM ranked r JOIN scan_snapshot s ON s.snapshot_id=r.snapshot_id {join}
        WHERE pos>? AND pos<=? ORDER BY pos
    """,
        (*args, offset, offset + limit + 1),
    )


def _items(store: Store, frames: dict, tables: set[str], *, live: bool) -> None:
    if not frames or "scan_snapshot_item" not in tables:
        return
    # 两列一组，列表最多 200 台 × 2 期；历史最多 201 期。兼容 SQLite 999 参数限制。
    marks = ",".join("(?,?)" for _ in frames)
    args = [value for pair in frames for value in pair]
    join = """LEFT JOIN scan_finding f ON f.asset_id=i.asset_id AND f.finding_key=i.finding_key"""
    # 历史比较只使用冻结项；当前页额外检查生命周期，防止把一次漏报当作已修复。
    have_finding = live and "scan_finding" in tables
    rows = store.query(
        f"""
        WITH selected(asset_id,snapshot_id) AS (VALUES {marks})
        SELECT i.asset_id, i.snapshot_id, i.finding_key, i.kind, i.status, i.severity, i.cvss,
               {"f.status" if have_finding else "NULL"} AS current_status
        FROM selected p JOIN scan_snapshot_item i
          ON i.asset_id=p.asset_id AND i.snapshot_id=p.snapshot_id
        {join if have_finding else ""}
        WHERE i.kind NOT IN ('port','component') OR i.kind IS NULL
    """,
        args,
    )
    for row in rows:
        frame = frames[row["asset_id"], row["snapshot_id"]]
        if row["kind"] not in ISSUE_TYPES or row["status"] not in (
            *OPEN_STATES,
            "fixed",
            "false_positive",
        ):
            frame["state"] = "partial"
            # 无法解释的冻结项说明证据集不完整，不能继续声称完整覆盖。
            frame["coverage"] = 0
            continue
        frame["_issues"][row["finding_key"]] = {
            "status": row["status"],
            "still_open": live and row["current_status"] != "fixed",
        }
        if row["status"] in OPEN_STATES:
            frame["open_count"] += 1
            frame["highest"] = min(
                frame["highest"], level(row["severity"], row["cvss"]), key=LEVELS.index
            )


def histories(
    store: Store,
    assets: dict,
    cfg: dict,
    now: datetime,
    tables: set[str],
    limit: int = 1,
    offset: int = 0,
    *,
    live: bool = False,
) -> tuple[dict, dict]:
    """批量加载一页及上一期，无跨资产统计，历史页偏移越界仍返回总数。"""
    if not assets:
        return {}, {}
    rows = _snapshot_rows(store, assets, tables, limit, offset)
    totals = {row["asset_id"]: row["total"] for row in rows}
    if offset and not rows:
        totals = {
            row["asset_id"]: row["total"] for row in _snapshot_rows(store, assets, tables, 1, 0)
        }
    grouped, frames = defaultdict(list), {}
    for row in rows:
        key = row["asset_id"]
        frame = _frame(row, assets[key], cfg, now)
        frame["_issues"] = {}
        if "scan_snapshot_item" not in tables:
            # 缺少冻结项表时无法核实问题集是否完整，任务完成率保留，但可信证据覆盖归零。
            frame["coverage"] = 0
            if frame["state"] == "covered":
                frame["state"] = "partial"
        frames[key, frame["snapshot_id"]] = frame
        grouped[key].append(frame)
    _items(store, frames, tables, live=live)
    for seq in grouped.values():
        for i, frame in enumerate(seq[:limit]):
            frame["delta"] = difference(frame, seq[i + 1] if i + 1 < len(seq) else None)
            frame.pop("_issues")
            frame.pop("_missing")
        del seq[limit:]
    return dict(grouped), totals
