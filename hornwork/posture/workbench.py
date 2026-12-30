"""按当前台账与最新复查生成待办，不建立第二套工单状态。"""

from __future__ import annotations

from .. import schema
from ..incident.store import MIGRATION
from .findings import _OPEN
from .service import PostureService


def queue(store, cfg, kind, limit, offset):
    svc = PostureService(store, cfg)
    now = schema.utc_now()
    migrated = MIGRATION.available(store)
    covered = "scan_finding" in svc.tables and "asset" in svc.tables and not svc.errors
    sources = [
        """SELECT 'incident' AS subject_type, case_id AS subject_id, title AS label,
        'cases' AS kind,severity AS priority,created_at AS ts, status AS detail
        FROM case_ WHERE status IN ('open','investigating','contained')"""
    ]
    if migrated:
        sources.append("""SELECT subject_type,subject_id,subject_id,
            CASE WHEN hw_time_ns(next_due)<=hw_time_ns(:now) THEN 'overdue' ELSE 'scheduled' END,
            NULL,next_due,outcome FROM review_record WHERE rowid IN (
            SELECT max(rowid) FROM review_record GROUP BY subject_type,subject_id
            ) AND next_due IS NOT NULL""")
    if covered:
        sources.append(f"""SELECT 'asset',a.asset_id,coalesce(nullif(a.hostname,''),a.ip,a.asset_id),
            'assets',NULL,hw_max_ts(f.last_seen),count(*) FROM asset a JOIN scan_finding f
            ON a.asset_id=f.asset_id WHERE {_OPEN} GROUP BY a.asset_id""")
    sql = "WITH queue AS (" + " UNION ALL ".join(sources) + ") "
    counts = {
        r["kind"]: r["n"]
        for r in store.query(
            sql + "SELECT kind,count(*) n FROM queue GROUP BY kind",
            (now,) if migrated else (),
        )
    }
    # Store.query 使用位置参数，复用相同来源与过滤条件。
    items = store.query(
        sql
        + """SELECT * FROM queue WHERE kind=?
        ORDER BY CASE priority WHEN 'P1' THEN 0 WHEN 'P2' THEN 1 ELSE 2 END,
            CASE WHEN kind='assets' THEN detail END DESC,hw_time_ns(ts),subject_type,subject_id
        LIMIT ? OFFSET ?""",
        ((now,) if migrated else ()) + (kind, limit, offset),
    )
    for item in items:
        if item["subject_type"] == "asset":
            asset = svc.assets.get(item["subject_id"])
            item["missing"] = not asset
            if asset:
                item["label"] = asset["hostname"] or asset["ip"] or item["subject_id"]
                item["identity"] = svc.identity.describe(item["subject_id"])["state"]
    return dict(
        ts=now,
        items=items,
        counts=counts,
        total=counts.get(kind, 0),
        asset_source="available"
        if covered
        else "source_error"
        if svc.errors
        else "not_covered",
        reviews_available=migrated,
    )
