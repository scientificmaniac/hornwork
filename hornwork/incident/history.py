"""已确认的工单证据、决定及多来源时间线。只读最小摘要，不解析全部告警载荷。"""

from __future__ import annotations

import json

from ..store import Store

# 只按人工已核实的告警摘要取事件，原始记录缺失后不冒充仍可用。
# 归档时未成功核实的事件也不能因为后来出现同 ID 记录而自行变成证据。
_LINKS = """
    SELECT l.case_id, l.link_id, l.ref_id AS alert_id, l.created_at, l.created_by,
           l.role, l.candidate_basis, l.reason, l.evidence_snapshot AS facts,
           a.alert_id IS NOT NULL AS alert_available, e.event_id AS available_event,
           e.ts AS event_ts, e.event_type, e.source_layer, e.host_id AS event_host,
           json_extract(l.evidence_snapshot,'$.ts') AS alert_ts,
           json_extract(l.evidence_snapshot,'$.host_id') AS host_id
    FROM case_link l LEFT JOIN alert a ON l.ref_id=a.alert_id
    LEFT JOIN event e ON e.event_id=json_extract(l.evidence_snapshot,'$.event_id')
                     AND json_extract(l.evidence_snapshot,'$.evidence_state')='available'
    WHERE l.status='confirmed' AND l.ref_type='alert' AND {condition}
"""


def summaries(store: Store, ids: list[str]) -> dict:
    """按本页全部工单批量聚合，多个告警精确指向同一事件时事件只计一次。"""
    if not ids:
        return {}
    marks = ",".join("?" for _ in ids)
    links = _LINKS.format(condition=f"l.case_id IN ({marks})")
    rows = store.query(
        f"""
        SELECT case_id, count(*) AS alert_count, count(DISTINCT available_event) AS event_count,
               json_group_array(DISTINCT host_id) FILTER (WHERE host_id IS NOT NULL) AS hosts,
               sum(available_event IS NULL) AS missing_events, sum(NOT alert_available) AS missing_alerts,
               sum(host_id IS NULL) AS unknown_hosts, hw_max_ts(alert_ts) AS latest_alert,
               hw_max_ts(event_ts) AS latest_event
        FROM ({links}) GROUP BY case_id
    """,
        ids,
    )
    for row in rows:
        row["hosts"] = sorted(json.loads(row["hosts"]))
    return {r["case_id"]: r for r in rows}


def evidence(store: Store, case_id: str, limit: int, offset: int) -> list[dict]:
    """分页返回已确认警报及仍可查的原始事件元数据。"""
    sql = _LINKS.format(condition="l.case_id=?")
    rows = store.query(
        sql + " ORDER BY l.is_primary DESC,(hw_time_ns(l.created_at) IS NULL) ASC,"
        "hw_time_ns(l.created_at) DESC,l.created_at DESC,l.rowid DESC LIMIT ? OFFSET ?",
        (case_id, limit, offset),
    )
    items = []
    for row in rows:
        facts = json.loads(row["facts"])
        event = None
        if row["available_event"]:
            event = dict(
                event_id=row["available_event"],
                ts=row["event_ts"],
                event_type=row["event_type"],
                source_layer=row["source_layer"],
                host_id=row["event_host"],
            )
        elif facts["event_id"]:
            facts["evidence_state"] = "missing"
        items.append(
            dict(
                **facts,
                alert_id=row["alert_id"],
                rule_name=None,
                link_id=row["link_id"],
                event=event,
                status="confirmed",
                link_confidence="high",
                basis="manual",
                role=row["role"],
                candidate_basis=row["candidate_basis"],
                reason=row["reason"],
                actor=row["created_by"],
                confirmed_at=row["created_at"],
                alert_available=bool(row["alert_available"]),
            )
        )
    return items


def rejected(store: Store, case_id: str, limit: int, offset: int) -> tuple[list[dict], int]:
    """拒绝的决定可追溯、可撤销，不再列为候选。"""
    where = "FROM case_link WHERE case_id=? AND status='rejected'"
    total = store.query_one(f"SELECT count(*) AS n {where}", (case_id,))["n"]
    rows = store.query(
        f"""SELECT link_id,ref_id AS alert_id,created_by AS actor,created_at AS ts,
              reason,candidate_basis {where}
              ORDER BY (hw_time_ns(created_at) IS NULL) ASC, hw_time_ns(created_at) DESC,
                       created_at DESC,rowid DESC LIMIT ? OFFSET ?""",
        (case_id, limit, offset),
    )
    return rows, total


_BASE = """
    SELECT created_at AS ts, 'created' AS kind, case_id AS ref_id, '工单创建' AS summary,
           NULL AS mode, NULL AS result, 0 AS seq, NULL AS actor, NULL AS payload
    FROM case_ WHERE case_id=?1
    UNION ALL
    SELECT closed_at, 'closed', case_id, '工单关闭', NULL, NULL, 1, NULL, NULL
    FROM case_ c WHERE case_id=?1 AND closed_at IS NOT NULL {closure}
    UNION ALL
    SELECT ts, 'action', action_id, action, mode,
           CASE WHEN result IN ('applied','observed','planned','error','failed','ok','success')
                THEN result ELSE 'unknown' END, seq, NULL, NULL
    FROM action_audit WHERE case_id=?1
"""
_CLOSURE = """AND NOT EXISTS (
    SELECT 1 FROM case_timeline t WHERE t.case_id=c.case_id AND t.kind='status_change'
      AND t.ts=c.closed_at AND json_extract(t.payload,'$.changes.status[1]')='closed')"""
_EXTRA = """
    UNION ALL
    SELECT ts,kind,ref_id,summary,NULL,NULL,id,actor,payload
    FROM case_timeline WHERE case_id=?1
    UNION ALL
    SELECT ts,'review',review_id,summary,NULL,NULL,rowid,actor,json_object('outcome',outcome)
    FROM review_record WHERE subject_type='incident' AND subject_id=?1
    UNION ALL
    SELECT alert_ts,'alert',alert_id,CASE WHEN alert_available THEN '已确认告警'
        ELSE '告警不可用，仅保留关联摘要' END,NULL,NULL,0,NULL,NULL FROM confirmed
    UNION ALL
    SELECT DISTINCT event_ts,'event',available_event,event_type,NULL,NULL,0,NULL,NULL
    FROM confirmed WHERE available_event IS NOT NULL
"""


def timeline(
    store: Store, case_id: str, limit: int, offset: int, order: str, migrated: bool
) -> tuple[list[dict], int]:
    """稳定排序并分页，多次关闭重开保留历史，不重复展示已有变更记录的关闭时间。"""
    direction = "DESC" if order == "desc" else "ASC"
    sql = _BASE.format(closure=_CLOSURE if migrated else "")
    if migrated:
        links = _LINKS.format(condition="l.case_id=?1")
        sql = f"WITH confirmed AS ({links}) " + sql + _EXTRA
    # 同一 ?1 占一个 SQLite 参数位置。越界空页也要返回实际总数。
    rows = store.query(
        f"""
        SELECT *,count(*) OVER () AS total FROM ({sql})
        ORDER BY (hw_time_ns(ts) IS NULL) ASC, hw_time_ns(ts) {direction}, ts {direction}, kind {direction},
                 seq {direction}, ref_id {direction} LIMIT ? OFFSET ?
    """,
        (case_id, limit, offset),
    )
    if not rows:
        return [], store.query_one(f"SELECT count(*) AS n FROM ({sql})", (case_id,))["n"]
    total = rows[0]["total"]
    for row in rows:
        row.pop("total")
        row["payload"] = json.loads(row["payload"]) if row["payload"] else {}
    return rows, total
