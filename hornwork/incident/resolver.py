"""分开处理工单候选和告警引用的原始事件，仅提取展示所需字段。"""

from __future__ import annotations

import json
from typing import Any

from ..store import Store
from ..timeutil import time_ns

# 同键索引与时间索引分别查找，避免 OR/整表反序列化。旧自动标题的规则名
# 在方括号内，纯规则名也可匹配。任意子串、空键、方向 IP 不构成依据。
# 同一告警优先保留去重键依据。时间窗仅供推测，不证明发生了自动归并。
_DEDUP = """
    SELECT a.alert_id, a.ts, 'dedup_key' AS basis FROM {source} alert a
    WHERE trim(c.dedup_key) <> '' AND a.dedup_key = c.dedup_key
"""
_WINDOW = """
    SELECT rowid FROM alert
    WHERE hw_time_ns(ts) BETWEEN hw_time_ns(c.created_at) - 300000000000
                              AND hw_time_ns(c.created_at) + 300000000000
    ORDER BY hw_time_ns(ts) DESC, ts DESC, rowid DESC
"""
WINDOW_LIMITED = f"EXISTS ({_WINDOW} LIMIT 1 OFFSET 200)"
_TITLE = """
    SELECT a.alert_id, a.ts, 'legacy_rule_title_window' AS basis FROM {source} alert a
    WHERE a.rowid IN ({window} LIMIT 200)
      AND (trim(coalesce(c.dedup_key, '')) = '' OR a.dedup_key IS NOT c.dedup_key)
      AND CASE WHEN length(cast(a.payload AS blob)) <= 1048576 AND json_valid(a.payload)
               THEN json_type(a.payload, '$.rule.name') = 'text'
                AND trim(json_extract(a.payload, '$.rule.name')) <> ''
                AND json_extract(a.payload, '$.rule.name') =
                    CASE WHEN substr(c.title, 1, 1) = '[' AND instr(c.title, ']') > 1
                         THEN substr(c.title, 2, instr(c.title, ']') - 2)
                         ELSE c.title END
          END
"""


def candidate_sql(*, correlated: bool = True, decisions: bool = False) -> str:
    """列表子查询引用外层工单，详情通过单工单 CTE 提供同一组列。"""
    source = "" if correlated else "c CROSS JOIN"
    exclude = (
        """
       AND NOT EXISTS (SELECT 1 FROM case_link l
                       WHERE l.case_id=c.case_id AND l.ref_type='alert'
                         AND l.ref_id=a.alert_id AND l.revoked_at IS NULL)
    """
        if decisions
        else ""
    )
    return (_DEDUP + exclude + " UNION ALL " + _TITLE + exclude).format(
        source=source, window=_WINDOW
    )


ALERT_FIELDS = """
    a.alert_id, a.ts, a.rule_id, a.rule_version, a.engine, a.level, a.confidence,
    CASE WHEN length(cast(a.payload AS blob)) <= 1048576 THEN a.payload END AS payload
"""


def _identifier(value: Any) -> str | None:
    if (
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value.strip() == value
        and value.isprintable()
    ):
        return value
    return None


def _host_id(value: Any) -> str | None:
    """旧来源的占位符不能作为已确认主机。"""
    host = _identifier(value)
    if not host or host.casefold() in ("unknown", "-", "localhost"):
        return None
    return host


def _metadata(row: dict) -> None:
    raw = row.pop("payload", None)
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError, RecursionError, UnicodeError):
        payload = None
    if not isinstance(payload, dict):
        row.update(evidence_state="invalid_payload", event_id=None, host_id=None, rule_name=None)
        return
    rule = payload.get("rule")
    name = rule.get("name") if isinstance(rule, dict) else None
    hosts = {
        host_id
        for part in ("host", "entity")
        if isinstance((source := payload.get(part)), dict)
        if (host_id := _host_id(source.get("host_id")))
    }
    event_id = _identifier(payload.get("event_id"))
    row.update(
        rule_name=name[:256] if isinstance(name, str) and name.isprintable() else None,
        event_id=event_id,
        host_id=next(iter(hosts)) if len(hosts) == 1 else None,
        host_conflict=len(hosts) > 1,
        evidence_state="missing" if event_id else "no_event_id",
    )


def resolve_events(store: Store, rows: list[dict]) -> list[dict]:
    """批量解析一页告警。精确引用仅描述 alert → event，绝不升级工单关联。"""
    for row in rows:
        _metadata(row)
    ids = {r["event_id"] for r in rows if r["event_id"]}
    events = {}
    if ids:
        fields = "event_id, ts, event_type, source_layer, host_id"
        marks = ",".join("?" for _ in ids)
        events = {
            e["event_id"]: e
            for e in store.query(f"SELECT {fields} FROM event WHERE event_id IN ({marks})", ids)
        }
    for row in rows:
        event = events.get(row["event_id"])
        row["event"] = event
        if event:
            row["evidence_state"] = "available"
            host = _host_id(event["host_id"])
            if row["host_id"] and host and row["host_id"] != host:
                row["host_conflict"] = True
                row["host_id"] = None
            elif not row.get("host_conflict"):
                row["host_id"] = row["host_id"] or host
    return rows


def candidates(
    store: Store, case: dict, limit: int, offset: int, *, decisions: bool = False
) -> list[dict]:
    """仅载入当前页载荷，保留多条同名、不同主机的候选，标记关闭后可能复发。"""
    rows = store.query(
        f"""
        WITH c AS (SELECT * FROM case_ WHERE case_id=?),
        hits AS (
            SELECT * FROM ({candidate_sql(correlated=False, decisions=decisions)})
            ORDER BY (hw_time_ns(ts) IS NULL) ASC, hw_time_ns(ts) DESC, ts DESC, alert_id DESC
            LIMIT ? OFFSET ?
        )
        SELECT {ALERT_FIELDS}, h.basis
        FROM hits h JOIN alert a ON a.alert_id = h.alert_id
        ORDER BY (hw_time_ns(h.ts) IS NULL) ASC, hw_time_ns(h.ts) DESC, h.ts DESC, h.alert_id DESC
    """,
        (case["case_id"], limit, offset),
    )
    for row in rows:
        row.update(
            status="tentative",
            link_confidence="medium" if row["basis"] == "dedup_key" else "low",
            possible_recurrence=bool(case["status"] == "closed" and _recurred(row["ts"], case["closed_at"])),
        )
    return resolve_events(store, rows)


def _recurred(alert_ts: Any, closed_at: Any) -> bool:
    """关闭后复发必须按实际时间比较；缺少关闭时间时保留旧口径，无效值不臆断。"""
    if not closed_at:
        return True
    alert_value, closed_value = time_ns(alert_ts), time_ns(closed_at)
    return alert_value is not None and closed_value is not None and alert_value > closed_value


def find_candidate(store: Store, case_id: str, alert_id: str) -> dict | None:
    """写入时重新计算同一候选条件，只加载所选告警。"""
    row = store.query_one(
        f"""
        WITH c AS (SELECT * FROM case_ WHERE case_id=?),
             hits AS ({candidate_sql(correlated=False)})
        SELECT {ALERT_FIELDS}, h.basis
        FROM hits h JOIN alert a ON a.alert_id=h.alert_id WHERE h.alert_id=?
    """,
        (case_id, alert_id),
    )
    return resolve_events(store, [row])[0] if row else None
