"""以工单为锚点的只读聚合。保留来源边界，不读取原始事件正文。"""

from __future__ import annotations

from .. import schema
from ..store import Store
from .resolver import WINDOW_LIMITED, candidate_sql, candidates

_CASE_FIELDS = "c.case_id, c.title, c.severity, c.status, c.verdict, c.created_at, c.closed_at"

# 工单仅保留创建/关闭时间，不能从当前状态倒推出调查、遏制时间。
# action_audit 的 target/actor/hash 可能含敏感信息，不交给只读页面。
_HISTORY = """
    SELECT created_at AS ts, 'created' AS kind, case_id AS ref_id,
           '工单创建' AS summary, NULL AS mode, NULL AS result, 0 AS seq
    FROM case_ WHERE case_id=?
    UNION ALL
    SELECT closed_at, 'closed', case_id, '工单关闭', NULL, NULL, 1
    FROM case_ WHERE case_id=? AND closed_at IS NOT NULL
    UNION ALL
    SELECT ts, 'action', action_id, action, mode,
           CASE WHEN result IN ('applied','observed','planned','error','failed','ok','success')
                THEN result ELSE 'unknown' END, seq
    FROM action_audit WHERE case_id=?
"""


def _summary(row: dict, last_action: str | None) -> dict:
    count = row["candidate_count"]
    times = [row["created_at"], row["closed_at"], last_action]
    row.update(
        latest_activity=max(filter(None, times), default=None),
        event_count=0,
        alert_count=0,
        hosts=[],
        uncertainty={
            "level": "partial" if count else "insufficient",
            "reasons": ["weak_link" if count else "legacy_unlinked"],
            "confirmed_links": 0,
            "tentative_links": count,
        },
    )
    if row["legacy_window_limited"]:
        row["uncertainty"]["reasons"].append("legacy_window_limited")
    return row


class IncidentService:
    """按需读取工单与记录，不初始化任何业务表。"""

    def __init__(self, store: Store):
        self.store = store

    def list(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        status: str = "",
        severity: str = "",
        q: str = "",
        since: str = "",
        until: str = "",
        pending: str = "",
    ) -> dict:
        """列表先筛选分页再聚合。详情载荷不会进入列表。"""
        conditions, args = [], []
        for clause, value in (
            ("c.status=?", status),
            ("c.severity=?", severity),
            ("c.created_at>=?", since),
            ("c.created_at<=?", until),
        ):
            if value:
                conditions.append(clause)
                args.append(value)
        if q:
            conditions.append("(instr(c.case_id, ?) OR instr(c.title, ?))")
            args.extend((q, q))
        if pending:
            conditions.append(("NOT " if pending == "no" else "") + f"EXISTS ({candidate_sql()})")
        where = " AND ".join(conditions) or "1"
        total = self.store.query_one(f"SELECT count(*) AS n FROM case_ c WHERE {where}", args)
        rows = self.store.query(
            f"""
            SELECT {_CASE_FIELDS}, {WINDOW_LIMITED} AS legacy_window_limited,
                   (SELECT count(*) FROM ({candidate_sql()})) AS candidate_count
            FROM (SELECT * FROM case_ c WHERE {where}
                  ORDER BY created_at DESC, case_id DESC LIMIT ? OFFSET ?) c
            ORDER BY c.created_at DESC, c.case_id DESC
        """,
            (*args, limit, offset),
        )
        last = {}
        if rows:
            ids = [r["case_id"] for r in rows]
            marks = ",".join("?" for _ in ids)
            last = {
                r["case_id"]: r["ts"]
                for r in self.store.query(
                    "SELECT case_id, max(ts) AS ts FROM action_audit "
                    f"WHERE case_id IN ({marks}) GROUP BY case_id",
                    ids,
                )
            }
        items = [_summary(r, last.get(r["case_id"])) for r in rows]
        return dict(
            ts=schema.utc_now(),
            items=items,
            count=len(items),
            total=total["n"],
            limit=limit,
            offset=offset,
        )

    def _timeline(self, case_id: str, limit: int, offset: int, order: str) -> list[dict]:
        direction = "DESC" if order == "desc" else "ASC"
        return self.store.query(
            f"""
            SELECT * FROM ({_HISTORY})
            ORDER BY julianday(ts) IS NULL, ts {direction}, kind {direction},
                     seq {direction}, ref_id {direction} LIMIT ? OFFSET ?
        """,
            (case_id, case_id, case_id, limit, offset),
        )

    def detail(
        self,
        case_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
        timeline_offset: int = 0,
        order: str = "asc",
    ) -> dict | None:
        """候选与时间线独立翻页。无工单返回 None，原始事件缺失仍返回告警摘要。"""
        row = self.store.query_one(
            f"""
            SELECT {_CASE_FIELDS}, {WINDOW_LIMITED} AS legacy_window_limited,
                   (SELECT count(*) FROM ({candidate_sql()})) AS candidate_count
            FROM case_ c WHERE c.case_id=?
        """,
            (case_id,),
        )
        if row is None:
            return None
        actions = self.store.query_one(
            "SELECT count(*) AS n, max(ts) AS ts FROM action_audit WHERE case_id=?", (case_id,)
        )
        incident = _summary(row, actions["ts"])
        timeline = self._timeline(case_id, limit, timeline_offset, order)
        hits = candidates(self.store, row, limit, offset)
        return dict(
            ts=schema.utc_now(),
            incident=incident,
            uncertainty=incident["uncertainty"],
            candidates=hits,
            limit=limit,
            offset=offset,
            timeline=timeline,
            timeline_offset=timeline_offset,
            timeline_total=1 + int(row["closed_at"] is not None) + actions["n"],
            action_count=actions["n"],
            evidence=[],
            reviews=[],
            capabilities={"incident": "read_only", "historical_transitions": "unknown"},
        )
