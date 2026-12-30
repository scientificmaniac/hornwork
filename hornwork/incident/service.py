"""以工单为锚点的只读聚合。保留来源边界，不读取原始事件正文。"""

from __future__ import annotations

from .. import schema
from ..store import Store
from ..timeutil import latest as latest_time
from . import history
from .resolver import WINDOW_LIMITED, candidate_sql, candidates
from .store import MIGRATION, reviews

_CASE_FIELDS = "c.case_id, c.title, c.severity, c.status, c.verdict, c.created_at, c.closed_at"


def _summary(row: dict, last_activity: str | None, proof: dict | None) -> dict:
    count = row["candidate_count"]
    times = [row["created_at"], row["closed_at"], last_activity]
    reasons = ["weak_link"] if count else []
    proof = proof or {}
    if not proof and not count:
        reasons.append("legacy_unlinked")
    if proof.get("missing_events"):
        reasons.append("raw_event_unavailable")
    if proof.get("missing_alerts"):
        reasons.append("alert_unavailable")
    if proof.get("unknown_hosts"):
        reasons.append("host_unresolved")
    if row["legacy_window_limited"]:
        reasons.append("legacy_window_limited")
    times.extend([proof.get("latest_alert"), proof.get("latest_event")])
    row.update(
        latest_activity=latest_time(times),
        event_count=proof.get("event_count", 0),
        alert_count=proof.get("alert_count", 0),
        hosts=proof.get("hosts", []),
        uncertainty={
            "level": "strong"
            if proof and not reasons
            else "partial"
            if proof or count
            else "insufficient",
            "reasons": reasons,
            "confirmed_links": proof.get("alert_count", 0),
            "tentative_links": count,
        },
    )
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
        migrated = MIGRATION.available(self.store)
        conditions, args = [], []
        for clause, value in (
            ("c.status=?", status),
            ("c.severity=?", severity),
            ("hw_time_ns(c.created_at)>=hw_time_ns(?)", since),
            ("hw_time_ns(c.created_at)<=hw_time_ns(?)", until),
        ):
            if value:
                conditions.append(clause)
                args.append(value)
        if q:
            conditions.append("(instr(c.case_id, ?) OR instr(c.title, ?))")
            args.extend((q, q))
        if pending:
            conditions.append(
                ("NOT " if pending == "no" else "")
                + f"EXISTS ({candidate_sql(decisions=migrated)})"
            )
        where = " AND ".join(conditions) or "1"
        total = self.store.query_one(f"SELECT count(*) AS n FROM case_ c WHERE {where}", args)
        rows = self.store.query(
            f"""
            SELECT {_CASE_FIELDS}, {WINDOW_LIMITED} AS legacy_window_limited,
                   (SELECT count(*) FROM ({candidate_sql(decisions=migrated)})) AS candidate_count
            FROM (SELECT * FROM case_ c WHERE {where}
                  ORDER BY (hw_time_ns(created_at) IS NULL) ASC,
                           hw_time_ns(created_at) DESC, created_at DESC, case_id DESC
                  LIMIT ? OFFSET ?) c
            ORDER BY (hw_time_ns(c.created_at) IS NULL) ASC,
                     hw_time_ns(c.created_at) DESC, c.created_at DESC, c.case_id DESC
        """,
            (*args, limit, offset),
        )
        last, proofs = {}, {}
        if rows:
            ids = [r["case_id"] for r in rows]
            marks = ",".join("?" for _ in ids)
            sources = f"SELECT case_id, ts FROM action_audit WHERE case_id IN ({marks})"
            args = list(ids)
            if migrated:
                proofs = history.summaries(self.store, ids)
                sources += f"""
                    UNION ALL SELECT case_id,ts FROM case_timeline WHERE case_id IN ({marks})
                    UNION ALL SELECT subject_id,ts FROM review_record
                    WHERE subject_type='incident' AND subject_id IN ({marks})
                """
                args.extend(ids * 2)
            last = {
                r["case_id"]: r["ts"]
                for r in self.store.query(
                    f"SELECT case_id, hw_max_ts(ts) AS ts FROM ({sources}) GROUP BY case_id", args
                )
            }
        items = [_summary(r, last.get(r["case_id"]), proofs.get(r["case_id"])) for r in rows]
        return dict(
            ts=schema.utc_now(),
            items=items,
            count=len(items),
            total=total["n"],
            limit=limit,
            offset=offset,
        )

    def detail(
        self,
        case_id: str,
        *,
        limit: int = 20,
        offset: int = 0,
        timeline_offset: int = 0,
        evidence_offset: int = 0,
        rejected_offset: int = 0,
        review_offset: int = 0,
        order: str = "asc",
    ) -> dict | None:
        """候选与时间线独立翻页。无工单返回 None，原始事件缺失仍返回告警摘要。"""
        migrated = MIGRATION.available(self.store)
        row = self.store.query_one(
            f"""
            SELECT {_CASE_FIELDS}, {WINDOW_LIMITED} AS legacy_window_limited,
                   (SELECT count(*) FROM ({candidate_sql(decisions=migrated)})) AS candidate_count
            FROM case_ c WHERE c.case_id=?
        """,
            (case_id,),
        )
        if row is None:
            return None
        actions = self.store.query_one(
            "SELECT count(*) AS n, hw_max_ts(ts) AS ts FROM action_audit WHERE case_id=?", (case_id,)
        )
        proof, latest = None, actions["ts"]
        evidence, excluded, review_rows = [], [], []
        review_total = rejected_total = 0
        if migrated:
            proof = history.summaries(self.store, [case_id]).get(case_id)
            manual = self.store.query_one(
                """
                SELECT hw_max_ts(ts) AS ts FROM (
                    SELECT hw_max_ts(ts) AS ts FROM case_timeline WHERE case_id=?
                    UNION ALL SELECT hw_max_ts(ts) FROM review_record
                    WHERE subject_type='incident' AND subject_id=?)
            """,
                (case_id, case_id),
            )
            latest = latest_time((latest, manual["ts"]))
            evidence = history.evidence(self.store, case_id, limit, evidence_offset)
            excluded, rejected_total = history.rejected(self.store, case_id, limit, rejected_offset)
            review_rows, review_total = reviews(
                self.store, "incident", case_id, limit, review_offset
            )
        incident = _summary(row, latest, proof)
        timeline, total = history.timeline(
            self.store, case_id, limit, timeline_offset, order, migrated
        )
        hits = candidates(self.store, row, limit, offset, decisions=migrated)
        return dict(
            ts=schema.utc_now(),
            incident=incident,
            uncertainty=incident["uncertainty"],
            candidates=hits,
            limit=limit,
            offset=offset,
            timeline=timeline,
            timeline_offset=timeline_offset,
            timeline_total=total,
            action_count=actions["n"],
            evidence=evidence,
            evidence_offset=evidence_offset,
            rejected=excluded,
            rejected_offset=rejected_offset,
            rejected_total=rejected_total,
            reviews=review_rows,
            review_offset=review_offset,
            review_total=review_total,
            capabilities={
                "incident": "manual",
                "historical_transitions": "partial" if migrated else "unknown",
            },
        )
