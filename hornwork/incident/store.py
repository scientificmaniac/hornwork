"""人工事件记录的辅助表与事务内写入。旧表只有显式状态操作会更新 case_。"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Callable

from .. import schema
from ..records import Migration, RecordError, Request, allow_fields, due_at, message, one_of, value
from ..store import Store

OUTCOMES = ("confirmed", "false_positive", "benign", "resolved", "needs_action", "inconclusive")
MIGRATION = Migration(
    "incident.schema_version",
    "1",
    (
        """CREATE TABLE IF NOT EXISTS case_link (
        link_id TEXT PRIMARY KEY, case_id TEXT NOT NULL,
        ref_type TEXT NOT NULL CHECK (ref_type='alert'), ref_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('supporting_alert','trigger_alert')),
        confidence TEXT NOT NULL, basis TEXT NOT NULL, candidate_basis TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('confirmed','rejected','revoked')),
        reason TEXT NOT NULL, is_primary INTEGER NOT NULL DEFAULT 0,
        evidence_snapshot TEXT NOT NULL CHECK (length(CAST(evidence_snapshot AS BLOB))<=16384),
        created_at TEXT NOT NULL, created_by TEXT NOT NULL,
        confirmed_at TEXT, confirmed_by TEXT, revoked_at TEXT, revoked_by TEXT, revoke_reason TEXT
    )""",
        "CREATE INDEX IF NOT EXISTS idx_case_link_case ON case_link(case_id,status,created_at)",
        "CREATE INDEX IF NOT EXISTS idx_case_link_ref ON case_link(ref_type,ref_id)",
        """CREATE UNIQUE INDEX IF NOT EXISTS uq_case_link_active
       ON case_link(case_id,ref_type,ref_id) WHERE revoked_at IS NULL""",
        """CREATE UNIQUE INDEX IF NOT EXISTS uq_case_link_primary
       ON case_link(case_id,ref_type) WHERE status='confirmed' AND is_primary=1""",
        """CREATE TABLE IF NOT EXISTS case_timeline (
        id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, ts TEXT NOT NULL,
        kind TEXT NOT NULL CHECK (kind IN ('status_change','note','decision','link_change')),
        actor TEXT NOT NULL, summary TEXT NOT NULL, payload TEXT NOT NULL,
        ref_type TEXT, ref_id TEXT, created_at TEXT NOT NULL,
        request_key TEXT UNIQUE, request_hash TEXT
    )""",
        "CREATE INDEX IF NOT EXISTS idx_case_timeline_case_ts ON case_timeline(case_id,ts,id)",
        """CREATE TABLE IF NOT EXISTS review_record (
        review_id TEXT PRIMARY KEY, subject_type TEXT NOT NULL CHECK (subject_type IN ('incident','asset')),
        subject_id TEXT NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL, outcome TEXT NOT NULL,
        summary TEXT NOT NULL, evidence_refs TEXT NOT NULL, next_due TEXT, created_at TEXT NOT NULL,
        request_key TEXT UNIQUE, request_hash TEXT
    )""",
        """CREATE INDEX IF NOT EXISTS idx_review_subject
       ON review_record(subject_type,subject_id,ts)""",
    ),
)


def ensure_incident_schema(store: Store) -> None:
    """显式迁移入口。只建三张辅助表和索引，不为历史工单补写任何记录。"""
    with store.transaction() as db:
        MIGRATION.apply(db)


def append_history(
    db: sqlite3.Connection,
    case_id: str,
    actor: str,
    ts: str,
    kind: str,
    summary: str,
    payload: dict,
    request: Request | None = None,
    ref_type: str | None = None,
    ref_id: str | None = None,
) -> int:
    """追加不可变历史。动作链、原始日志和完整载荷不得进入 payload。"""
    row = db.execute(
        """
        INSERT INTO case_timeline(case_id,ts,kind,actor,summary,payload,ref_type,ref_id,
                                  created_at,request_key,request_hash)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)
    """,
        (
            case_id,
            ts,
            kind,
            actor,
            summary,
            schema.dumps(payload),
            ref_type,
            ref_id,
            ts,
            request.key if request else None,
            request.fingerprint if request else None,
        ),
    )
    return int(row.lastrowid)


def change_status(
    db: sqlite3.Connection,
    old: dict,
    fields: dict,
    actor: str,
    reason: str,
    request: Request | None = None,
) -> bool:
    """仅接受 CaseManager 已校验的字段。状态、结论和历史同事务，重开清除关闭时间。"""
    new = {**old, **fields}
    changed = {key: [old[key], new[key]] for key in ("status", "verdict") if old[key] != new[key]}
    if not changed:
        return True
    MIGRATION.apply(db)
    case_id = old["case_id"]
    ts = fields.get("closed_at") or schema.utc_now()
    result = db.execute(
        "UPDATE case_ SET status=?,verdict=?,closed_at=? WHERE case_id=?",
        (new["status"], new["verdict"], new["closed_at"], case_id),
    )
    if not result.rowcount:
        return False
    append_history(
        db,
        case_id,
        actor,
        ts,
        "status_change",
        reason or "工单状态或结论更新",
        {"changes": changed, "closed_at": new["closed_at"]},
        request,
    )
    return True


def references(body: dict, field: str, check: Callable[[str, str], bool]) -> list[dict]:
    """限制引用数量和类型，不接受正文。每条引用都由所在业务域核验归属。"""
    items = body.get(field, [])
    if not isinstance(items, list) or len(items) > 20:
        raise RecordError(400, "最多允许 20 条证据引用")
    refs = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"ref_type", "ref_id"}:
            raise RecordError(400, "证据引用需提供类型和编号")
        kind, key = value(item, "ref_type"), value(item, "ref_id")
        if not check(kind, key):
            raise RecordError(409, "证据不存在或未确认归属")
        ref = {"ref_type": kind, "ref_id": key}
        if ref not in refs:
            refs.append(ref)
    return refs


def add_review(
    db: sqlite3.Connection,
    subject: str,
    key: str,
    actor: str,
    body: dict,
    check: Callable[[str, str], bool],
) -> dict:
    """追加复查意见，复查本身不改变被复查对象的状态。"""
    allow_fields(
        body,
        "case_id" if subject == "incident" else "asset_id",
        "summary",
        "outcome",
        "next_due",
        "evidence_refs",
    )
    request = Request.parse(actor, subject + ".reviews", body, deduplicate=True)
    row = db.execute(
        "SELECT review_id,ts,request_hash FROM review_record WHERE request_key=?", (request.key,)
    ).fetchone()
    if request.repeated(row):
        return {"changed": False, "review_id": row["review_id"], "ts": row["ts"]}
    outcome = one_of(body, "outcome", OUTCOMES)
    summary = message(body, "summary", 2000)
    refs = references(body, "evidence_refs", check)
    review_id, ts = uuid.uuid4().hex, schema.utc_now()
    db.execute(
        """
        INSERT INTO review_record(review_id,subject_type,subject_id,ts,actor,outcome,summary,
                                  evidence_refs,next_due,created_at,request_key,request_hash)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
    """,
        (
            review_id,
            subject,
            key,
            ts,
            actor,
            outcome,
            summary,
            schema.dumps(refs),
            due_at(body),
            ts,
            request.key,
            request.fingerprint,
        ),
    )
    return {"changed": True, "review_id": review_id, "ts": ts}


def reviews(
    store: Store, subject: str, key: str, limit: int, offset: int
) -> tuple[list[dict], int]:
    """按时间和行顺序稳定分页。仅返回记录正文与结构化引用。"""
    where = "FROM review_record WHERE subject_type=? AND subject_id=?"
    total = store.query_one(f"SELECT count(*) AS n {where}", (subject, key))["n"]
    rows = store.query(
        f"""
        SELECT review_id,ts,actor,outcome,summary,evidence_refs,next_due {where}
        ORDER BY (hw_time_ns(ts) IS NULL) ASC, hw_time_ns(ts) DESC, ts DESC, rowid DESC
        LIMIT ? OFFSET ?
    """,
        (subject, key, limit, offset),
    )
    for row in rows:
        row["evidence_refs"] = json.loads(row["evidence_refs"])
    return rows, total
