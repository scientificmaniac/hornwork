"""人工核实候选、撤销、备注、状态维护和复查。不会自动创建工单或执行处置。"""

from __future__ import annotations

import json
import sqlite3
import uuid

from .. import schema
from ..records import RecordError, Request, allow_fields, message, one_of, value
from ..respond.case import STATES, VERDICTS, CaseManager
from ..store import Store
from .resolver import find_candidate
from .store import MIGRATION, add_review, append_history, references

_RECEIPT_PREFIX = "incident.receipt."


def _read_receipt(db: sqlite3.Connection, request: Request) -> dict | None:
    """读取无状态变化请求的事务内回执；同一请求编号不同内容必须冲突。"""
    if not request.key:
        return None
    row = db.execute(
        "SELECT v FROM meta WHERE k=?", (_RECEIPT_PREFIX + request.key,)
    ).fetchone()
    if not row:
        return None
    try:
        receipt = json.loads(row["v"])
    except (TypeError, ValueError, RecursionError):
        receipt = None
    if not isinstance(receipt, dict):
        raise RecordError(503, "幂等回执损坏，无法确认请求结果")
    if receipt.get("request_hash") != request.fingerprint:
        raise RecordError(409, "请求编号已用于其他内容，请刷新后重试")
    response = receipt.get("response")
    if not isinstance(response, dict) or response.get("changed") is not False:
        raise RecordError(503, "幂等回执损坏，无法确认请求结果")
    return dict(response)


def _remember(db: sqlite3.Connection, request: Request, response: dict) -> dict:
    """成功但无状态变化的写入也落幂等回执，与业务检查处于同一事务。"""
    if request.key and response.get("changed") is False:
        db.execute(
            "INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (
                _RECEIPT_PREFIX + request.key,
                schema.dumps({"request_hash": request.fingerprint, "response": response}),
            ),
        )
    return response


def _evidence(candidate: dict) -> str:
    # 即使将来扩充候选的返回值，也绝不整条复制到辅助表。
    facts = {}
    for key in (
        "ts",
        "rule_id",
        "rule_version",
        "engine",
        "level",
        "event_id",
        "host_id",
        "evidence_state",
        "host_conflict",
    ):
        item = candidate.get(key)
        if isinstance(item, str):
            item = item if item.isprintable() and len(item) <= 256 else None
        facts[key] = item
    if event := candidate.get("event"):
        facts["event_type"] = str(event["event_type"])[:128]
        facts["event_ts"] = str(event["ts"])[:48]
    encoded = schema.dumps(facts)
    if len(encoded.encode("utf-8")) > 16384:
        raise RecordError(409, "证据摘要超出大小限制")
    return encoded


def _check_ref(db: sqlite3.Connection, case_id: str, kind: str, key: str) -> bool:
    if kind == "alert":
        return bool(
            db.execute(
                """SELECT 1 FROM case_link WHERE case_id=? AND ref_type='alert'
                             AND ref_id=? AND status='confirmed'""",
                (case_id, key),
            ).fetchone()
        )
    if kind == "event":
        return bool(
            db.execute(
                """SELECT 1 FROM case_link l JOIN event e
                    ON e.event_id=json_extract(l.evidence_snapshot,'$.event_id')
                    WHERE l.case_id=? AND l.status='confirmed' AND e.event_id=?
                      AND json_extract(l.evidence_snapshot,'$.evidence_state')='available'""",
                (case_id, key),
            ).fetchone()
        )
    return False


class IncidentWriter:
    """所有事实来自操作时的数据库和已经完成授权的调用方。"""

    def __init__(self, store: Store, actor: str):
        self.store = store
        self.actor = actor

    def apply(self, action: str, body: dict) -> dict:
        """在业务锁内重新校验归属与状态，失败回滚包括首次创建的辅助表。"""
        if not self.actor:
            raise RecordError(403, "缺少授权操作者")
        with self.store.transaction() as db:
            MIGRATION.apply(db)
            if action == "revoke":
                allow_fields(body, "link_id", "case_id", "reason")
                link = db.execute(
                    "SELECT * FROM case_link WHERE link_id=?", (value(body, "link_id"),)
                ).fetchone()
                if not link:
                    raise RecordError(404, "关联不存在")
                case_id = link["case_id"]
                if "case_id" in body and body["case_id"] != case_id:
                    raise RecordError(409, "关联与工单不匹配")
            else:
                case_id = value(body, "case_id")
            case = self.store.get_case(case_id)
            if not case:
                raise RecordError(404, "未找到该工单")

            def check(kind: str, key: str) -> bool:
                return _check_ref(db, case_id, kind, key)

            if action == "reviews":
                return add_review(db, "incident", case_id, self.actor, body, check)
            request = Request.parse(
                self.actor, "incident." + action, body, deduplicate=action == "notes"
            )
            row = db.execute(
                "SELECT id,ts,ref_id,request_hash FROM case_timeline WHERE request_key=?",
                (request.key,),
            ).fetchone()
            if request.repeated(row):
                return dict(
                    changed=False, ts=row["ts"], timeline_id=row["id"], link_id=row["ref_id"]
                )
            receipt = _read_receipt(db, request)
            if receipt is not None:
                return receipt
            ts = schema.utc_now()
            if action in ("confirm", "reject"):
                result = self._decide(db, case_id, action, body, request, ts)
            elif action == "revoke":
                result = self._revoke(db, link, message(body, "reason"), request, ts)
            elif action == "status":
                result = self._status(db, case, body, request)
            elif action == "notes":
                allow_fields(body, "case_id", "summary", "kind", "refs")
                kind = one_of(body, "kind", ("note", "decision"), "note")
                refs = references(body, "refs", check)
                tid = append_history(
                    db,
                    case_id,
                    self.actor,
                    ts,
                    kind,
                    message(body, "summary", 2000),
                    {"refs": refs},
                    request,
                )
                result = dict(changed=True, ts=ts, timeline_id=tid)
            else:
                raise RecordError(400, "不支持的事件操作")
            return _remember(db, request, result)

    def _decide(
        self,
        db: sqlite3.Connection,
        case_id: str,
        action: str,
        body: dict,
        request: Request,
        ts: str,
    ) -> dict:
        allow_fields(body, "case_id", "ref_id", "ref_type", "role", "reason")
        one_of(body, "ref_type", ("alert",), "alert")
        key = value(body, "ref_id")
        role = one_of(body, "role", ("trigger_alert", "supporting_alert"), "supporting_alert")
        reason = message(body, "reason")
        confirm = action == "confirm"
        status = "confirmed" if confirm else "rejected"
        prior = db.execute(
            """SELECT link_id,status,role,created_at FROM case_link
                 WHERE case_id=? AND ref_type='alert' AND ref_id=? AND revoked_at IS NULL""",
            (case_id, key),
        ).fetchone()
        if prior:
            if prior["status"] == status and prior["role"] == role:
                return dict(changed=False, link_id=prior["link_id"], ts=prior["created_at"])
            raise RecordError(409, "此候选已有决定，修改前请先撤销")
        primary = confirm and role == "trigger_alert"
        if (
            primary
            and db.execute(
                """SELECT 1 FROM case_link
                WHERE case_id=? AND status='confirmed' AND is_primary=1""",
                (case_id,),
            ).fetchone()
        ):
            raise RecordError(409, "已有主告警，请将其作为补充证据或先撤销原关联")
        candidate = find_candidate(self.store, case_id, key)
        if not candidate:
            raise RecordError(409, "该告警不属于当前工单的候选，请刷新后核实")
        link_id = uuid.uuid4().hex
        db.execute(
            """INSERT INTO case_link(link_id,case_id,ref_type,ref_id,role,confidence,basis,
                 candidate_basis,status,reason,is_primary,evidence_snapshot,created_at,created_by,
                 confirmed_at,confirmed_by) VALUES(?,?,'alert',?,?,'high','manual',?,?,?,?,?,?,?,?,?)""",
            (
                link_id,
                case_id,
                key,
                role,
                candidate["basis"],
                status,
                reason,
                int(primary),
                _evidence(candidate),
                ts,
                self.actor,
                ts if confirm else None,
                self.actor if confirm else None,
            ),
        )
        tid = append_history(
            db,
            case_id,
            self.actor,
            ts,
            "link_change",
            reason,
            {
                "status": status,
                "alert_id": key,
                "role": role,
                "candidate_basis": candidate["basis"],
            },
            request,
            "case_link",
            link_id,
        )
        return dict(changed=True, ts=ts, link_id=link_id, timeline_id=tid)

    def _revoke(
        self, db: sqlite3.Connection, link: sqlite3.Row, reason: str, request: Request, ts: str
    ) -> dict:
        link_id = link["link_id"]
        if link["revoked_at"]:
            return dict(changed=False, ts=link["revoked_at"], link_id=link_id)
        db.execute(
            """UPDATE case_link SET status='revoked',revoked_at=?,revoked_by=?,revoke_reason=?
                      WHERE link_id=?""",
            (ts, self.actor, reason, link_id),
        )
        tid = append_history(
            db,
            link["case_id"],
            self.actor,
            ts,
            "link_change",
            reason,
            {"status": "revoked", "previous": link["status"], "alert_id": link["ref_id"]},
            request,
            "case_link",
            link_id,
        )
        return dict(changed=True, ts=ts, link_id=link_id, timeline_id=tid)

    def _status(self, db: sqlite3.Connection, case: dict, body: dict, request: Request) -> dict:
        allow_fields(
            body, "case_id", "status", "verdict", "reason", "expected_status", "expected_verdict"
        )
        reason = message(body, "reason")
        status = one_of(body, "status", STATES) if "status" in body else None
        verdict = one_of(body, "verdict", VERDICTS) if "verdict" in body else None
        if not status and not verdict:
            raise RecordError(400, "请提供状态或结论")
        if any(
            body.get("expected_" + key, case[key]) != case[key] for key in ("status", "verdict")
        ):
            raise RecordError(409, "工单状态或结论已被更新，请刷新后核对")
        if (not status or status == case["status"]) and (not verdict or verdict == case["verdict"]):
            return dict(changed=False, ts=schema.utc_now())
        if not CaseManager(self.store).update(
            case["case_id"],
            status,
            verdict,
            actor=self.actor,
            reason=reason,
            request=request,
            transaction=db,
        ):
            raise RecordError(409, "不允许的工单状态迁移")
        row = db.execute(
            "SELECT id,ts FROM case_timeline WHERE case_id=? ORDER BY id DESC LIMIT 1",
            (case["case_id"],),
        ).fetchone()
        return dict(changed=True, ts=row["ts"], timeline_id=row["id"])
