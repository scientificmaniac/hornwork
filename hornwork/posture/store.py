"""资产治理只写辅助表。快照保留摘要与不可逆的问题标识，不保存原始证据。"""

from __future__ import annotations

import hashlib
import json
import uuid

from .. import schema
from ..incident.store import MIGRATION as INCIDENT, add_review, reviews
from ..records import (
    Migration,
    RecordError,
    allow_fields,
    digest,
    message,
    one_of,
    value,
)
from .findings import _OPEN
from .identity import normalize
from .service import PostureService

MIGRATION = Migration(
    "posture.schema_version",
    "1",
    (
        """CREATE TABLE IF NOT EXISTS asset_alias (
alias_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, namespace TEXT NOT NULL,
alias TEXT NOT NULL, actor TEXT NOT NULL, ts TEXT NOT NULL, reason TEXT NOT NULL,
revoked_at TEXT, revoked_by TEXT, revoke_reason TEXT)""",
        """CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_alias_active ON asset_alias(namespace,alias)
WHERE revoked_at IS NULL""",
        """CREATE TABLE IF NOT EXISTS posture_snapshot (
snapshot_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL,
inputs_hash TEXT NOT NULL, prev_snapshot_id TEXT, summary_json TEXT NOT NULL,
delta_json TEXT NOT NULL, open_json TEXT NOT NULL)""",
        "CREATE INDEX IF NOT EXISTS idx_posture_snapshot ON posture_snapshot(asset_id,ts)",
    ),
)


def records(svc, key, limit, offset, review_offset=0):
    if svc.errors:
        raise RecordError(503, "资产台账暂不可用")
    if key not in svc.assets:
        raise RecordError(404, "未找到资产")
    items, total = (
        reviews(svc.store, "asset", key, limit, review_offset)
        if INCIDENT.available(svc.store)
        else ([], 0)
    )
    frames = []
    count = 0
    if MIGRATION.available(svc.store):
        count = svc.store.query_one(
            "SELECT count(*) AS n FROM posture_snapshot WHERE asset_id=?", (key,)
        )["n"]
        frames = svc.store.query(
            """SELECT snapshot_id,prev_snapshot_id,ts,actor,summary_json,delta_json
            FROM posture_snapshot WHERE asset_id=? ORDER BY rowid DESC LIMIT ? OFFSET ?""",
            (key, limit, offset),
        )
        for row in frames:
            for field in ("summary", "delta"):
                row[field] = json.loads(row.pop(field + "_json"))
    return dict(
        aliases=[a for a in svc.aliases if a["asset_id"] == key],
        inventory=[
            dict(namespace=n, alias=v) for n, v in sorted(svc.identity.by_asset[key])
        ],
        snapshots=frames,
        snapshot_total=count,
        reviews=items,
        review_total=total,
    )


def bind(db, svc, key, actor, body):
    reason = message(body, "reason")
    if "alias_id" in body:
        allow_fields(body, "asset_id", "alias_id", "reason")
        uid = value(body, "alias_id")
        result = db.execute(
            """UPDATE asset_alias SET revoked_at=?,revoked_by=?,revoke_reason=?
        WHERE alias_id=? AND asset_id=? AND revoked_at IS NULL""",
            (schema.utc_now(), actor, reason, uid, key),
        )
        if not result.rowcount:
            raise RecordError(409, "绑定已撤销或不属于该资产")
        return dict(changed=True, alias_id=uid)
    allow_fields(body, "asset_id", "namespace", "alias", "reason")
    ns = one_of(body, "namespace", ("ip", "hostname", "host_id", "harden_asset"))
    name = normalize(ns, value(body, "alias"))
    if not name:
        raise RecordError(400, "标识格式无效")
    for row in svc.aliases:
        if row["namespace"] == ns and row["alias"] == name:
            if row["asset_id"] == key:
                return dict(changed=False, alias_id=row["alias_id"])
            raise RecordError(409, "标识已绑定其他资产")
    if ns != "harden_asset":
        if (ns, name) in svc.identity.by_asset[key]:
            raise RecordError(409, "标识已由台账提供")
        # 重新构建索引，检查大小写折叠造成的反向跨域冲突。
        from .identity import IdentityIndex

        index = IdentityIndex(
            list(svc.assets.values()),
            svc.cfg,
            [*svc.aliases, dict(asset_id=key, namespace=ns, alias=name)],
        )
        if index.resolve(name) != key:
            raise RecordError(409, "标识存在冲突，请先核对台账")
    uid = uuid.uuid4().hex
    db.execute(
        "INSERT INTO asset_alias(alias_id,asset_id,namespace,alias,actor,ts,reason) VALUES(?,?,?,?,?,?,?)",
        (uid, key, ns, name, actor, schema.utc_now(), reason),
    )
    return dict(changed=True, alias_id=uid)


def refresh(db, svc, key, actor):
    row = svc.detail(key, limit=0)
    summary = {
        k: row[k]
        for k in (
            "overall",
            "open_count",
            "coverage",
            "by_severity",
            "sources",
            "uncertainty",
            "pending_count",
        )
    }
    findings = (
        svc.store.query(
            f"""SELECT finding_key,status,last_seen,updated_at,severity,cvss,snapshot_id,
        ({_OPEN}) AS active FROM scan_finding WHERE asset_id=? ORDER BY finding_key""",
            (key,),
        )
        if "scan_finding" in svc.tables
        else []
    )
    current = {digest(f["finding_key"]) for f in findings if f["active"]}
    fixed = {digest(f["finding_key"]) for f in findings if f["status"] == "fixed"}
    latest = svc.store.query_one(
        "SELECT review_id FROM review_record WHERE subject_type='asset' AND subject_id=? ORDER BY rowid DESC LIMIT 1",
        (key,),
    )
    # 逐行计算版本，不把整张文件基线读入内存或写入快照。
    baseline = hashlib.sha256()
    if row["asset"]["is_self"]:
        for entry in db.execute(
            "SELECT path,sha256,mode,uid,size,mtime,updated_at FROM baseline ORDER BY path"
        ):
            baseline.update(digest(tuple(entry)).encode("ascii"))
    scan = summary["sources"]["scan"]
    scan_version = None
    if scan.get("snapshot_id"):
        scan_version = svc.store.query_one(
            "SELECT ts,stats_json FROM scan_snapshot WHERE snapshot_id=?",
            (scan["snapshot_id"],),
        )
    # 快照仅保存关联数量和版本，实时详情仍可跳转至工单。
    links = summary["sources"]["incidents"]
    if "items" in links:
        items = links.pop("items")
        links.update(count=len(items), version=digest(items))
    version = digest(
        [
            1,
            summary,
            row["asset"],
            findings,
            baseline.hexdigest(),
            scan_version,
            latest,
            sorted(svc.identity.by_asset[key]),
            [a["alias_id"] for a in svc.aliases if a["asset_id"] == key],
        ]
    )
    prev = svc.store.query_one(
        "SELECT * FROM posture_snapshot WHERE asset_id=? ORDER BY rowid DESC LIMIT 1",
        (key,),
    )
    if prev and prev["inputs_hash"] == version:
        return dict(changed=False, snapshot_id=prev["snapshot_id"])
    delta = dict(state="baseline")
    if prev:
        old = json.loads(prev["summary_json"])
        before = set(json.loads(prev["open_json"]))
        partial = any(
            x["sources"]["scan"]["state"] != "covered"
            or x["uncertainty"]["source_errors"]
            for x in (old, summary)
        )
        resolved = set() if partial else (before - current) & fixed
        returned = {
            digest(f["finding_key"]) for f in findings if f["status"] == "reopened"
        } & (current - before)
        unknown = len(before - current - resolved)
        delta = dict(
            state="partial" if partial or unknown else "comparable",
            previous_id=prev["snapshot_id"],
            previous_highest=old["overall"],
            highest=summary["overall"],
            new=len(current - before - returned),
            persisting=len(current & before),
            fixed=len(resolved),
            regressed=len(returned),
            unverified=unknown,
            coverage_change=summary["coverage"] - old["coverage"],
        )
    uid = uuid.uuid4().hex
    db.execute(
        "INSERT INTO posture_snapshot VALUES(?,?,?,?,?,?,?,?,?)",
        (
            uid,
            key,
            svc.ts,
            actor,
            version,
            prev["snapshot_id"] if prev else None,
            json.dumps(summary),
            json.dumps(delta),
            json.dumps(sorted(current)),
        ),
    )
    return dict(changed=True, snapshot_id=uid)


def apply(store, cfg, actor, action, body):
    if not actor:
        raise RecordError(403, "缺少授权操作者")
    if not isinstance(body, dict):
        raise RecordError(400, "记录格式无效")
    key = value(body, "asset_id")
    with store.transaction() as db:
        INCIDENT.apply(db)
        MIGRATION.apply(db)
        svc = PostureService(store, cfg)
        if svc.errors:
            raise RecordError(503, "资产台账暂不可用")
        if key not in svc.assets:
            raise RecordError(404, "未找到资产")
        if action == "aliases":
            return bind(db, svc, key, actor, body)
        if action == "reviews":

            def check(kind, uid):
                if kind == "posture_snapshot":
                    return bool(
                        db.execute(
                            "SELECT 1 FROM posture_snapshot WHERE snapshot_id=? AND asset_id=?",
                            (uid, key),
                        ).fetchone()
                    )
                if kind == "scan_finding" and "scan_finding" in svc.tables:
                    return bool(
                        db.execute(
                            "SELECT 1 FROM scan_finding WHERE finding_id=? AND asset_id=?",
                            (uid, key),
                        ).fetchone()
                    )
                return False

            return add_review(db, "asset", key, actor, body, check)
        if action != "refresh":
            raise RecordError(400, "未知操作")
        allow_fields(body, "asset_id")
        return refresh(db, svc, key, actor)
