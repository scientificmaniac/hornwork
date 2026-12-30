"""读取当前开放问题与档案中的修复建议，不把事实项或档案计为风险。"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta

from .. import schema
from ..store import Store
from .common import FRESH_DAYS, LEVELS, level, objects, score, text

_OPEN = """kind IN ('cve','config','tls','web')
           AND status IN ('new','observed','confirmed','reopened')"""
# 与 level 的既有中英文级别兼容，未分级的待办置后。
_ORDER = """CASE
  WHEN lower(severity) IN ('critical','严重') THEN 1
  WHEN lower(severity) IN ('high','高') THEN 2
  WHEN lower(severity) IN ('medium','中') THEN 3
  WHEN lower(severity) IN ('low','低') THEN 4
  WHEN cvss BETWEEN 9 AND 10 THEN 1 WHEN cvss BETWEEN 7 AND 10 THEN 2
  WHEN cvss BETWEEN 4 AND 10 THEN 3 WHEN cvss>0 AND cvss<=10 THEN 4
  ELSE 5 END"""


def counts(store: Store, ids: list[str], now: datetime) -> dict:
    """按资产汇总未关闭问题，事实及误报不参与待办数。"""
    marks = ",".join("?" for _ in ids)
    summary = {k: {"by_severity": Counter(), "config": 0, "historical": 0} for k in ids}
    for row in store.query(
        f"""
        SELECT asset_id, kind, {_ORDER} AS rank, count(*) AS n,
               sum(CASE WHEN julianday(last_seen) BETWEEN julianday(?) AND julianday(?)
                             AND coalesce(miss_count,0)=0 THEN 0 ELSE 1 END) AS historical
        FROM scan_finding WHERE asset_id IN ({marks}) AND {_OPEN}
        GROUP BY asset_id, kind, rank
    """,
        (schema.to_utc(now - timedelta(days=FRESH_DAYS)), schema.to_utc(now), *ids),
    ):
        item = summary[row["asset_id"]]
        item["historical"] += row["historical"]
        item["by_severity"][LEVELS[row["rank"] - 1]] += row["n"]
        if row["kind"] == "config":
            item["config"] += row["n"]
    return summary


def _advice(payload: dict) -> str:
    for field in ("advice", "fix", "fixed", "fixed_version"):
        value = payload.get(field)
        if isinstance(value, dict):
            patch = text(value.get("patch_version"))
            if patch:
                return "参考修复版本 " + patch
            value = value.get("config_mitigation")
        if isinstance(value, list):
            value = "；".join(text(v) for v in value[:3] if text(v))
        if text(value):
            return ("参考修复版本 " if field in ("fixed", "fixed_version") else "") + text(
                value, 500
            )
    return ""


def _references(store: Store, rows: list[dict]) -> tuple[dict, dict]:
    # 只按明确 ID 或唯一的 CVE 查询建议；多个同名档案不能任取一条。
    keys = {k for r in rows for k in (r["vuln_ref"], r["check_id"]) if k}
    by_id, by_cve = {}, {}
    if keys:
        marks = ",".join("?" for _ in keys)
        for row in store.query(
            f"""
            SELECT id, cve, CASE WHEN length(payload)<=1048576 THEN payload END AS doc
            FROM vuln_record WHERE id IN ({marks}) OR cve IN ({marks})
        """,
            (*keys, *keys),
        ):
            hint = _advice(objects(row["doc"]))
            by_id[row["id"]] = hint
            if row["cve"]:
                by_cve[row["cve"]] = "" if row["cve"] in by_cve else hint
    return by_id, by_cve


def pending(store: Store, key: str, limit: int, offset: int, has_archive: bool) -> list[dict]:
    """仅解析待办页所需的建议字段，不向调用方返回载荷、目标或档案正文。"""
    if not limit:
        return []
    rows = store.query(
        f"""
        SELECT finding_id AS id, kind, check_id, title, severity, cvss, confidence,
               status, vuln_ref, last_seen AS ts, miss_count,
               CASE WHEN length(evidence_json)<=1048576 THEN evidence_json END AS doc
        FROM scan_finding WHERE asset_id=? AND {_OPEN}
        ORDER BY {_ORDER}, finding_id LIMIT ? OFFSET ?
    """,
        (key, limit, offset),
    )
    by_id, by_cve = _references(store, rows) if has_archive else ({}, {})
    for row in rows:
        advice = _advice(objects(row.pop("doc")))
        source = "finding" if advice else "unknown"
        if not advice:
            ref = row["vuln_ref"] or row["check_id"]
            advice = by_id.get(ref) or by_cve.get(ref, "")
            if advice:
                source = "archive"
        row.update(
            source="finding",
            advice=advice or None,
            advice_source=source,
            severity=level(row["severity"], row["cvss"]),
            cvss=score(row["cvss"]),
        )
    return rows
