"""态势读模型的公共数据约定。"""

from __future__ import annotations

import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from .. import schema

# 展示时效的保守约定。独立于原有事件清理和任务计划，不修改二者。
FRESH_DAYS = 30
ISSUE_TYPES = ("cve", "config", "tls", "web")
OPEN_STATES = ("new", "observed", "confirmed", "reopened")
LEVELS = ("critical", "high", "medium", "low", "unknown")


def objects(raw: Any) -> dict:
    """只接受 JSON 对象，错误载荷按缺少证据处理。"""
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def text(value: Any, limit: int = 256) -> str:
    """输出有界的展示文本，拒绝对象及不完整的 Unicode。"""
    if not isinstance(value, str):
        return ""
    return value.strip()[:limit].encode("utf-8", "replace").decode("utf-8")


def moment(value: Any) -> datetime | None:
    """不把未知时间替换为当前时间。"""
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return None


def freshness(ts: str | None, now: datetime) -> str:
    """未来时间或无时间视为未知。"""
    dt = moment(ts)
    if not dt or dt > now:
        return "unknown"
    return "fresh" if now - dt <= timedelta(days=FRESH_DAYS) else "stale"


def as_utc(ts: str | None) -> str | None:
    """统一历史时间格式，缺失时保留空值。"""
    dt = moment(ts)
    return schema.to_utc(dt) if dt else None


def score(value: Any) -> float | None:
    """仅接受有效的 CVSS 数值。"""
    if isinstance(value, (int, float)) and math.isfinite(value) and 0 <= value <= 10:
        return float(value)
    return None


def level(severity: Any, cvss: Any = None) -> str:
    """兼容既有中文级别、英文及仅有 CVSS 的记录。"""
    label = text(severity).lower()
    labels = {"严重": "critical", "高": "high", "中": "medium", "低": "low"}
    name = labels.get(label, label)
    if name in LEVELS[:-1]:
        return name
    value = score(cvss)
    if not value:
        return "unknown"
    return "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"
