"""跨业务记录域的迁移、输入约束与幂等键。只依赖标准库和现有 Store。"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import schema
from .store import Store


class RecordError(Exception):
    """面向操作者的业务错误，不暴露数据库、路径或载荷。"""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Migration:
    """每个业务域单独标记版本，只接受本模块可识别的辅助对象。"""

    key: str
    version: str
    ddl: tuple[str, ...]

    def apply(self, db: sqlite3.Connection) -> None:
        """在调用者的事务内幂等执行。拒绝覆盖更高版本或占用同名的异构表。"""
        current = db.execute("SELECT v FROM meta WHERE k=?", (self.key,)).fetchone()
        if current and current[0] != self.version:
            raise RecordError(503, "业务记录版本不兼容，请检查迁移版本")
        for sql in self.ddl:
            db.execute(sql)
            name = sql.split("IF NOT EXISTS ", 1)[1].split("(", 1)[0].split()[0]
            row = db.execute("SELECT sql FROM sqlite_schema WHERE name=?", (name,)).fetchone()
            expected = sql.replace("IF NOT EXISTS ", "", 1)
            if not row or not row[0] or expected.split() != row[0].split():
                raise RecordError(503, "业务记录结构不兼容，请检查迁移版本")
        if not current:
            db.execute("INSERT INTO meta(k,v) VALUES(?,?)", (self.key, self.version))

    def available(self, store: Store) -> bool:
        """读取时不执行 DDL。未迁移的旧库继续使用原先聚合逻辑。"""
        value = store.get_meta(self.key)
        if value is not None and value != self.version:
            raise RecordError(503, "业务记录版本不兼容，请检查迁移版本")
        return value is not None


def allow_fields(body: dict, *fields: str) -> None:
    """写请求拒绝多余字段，包括来自客户端的 actor、时间或状态覆盖。"""
    if not isinstance(body, dict) or set(body).difference((*fields, "request_id")):
        raise RecordError(400, "请求含不支持的字段")


def value(body: dict, name: str, *, size: int = 256, default: str | None = None) -> str:
    """校验标识或枚举值，拒绝控制字符及隐式截断。"""
    raw = body.get(name, default)
    if (
        not isinstance(raw, str)
        or not 0 < len(raw) <= size
        or raw != raw.strip()
        or not raw.isprintable()
    ):
        raise RecordError(400, f"缺少或无效的 {name}")
    return raw


def message(body: dict, name: str, size: int = 1000) -> str:
    """人工说明允许换行，按实际长度校验，禁止只提交空白。"""
    raw = body.get(name)
    if (
        not isinstance(raw, str)
        or not raw.strip()
        or len(raw) > size
        or not all(c.isprintable() or c in "\r\n\t" for c in raw)
    ):
        raise RecordError(400, f"{name} 需填写 1 至 {size} 个有效字符")
    return raw.strip()


def one_of(body: dict, name: str, choices: tuple[str, ...], default: str | None = None) -> str:
    """只接受指定字符串枚举。"""
    selected = value(body, name, default=default)
    if selected not in choices:
        raise RecordError(400, f"无效的 {name}")
    return selected


def due_at(body: dict) -> str | None:
    """可选复查时间。无时区的日期用 UTC 表示。"""
    if body.get("next_due") in (None, ""):
        return None
    try:
        dt = datetime.fromisoformat(value(body, "next_due", size=48))
        return schema.to_utc(
            (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        )
    except (OverflowError, ValueError) as exc:
        raise RecordError(400, "复查时间无效") from exc


def digest(data: Any) -> str:
    """仅对规范化的记录元数据算摘要，避免保存请求原文。"""
    try:
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError, RecursionError) as exc:
        raise RecordError(400, "记录内容无效") from exc
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Request:
    """请求 ID 限定在操作者与操作内。同 ID 不同内容视为冲突。"""

    key: str | None
    fingerprint: str

    @classmethod
    def parse(cls, actor: str, action: str, body: dict, *, deduplicate: bool = False) -> Request:
        """备注和复查未提供 ID 时按相同内容去重，其他操作另有当前状态约束。"""
        fingerprint = digest(body)
        nonce = value(body, "request_id", size=128) if "request_id" in body else None
        if not nonce and deduplicate:
            nonce = fingerprint
        return cls(digest([actor, action, nonce]) if nonce else None, fingerprint)

    def repeated(self, row: sqlite3.Row | None) -> bool:
        """拒绝用旧请求 ID 覆盖不同内容。"""
        if row is None:
            return False
        if row["request_hash"] != self.fingerprint:
            raise RecordError(409, "请求编号已用于其他内容，请刷新后重试")
        return True
