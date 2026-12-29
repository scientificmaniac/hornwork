"""业务记录查询公共参数。"""

from __future__ import annotations

from datetime import datetime

from ... import schema
from ..errors import HttpError


def page(query: dict, key: str = "offset") -> int:
    """分页参数必须是非负整数。限制单页数据量，防止大请求。"""
    default = 20 if key == "limit" else 0
    raw = query.get(key, str(default))
    if not raw.isascii() or not raw.isdigit() or len(raw) > 10:
        raise HttpError(400, f"无效分页参数 {key}")
    return max(1, min(200, int(raw))) if key == "limit" else int(raw)


def choice(query: dict, key: str, allowed: tuple[str, ...]) -> str:
    """可选筛选项只接受已知枚举。"""
    value = query.get(key, "")
    if value and value not in allowed:
        raise HttpError(400, f"无效参数 {key}")
    return value


def identifier(query: dict, key: str) -> str:
    """校验必填标识，避免把全空白或过长字符串当作主键。"""
    value = query.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise HttpError(400, f"缺少或无效的 {key}")
    return value


def timestamp(query: dict, key: str) -> str:
    """非法日期不能回退到当前时刻。"""
    raw = query.get(key, "")
    if not raw:
        return ""
    try:
        return schema.to_utc(datetime.fromisoformat(raw))
    except (OverflowError, ValueError) as exc:
        raise HttpError(400, f"无效时间 {key}") from exc
