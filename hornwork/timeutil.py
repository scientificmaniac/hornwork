"""按实际时间值比较 ISO 时间戳（支持不同小数精度与 UTC 偏移）。

展示字段保留原始字符串；排序、最大值、窗口比较统一走这里的 UTC 纳秒值，
避免省略小数位或不同精度的时间串因字典序比较而颠倒。无法解析的时间返回 None，
由调用方显式排到末尾或忽略，绝不回退为当前时间。
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SQLITE_INT_MIN = -(1 << 63)
_SQLITE_INT_MAX = 1 << 63


def time_ns(value: Any) -> int | None:
    """把 ISO 时间解析成 UTC 纳秒整数；无效值返回 None。"""
    if not isinstance(value, str):
        return None
    match = _TS_RE.match(value.strip())
    if not match:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    frac = match.group(7) or ""
    fraction_ns = int((frac[:9]).ljust(9, "0")) if frac else 0
    zone = match.group(8)
    try:
        if not zone or zone == "Z":
            tz = timezone.utc
        else:
            sign = 1 if zone[0] == "+" else -1
            digits = zone[1:].replace(":", "")
            offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            tz = timezone(sign * offset)
        dt = datetime(year, month, day, hour, minute, second, tzinfo=tz).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    delta = dt - _EPOCH
    seconds = delta.days * 86400 + delta.seconds
    value_ns = seconds * 1_000_000_000 + fraction_ns
    if not (_SQLITE_INT_MIN <= value_ns < _SQLITE_INT_MAX):
        return None
    return value_ns


def latest(values: Any) -> str | None:
    """返回值域中实际时间最大的原始时间字符串；忽略空值与无效值。"""
    best_ns: int | None = None
    best_text: str | None = None
    for value in values:
        if not value:
            continue
        ns = time_ns(value)
        if ns is None or (isinstance(value, str) and not value):
            continue
        if best_ns is None or ns > best_ns or (ns == best_ns and str(value) > str(best_text)):
            best_ns = ns
            best_text = value
    return best_text


def sql_time_ns(value: Any) -> int | None:
    """SQLite 自定义函数 hw_time_ns 的实现。"""
    return time_ns(value)


class MaxTimestamp:
    """SQLite 聚合 hw_max_ts：按实际时间取最大时间戳，保留原始串。"""

    def __init__(self) -> None:
        self._best_ns: int | None = None
        self._best_text: str | None = None

    def step(self, value: Any) -> None:
        if not isinstance(value, str) or not value:
            return
        ns = time_ns(value)
        if ns is None:
            return
        if self._best_ns is None or ns > self._best_ns or (ns == self._best_ns and value > str(self._best_text)):
            self._best_ns = ns
            self._best_text = value

    def finalize(self) -> str | None:
        return self._best_text
