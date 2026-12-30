"""分开读取文件完整性和加固历史。禁止执行命令、创建目录或读取受监控文件。"""

from __future__ import annotations

import hashlib
import heapq
import os
import stat
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from .. import schema
from ..config import cfg_get
from ..harden.core import data_dir
from ..records import digest
from ..store import Store
from .common import freshness, moment, objects
from .identity import IdentityIndex

_MAX_RUN_BYTES = 2 * 1024 * 1024
_MAX_RUNS = 32


@lru_cache(maxsize=64)
def _valid_run(
    path: Path, inode: int, mtime: int, ctime: int, size: int
) -> tuple[str, str] | None:
    # 缓存键包括文件版本，只缓存校验结果，不缓存原始运行内容。
    if size > _MAX_RUN_BYTES:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_ino != inode:
            return None
        raw = handle.read(_MAX_RUN_BYTES + 1)
    run = objects(raw)
    if (
        len(raw) == size
        and isinstance(run.get("asset_id"), str)
        and bool(run["asset_id"].strip())
        and isinstance(run.get("results"), list)
    ):
        return run["asset_id"].strip(), hashlib.sha256(raw).hexdigest()
    return None


def for_asset(data, index, key):
    result = {k: v for k, v in data.items() if k != "_runs"}
    if data["state"] == "unbound" and index.describe(key)["state"] == "resolved":
        versions = [h for name, h in data["_runs"] if name in index.hardening[key]]
        if versions:
            result.update(
                state="recorded",
                count=len(versions),
                version=hashlib.sha256("".join(versions).encode()).hexdigest(),
            )
    return result


def hardening(cfg: dict) -> dict:
    """目录只读，缺失不创建，损坏不当成未发现问题，场景标记不自动归属。"""
    if not cfg_get(cfg, "general.data_dir", None):
        return {"state": "not_covered", "limited": False}
    root = data_dir(cfg)
    folder = root / "runs"
    result = {"state": "not_covered", "limited": False}
    try:
        if root.is_symlink() or folder.is_symlink():
            return {**result, "state": "source_error"}
        if not folder.exists():
            return result
        paths = heapq.nlargest(
            _MAX_RUNS + 1,
            (path for path in folder.iterdir() if path.match("run-*.json")),
        )
        result["limited"] = len(paths) > _MAX_RUNS
        for path in paths[:_MAX_RUNS]:
            info = path.lstat()
            run = stat.S_ISREG(info.st_mode) and _valid_run(
                path, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size
            )
            if not run:
                return {**result, "state": "source_error"}
            result.setdefault("_runs", []).append(run)
            result["state"] = "unbound"
    except OSError:
        result["state"] = "source_error"
    return result


def file_integrity(
    store: Store, asset: dict, index: IdentityIndex, cfg: dict, now: datetime
) -> tuple[dict, list[dict]]:
    """仅比对本机已记录的路径、摘要和删除事件。不读取被监控的实际文件。"""
    result = dict(state="not_covered", baseline_count=0, changes=0, limited=False)
    if not asset["is_self"] or not asset["enabled"]:
        return result, []
    key = asset["asset_id"]
    if index.describe(key)["state"] != "resolved":
        return {**result, "state": "identity_unresolved"}, []
    row = store.query_one(
        "SELECT count(*) AS n, hw_max_ts(updated_at) AS ts FROM baseline"
    )
    if not row["n"]:
        return result, []
    result.update(baseline_count=row["n"], baseline_at=row["ts"])
    if not cfg_get(cfg, "collect.fim.enabled", True):
        return {**result, "state": "disabled"}, []
    # 同一路径只采用最后一条记录，校验基线更新时间，避免把更新前的旧事件当作当前偏差。
    rows = store.query("""
        WITH recent AS (
            SELECT event_id, ts, host_id, event_type,
                   CASE WHEN length(cast(payload AS blob)) <= 1048576 AND json_valid(payload)
                        THEN payload END AS doc
            FROM event WHERE event_type IN ('file_create','file_modify','file_delete')
              AND source_layer='host'
              ORDER BY (hw_time_ns(ts) IS NULL) ASC, hw_time_ns(ts) DESC, ts DESC, event_id DESC LIMIT 501
        )
        SELECT r.event_id, r.ts, r.host_id, r.event_type, b.path, b.updated_at, b.sha256,
               json_extract(r.doc,'$.file.sha256') AS digest
        FROM recent r LEFT JOIN baseline b ON b.path=json_extract(r.doc,'$.file.path')
        AND coalesce(json_extract(r.doc,'$.raw.collector'), 'fim')='fim'
        ORDER BY (hw_time_ns(r.ts) IS NULL) ASC, hw_time_ns(r.ts) DESC, r.ts DESC, r.event_id DESC
    """)
    result["limited"] = len(rows) > 500
    seen, todos, versions = set(), [], []
    for event in rows[:500]:
        if (
            not event["path"]
            or index.resolve(event["host_id"]) != key
            or event["path"] in seen
        ):
            continue
        seen.add(event["path"])
        versions.append(digest(event))
        ts, updated = moment(event["ts"]), moment(event["updated_at"])
        if not ts or not updated or ts < updated or ts > now:
            continue
        result.setdefault("last_event", schema.to_utc(ts))
        if freshness(event["ts"], now) != "fresh":
            continue
        if event["event_type"] == "file_delete" or (
            event["digest"] and event["sha256"] and event["digest"] != event["sha256"]
        ):
            todos.append(
                dict(
                    source="fim",
                    id=event["event_id"],
                    ts=event["ts"],
                    title="基线文件删除"
                    if event["event_type"] == "file_delete"
                    else "记录的文件摘要与基线不同",
                    severity="unknown",
                    advice="请核对该变更是否获准。",
                    status="observed",
                )
            )
    result.update(
        version=digest(versions),
        changes=len(todos), state="partial" if result.get("last_event") else "unknown"
    )
    if freshness(result.get("last_event"), now) == "stale":
        result["state"] = "stale"
    return result, todos
