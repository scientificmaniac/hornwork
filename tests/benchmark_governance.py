"""Run with python -m tests.benchmark_governance. Only touches a temporary synthetic store."""

import os
import statistics
import tempfile
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from hornwork.posture.service import PostureService
from hornwork.posture.store import apply
from hornwork.posture.workbench import queue
from hornwork.store import Store
from tests.record_helpers import seed_posture


def benchmark(root):
    cfg = {"general": {"data_dir": str(root), "profile": "lite"}}
    store = Store(root / "synthetic.db")
    try:
        seed_posture(store, cfg)
        with store.transaction() as db:
            db.executemany(
                "INSERT INTO asset(asset_id,ip,hostname) VALUES (?,?,?)",
                (
                    (str(i), f"2001:db8::{i:x}", f"host-{i}.example")
                    for i in range(1, 999)
                ),
            )
            db.executemany(
                """INSERT INTO scan_finding(finding_id,asset_id,finding_key,kind,check_id,status,severity,last_seen)
                VALUES (?,?,?,'config','fixture','confirmed','medium',?)""",
                (
                    (f"fixture-{i}", str(1 + i % 998), str(i), "2026-01-01T00:00:00Z")
                    for i in range(10000)
                ),
            )
        for name, call in (
            ("page20", lambda: PostureService(store, cfg).list()),
            ("queue5", lambda: queue(store, cfg, "assets", 5, 0)),
            (
                "refresh",
                lambda: apply(store, cfg, "fixture", "refresh", {"asset_id": "A"}),
            ),
        ):
            call()
            samples = []
            for _ in range(20):
                start = perf_counter()
                call()
                samples.append(1000 * (perf_counter() - start))
            print(
                f"{name} median={statistics.median(samples):.1f} ms p95={sorted(samples)[18]:.1f} ms"
            )
        assert store.query_one("SELECT count(*) n FROM posture_snapshot")["n"] == 1
        assert store.query_one("PRAGMA integrity_check")["integrity_check"] == "ok"
    finally:
        store.close()


if __name__ == "__main__":
    with (
        tempfile.TemporaryDirectory() as tmp,
        patch.dict(os.environ, HORNWORK_HARDEN_DIR=str(Path(tmp) / "harden")),
    ):
        benchmark(Path(tmp))
