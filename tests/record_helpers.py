"""业务记录集成测试，仅使用隔离的 SQLite、回环 HTTP 和合成用户。"""

from __future__ import annotations

import http.client
import json
import os
import secrets
from contextlib import ExitStack
from unittest.mock import patch

from hornwork.store import Store
from hornwork.web import WebServer
from tests.test_console_access import ConsoleAccessBase

T0 = "2026-10-01T12:00:00.000Z"
T1 = "2026-10-01T12:01:00.000Z"
T2 = "2026-10-01T12:02:00.000Z"


def seed_case(store: Store) -> None:
    """一条告警精确引用事件，工单只有相同去重键。"""
    inserted = store.insert_event(
        dict(
            event_id="E1",
            ts=T0,
            event_type="file_modify",
            source_layer="host",
            host={"host_id": "host-a"},
            raw={"comment": "hidden-raw"},
        )
    )
    if not inserted:
        raise AssertionError("合成事件创建失败")
    inserted = store.insert_alert(
        dict(
            alert_id="A1",
            event_id="E1",
            ts=T1,
            dedup_key="one",
            level=10,
            rule=dict(id="R1", engine="fixture", version="1", name="合成规则"),
            entity={"host_id": "host-a"},
            raw="hidden-payload",
        )
    )
    if not inserted:
        raise AssertionError("合成告警创建失败")
    store.insert_case(
        dict(case_id="C1", title="[合成规则] 工单", dedup_key="one", severity="P2", created_at=T2)
    )


def schema_state(store: Store) -> tuple:
    """比较表、视图、索引和原始 DDL。"""
    return (
        sorted(store.query("PRAGMA table_list"), key=lambda r: r["name"]),
        store.query("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name"),
    )


class RecordWebCase(ConsoleAccessBase):
    """复用既有多角色夹具，拦截执行模块和子进程。"""

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch.dict(os.environ, {"HORNWORK_HARDEN_DIR": str(self.tmp / "harden")}))
        self.cfg["web"].update(enabled=True, bind="127.0.0.1", port=0, token=secrets.token_hex(16))
        self.server = WebServer(self.cfg, self.store, auth_engine=self.eng)
        self.server.start()
        stack = ExitStack()
        self.addCleanup(stack.close)
        for name in (
            "hornwork.scan.runner.ScanRunner.run_plan",
            "hornwork.scan.runner.ScanRunner.run_adhoc",
            "hornwork.harden.executor.apply_plan",
            "hornwork.respond.actions.ActionExecutor.execute",
            "hornwork.verify.forensics.Forensics.collect",
            "subprocess.Popen",
        ):
            guard = stack.enter_context(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(guard.assert_not_called)

    def tearDown(self) -> None:
        try:
            self.server.stop()
        finally:
            super().tearDown()

    def request(
        self, path: str, *, token: str | None = None, method: str = "GET", body: dict | None = None
    ) -> tuple[int, dict]:
        """默认使用仅在本测试有效的静态通道，空字符串表示未认证。"""
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=5)
        headers = {"Connection": "close", "User-Agent": "Python-urllib"}
        if token is None:
            token = self.server.token
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read() or b"{}")
        finally:
            conn.close()


def seed_posture(store: Store, cfg: dict) -> tuple[str, str]:
    """两台台账资产和两期已完成的合成记录。无任何执行器调用。"""
    from datetime import datetime, timedelta, timezone

    from hornwork import schema
    from hornwork.scan.store import init_schema
    from tests.test_scan_report import add_asset, add_finding, add_item, add_snapshot, add_task

    init_schema(store)
    cfg["general"].update(host_id="host-a", hostname="node-a")
    add_asset(store, "A", "192.0.2.1", "server", hostname="node-a")
    add_asset(store, "B", "192.0.2.2", "server", hostname="node-b")
    store.execute("UPDATE asset SET is_self=1, cred_ref='hidden-name' WHERE asset_id='A'")
    store.execute("INSERT INTO cve_cache (cve_id,cpe23) VALUES ('fixture','fixture')")
    now = datetime.now(timezone.utc)
    first, second = (schema.to_utc(now - timedelta(days=d)) for d in (2, 1))
    for snap, ts in (("S1", first), ("S2", second)):
        add_snapshot(store, snap, ts, run_id=snap)
        checkpoint = {
            "domains": {f"D{i}": {"status": "done"} for i in range(1, 7)},
            "engines": {"fixture": {"status": "done"}},
        }
        add_task(store, "T" + snap, "A", snap, checkpoint, started_at=ts, run_id=snap)
        store.execute("UPDATE scan_task SET finished_at=? WHERE snapshot_id=?", (ts, snap))
        add_item(store, snap, "A", "same", "config", "example-1", severity="中")
        add_item(
            store,
            snap,
            "A",
            "back",
            "config",
            "example-2",
            severity="高",
            status="fixed" if snap == "S1" else "reopened",
        )
        add_item(store, snap, "A", "fact", "port", "example-3")
    add_item(store, "S1", "A", "removed", "config", "example-4", severity="高")
    add_item(store, "S2", "A", "added", "config", "example-5", severity="低")
    store.execute(
        "INSERT INTO scan_diff_stat(cur,prev,new,fixed,persisting,regressed)"
        " VALUES ('S2','S1',99,99,99,99)"
    )
    for code, name, severity, state in (
        ("same", "配置复核", "中", "confirmed"),
        ("back", "回归记录", "高", "reopened"),
        ("added", "新记录", "低", "new"),
        ("removed", "已处理", "高", "fixed"),
        ("noise", "误报", "严重", "false_positive"),
    ):
        add_finding(
            store,
            code,
            "A",
            code,
            "config",
            code,
            title=name,
            severity=severity,
            snapshot_id="S2",
            status=state,
            evidence={"advice": "核对变更单", "raw": "hidden-data"},
        )
    add_finding(store, "fact", "A", "fact", "component", "example", severity="严重")
    store.execute("UPDATE scan_finding SET last_seen=?,updated_at=?", (second, second))
    return first, second
