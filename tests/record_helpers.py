"""业务记录集成测试，仅使用隔离的 SQLite、回环 HTTP 和合成用户。"""

from __future__ import annotations

import http.client
import json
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
    store.insert_event(
        dict(
            event_id="E1",
            ts=T0,
            event_type="file_modify",
            source_layer="host",
            host={"host_id": "host-a"},
            raw={"comment": "hidden-raw"},
        )
    )
    store.insert_alert(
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
