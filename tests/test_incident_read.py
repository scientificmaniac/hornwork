"""M1 合成数据验收。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from hornwork.auth import audit
from hornwork.incident.service import IncidentService
from hornwork.store import Store
from tests.record_helpers import RecordWebCase, T0, T1, T2, schema_state, seed_case


class IncidentReadTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "case.db")
        self.addCleanup(self.store.close)
        seed_case(self.store)
        self.service = IncidentService(self.store)

    def test_exact_event_does_not_confirm_case(self) -> None:
        self.store.audit_append(
            dict(
                case_id="C1",
                action_id="X1",
                ts=T2,
                action="fixture",
                mode="observe",
                target="hidden-target",
                result="observed",
            )
        )
        self.store.audit_append(dict(case_id="C2", action_id="X2", ts=T1, action="hidden-action"))
        self.store.insert_validation(dict(case_id="C1", run_id="unrelated", verdict="tp"))
        before = schema_state(self.store)
        changes = self.store.conn.total_changes
        detail = self.service.detail("C1")
        (candidate,) = detail["candidates"]
        self.assertEqual(candidate["event"]["event_id"], "E1")
        self.assertEqual(candidate["evidence_state"], "available")
        self.assertEqual(candidate["status"], "tentative")
        self.assertEqual(candidate["basis"], "dedup_key")
        self.assertEqual(detail["evidence"], [])
        self.assertEqual(detail["reviews"], [])
        self.assertEqual(detail["uncertainty"]["confirmed_links"], 0)
        self.assertEqual(detail["incident"]["hosts"], [])
        self.assertEqual(detail["action_count"], 1)
        self.assertCountEqual([r["kind"] for r in detail["timeline"]], ["created", "action"])
        self.assertNotIn("hidden-", json.dumps(detail))
        self.assertNotIn("hidden-", json.dumps(self.service.list()))
        self.assertEqual(schema_state(self.store), before)
        self.assertEqual(self.store.conn.total_changes, changes)

    def test_missing_no_id_invalid_payload_and_ambiguous_host(self) -> None:
        self.store.execute("DELETE FROM event")
        self.assertEqual(self.service.detail("C1")["candidates"][0]["evidence_state"], "missing")
        for value, expected in (
            ("{}", "no_event_id"),
            ('{"event_id":[]}', "no_event_id"),
            ("[]", "invalid_payload"),
            ("{bad", "invalid_payload"),
            ("A" * 1_048_577, "invalid_payload"),
        ):
            self.store.execute("UPDATE alert SET payload=?", (value,))
            (hit,) = self.service.detail("C1")["candidates"]
            self.assertEqual(hit["evidence_state"], expected)
            self.assertIsNone(hit["event"])
        payload = {"host": {"host_id": "a"}, "entity": {"host_id": "b"}}
        self.store.execute("UPDATE alert SET payload=?", (json.dumps(payload),))
        (hit,) = self.service.detail("C1")["candidates"]
        self.assertIsNone(hit["host_id"])
        self.assertTrue(hit["host_conflict"])

    def test_title_window_no_key_multiple_hosts_and_recurrence(self) -> None:
        self.store.update_case("C1", status="closed", closed_at=T0)
        self.store.insert_case(dict(case_id="C2", title="合成规则", created_at=T2))
        for i, ts in enumerate((T2, "2026-10-01T12:08:00.000Z")):
            self.store.insert_alert(
                dict(
                    alert_id=f"B{i}",
                    ts=ts,
                    rule=dict(id="R1", name="合成规则", engine="fixture"),
                    host={"host_id": "host-b"},
                )
            )
        hits = self.service.detail("C2")["candidates"]
        self.assertEqual([h["alert_id"] for h in hits], ["B0", "A1"])
        self.assertEqual([h["host_id"] for h in hits], ["host-b", "host-a"])
        self.assertTrue(all(h["basis"] == "legacy_rule_title_window" for h in hits))
        self.assertTrue(
            all(h["possible_recurrence"] for h in self.service.detail("C1")["candidates"])
        )
        self.assertEqual(self.service.detail("C2", limit=1, offset=1)["candidates"], hits[1:])
        self.store.update_case("C2", title="合成", dedup_key="")
        self.assertEqual(self.service.detail("C2")["candidates"], [])

    def test_paging_filters_and_no_per_row_query(self) -> None:
        for i in range(100):
            self.store.insert_case(dict(case_id=f"P{i:02d}", title="合成 % 标题", created_at=T0))
        statements = []
        self.store.conn.set_trace_callback(statements.append)
        page = self.service.list(limit=50, offset=1)
        self.store.conn.set_trace_callback(None)
        self.assertLessEqual(len(statements), 4)
        self.assertEqual(page["total"], 101)
        self.assertEqual(page["items"][0]["case_id"], "P99")
        self.assertEqual(self.service.list(q="%")["total"], 100)
        self.assertEqual(self.service.list(pending="no")["total"], 100)
        self.assertEqual(self.service.list(pending="yes")["total"], 1)
        self.assertEqual(self.service.list(severity="P2", since=T1, until=T2)["total"], 1)
        self.assertEqual(self.service.list(status="closed")["count"], 0)
        self.assertEqual(self.service.list(offset=105)["items"], [])
        self.assertIsNone(self.service.detail("absent"))

    def test_bounded_legacy_candidates_keep_older_dedup_match(self) -> None:
        for i in range(205):
            self.store.insert_alert(
                dict(alert_id=f"B{i:03}", ts=T2, rule=dict(id="R1", name="合成规则", engine="test"))
            )
        detail = self.service.detail("C1", limit=200)
        self.assertEqual(detail["incident"]["candidate_count"], 201)
        self.assertIn("legacy_window_limited", detail["uncertainty"]["reasons"])
        self.assertEqual(self.service.detail("C1", offset=200)["candidates"][0]["alert_id"], "A1")

    def test_action_history_order_and_unknown_time(self) -> None:
        for i, ts in enumerate((T1, T1, T2, "unknown")):
            self.store.audit_append(dict(case_id="C1", action_id=f"Z{i}", ts=ts, action="test"))
        data = self.service.detail("C1", limit=2)
        self.assertEqual(data["timeline_total"], 5)
        self.assertEqual([r["ref_id"] for r in data["timeline"]], ["Z0", "Z1"])
        end = self.service.detail("C1", limit=2, timeline_offset=4, order="desc")["timeline"]
        self.assertEqual(end[0]["ref_id"], "Z3")


class IncidentHttpTest(RecordWebCase):
    def test_http_roles_audit_and_compatibility(self) -> None:
        seed_case(self.store)
        before = schema_state(self.store)
        for path in ("/api/incidents", "/api/incidents/detail?case_id=C1"):
            self.assertEqual(self.request(path, token="")[0], 401)
            self.assertEqual(self.request(path, method="POST")[0], 405)
            self.assertEqual(self.request(path, method="HEAD"), (200, {}))
            for name in ("alice", "bob", "carol"):
                token = self._login(name)["token"]
                status, data = self.request(path, token=token)
                self.assertEqual(status, 200, data)
                self.assertNotIn("hidden-", json.dumps(data))
                row = audit.tail(self.store, name, 1)[0]
                self.assertEqual((row["event"], row["factor"]), ("console_access", "read"))
        # 登录会额外产生 logon 事件，按既有类型过滤契约核对合成原始事件。
        for resource in ("cases", "alerts", "events?type=file_modify"):
            status, data = self.request("/api/" + resource)
            self.assertEqual((status, data["count"]), (200, 1))
        self.assertEqual(schema_state(self.store), before)

    def test_http_validation_and_empty_page(self) -> None:
        self.assertEqual(self.request("/api/incidents?limit=999")[1]["limit"], 200)
        self.assertEqual(self.request("/api/incidents")[1]["items"], [])
        self.assertEqual(self.request("/api/incidents/detail?case_id=X")[0], 404)
        for query in (
            "/detail",
            "?status=x",
            "?limit=inf",
            "?offset=-1",
            "?since=not-a-date",
            "?since=2026-11-01&until=2026-10-01",
            "?pending=maybe",
        ):
            code, data = self.request("/api/incidents" + query)
            self.assertEqual(code, 400)
            self.assertIn("retryable", data)
