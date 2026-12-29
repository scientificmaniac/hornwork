"""M3 人工关联、状态历史、复查及授权验收。只使用合成记录，不调用执行器。"""

from __future__ import annotations

import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hornwork.auth import audit
from hornwork.incident.service import IncidentService
from hornwork.incident.store import ensure_incident_schema
from hornwork.incident.write import IncidentWriter
from hornwork.records import RecordError
from hornwork.respond.actions import compute_hash, verify_chain
from hornwork.respond.case import CaseManager
from hornwork.store import Store
from tests.record_helpers import RecordWebCase, T1, T2, seed_case

LINK = dict(
    case_id="C1",
    ref_id="A1",
    ref_type="alert",
    role="supporting_alert",
    reason="人工核对工单与告警",
)
REVIEW = dict(case_id="C1", outcome="inconclusive", summary="需要补充证据", next_due="2030-01-01")


class IncidentWriteTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "case.db")
        self.addCleanup(self.store.close)
        seed_case(self.store)
        self.writer = IncidentWriter(self.store, "reviewer")
        self.service = IncidentService(self.store)

    def assert_error(self, code: int, action: str, body: dict) -> None:
        with self.assertRaises(RecordError) as error:
            self.writer.apply(action, body)
        self.assertEqual(error.exception.status, code)

    def test_manual_confirmation_pruning_and_reversal(self) -> None:
        case = self.store.get_case("C1")
        self.assertEqual(self.service.list(pending="yes")["total"], 1)
        request = {**LINK, "request_id": "req-1"}
        res = self.writer.apply("confirm", request)
        self.assertTrue(res["changed"])
        self.assertFalse(self.writer.apply("confirm", request)["changed"])
        self.assertFalse(self.writer.apply("confirm", LINK)["changed"])
        self.assert_error(409, "confirm", {**request, "reason": "更改内容"})
        self.assert_error(409, "reject", LINK)
        self.assertEqual(self.service.list(pending="yes")["total"], 0)
        detail = self.service.detail("C1")
        self.assertEqual(detail["incident"], self.service.list()["items"][0])
        self.assertEqual(
            (detail["incident"]["alert_count"], detail["incident"]["event_count"]), (1, 1)
        )
        self.assertEqual(detail["incident"]["hosts"], ["host-a"])
        self.assertEqual(detail["uncertainty"]["level"], "strong")
        self.assertEqual(detail["candidates"], [])
        self.assertEqual(
            [r["kind"] for r in detail["timeline"]], ["event", "alert", "created", "link_change"]
        )
        self.assertEqual(detail["evidence"][0]["link_id"], res["link_id"])
        self.assertEqual(detail["evidence"][0]["actor"], "reviewer")
        row = self.store.query_one("SELECT * FROM case_link")
        self.assertEqual((row["created_by"], row["confirmed_by"]), ("reviewer", "reviewer"))
        self.assertEqual(row["candidate_basis"], "dedup_key")
        self.assertNotIn("hidden-", row["evidence_snapshot"])
        self.assertLessEqual(len(row["evidence_snapshot"].encode()), 16384)
        self.store.execute("DELETE FROM event WHERE event_id='E1'")
        detail = self.service.detail("C1")
        self.assertEqual(detail["incident"]["event_count"], 0)
        self.assertEqual(detail["evidence"][0]["evidence_state"], "missing")
        self.assertIsNone(detail["evidence"][0]["event"])
        self.assertEqual(detail["evidence"][0]["event_type"], "file_modify")
        self.assertEqual(detail["uncertainty"]["level"], "partial")
        self.assertNotIn("event", [r["kind"] for r in detail["timeline"]])
        revoke = dict(link_id=res["link_id"], reason="人工纠正")
        self.assert_error(409, "revoke", {**revoke, "case_id": "other"})
        self.assertTrue(self.writer.apply("revoke", revoke)["changed"])
        self.assertFalse(self.writer.apply("revoke", revoke)["changed"])
        self.assertFalse(self.writer.apply("confirm", request)["changed"])
        detail = self.service.detail("C1")
        self.assertEqual(len(detail["candidates"]), 1)
        self.assertEqual(detail["evidence"], [])
        self.assertEqual(
            [r["kind"] for r in detail["timeline"]], ["created", "link_change", "link_change"]
        )
        row = self.store.query_one("SELECT * FROM case_link")
        self.assertEqual(
            (row["status"], row["revoked_by"], row["revoke_reason"]),
            ("revoked", "reviewer", "人工纠正"),
        )
        self.assertEqual(self.store.get_case("C1"), case)

    def test_reject_legacy_and_withdraw_then_confirm(self) -> None:
        self.store.update_case("C1", dedup_key="")
        self.assertEqual(
            self.service.detail("C1")["candidates"][0]["basis"], "legacy_rule_title_window"
        )
        link = self.writer.apply("reject", LINK)
        self.assertFalse(self.writer.apply("reject", LINK)["changed"])
        self.assert_error(409, "confirm", LINK)
        detail = self.service.detail("C1")
        self.assertEqual(detail["evidence"] + detail["candidates"], [])
        self.assertEqual(detail["rejected_total"], 1)
        self.assertEqual(detail["rejected"][0]["actor"], "reviewer")
        self.assertEqual(self.service.list(pending="no")["total"], 1)
        self.writer.apply("revoke", dict(link_id=link["link_id"], reason="复核后撤销"))
        self.writer.apply("confirm", LINK)
        self.assertEqual(self.service.detail("C1")["incident"]["alert_count"], 1)
        self.assertEqual(len(self.store.query("SELECT * FROM case_link")), 2)

    def test_primary_unique_duplicate_event_and_independent_paging(self) -> None:
        self.assertTrue(
            self.store.insert_alert(
                dict(
                    alert_id="A2",
                    event_id="E1",
                    dedup_key="one",
                    ts=T2,
                    rule={"id": "R2", "engine": "fixture"},
                )
            )
        )
        self.writer.apply("confirm", {**LINK, "role": "trigger_alert"})
        self.assert_error(409, "confirm", {**LINK, "ref_id": "A2", "role": "trigger_alert"})
        self.writer.apply("confirm", {**LINK, "ref_id": "A2"})
        first = self.service.detail("C1", limit=1)
        self.assertEqual(first["evidence"][0]["role"], "trigger_alert")
        self.assertEqual(first["incident"]["event_count"], 1)
        self.assertEqual(first["incident"]["alert_count"], 2)
        second = self.service.detail("C1", limit=1, evidence_offset=1, timeline_offset=99)
        self.assertEqual(second["evidence"][0]["alert_id"], "A2")
        self.assertEqual(second["timeline_total"], 6)
        self.assertEqual(second["timeline"], [])
        self.assertEqual(
            [r["kind"] for r in self.service.detail("C1")["timeline"]].count("event"), 1
        )

    def test_illegal_fields_and_non_candidates_are_not_linked(self) -> None:
        self.assertTrue(
            self.store.insert_alert(
                dict(alert_id="other", ts=T2, rule={"id": "R3", "engine": "fixture"})
            )
        )
        for change in (
            {"actor": "alice"},
            {"ref_type": "event"},
            {"reason": " "},
            {"role": "host"},
            {"reason": "x" * 1001},
            {"ref_id": []},
            {"request_id": " "},
            {"reason": "\ud800"},
        ):
            self.assert_error(400, "confirm", {**LINK, **change})
        self.assert_error(404, "reject", {**LINK, "case_id": "other"})
        self.assert_error(409, "confirm", {**LINK, "ref_id": "other"})
        self.assert_error(409, "reject", {**LINK, "ref_id": "gone"})
        self.assert_error(404, "revoke", {"link_id": "gone", "reason": "test"})
        self.assertIsNone(self.store.get_meta("incident.schema_version"))

    def test_ambiguous_identity_and_missing_reference_stay_partial(self) -> None:
        self.store.execute(
            "UPDATE alert SET payload=?",
            (
                json.dumps(
                    {"event_id": "gone", "host": {"host_id": "h1"}, "entity": {"host_id": "h2"}}
                ),
            ),
        )
        self.writer.apply("confirm", LINK)
        row = self.service.detail("C1")
        self.assertEqual(row["uncertainty"]["level"], "partial")
        self.assertEqual(row["incident"]["hosts"], [])
        self.assertEqual(row["incident"]["event_count"], 0)
        self.assertTrue(row["evidence"][0]["host_conflict"])
        self.store.execute("DELETE FROM alert WHERE alert_id='A1'")
        row = self.service.detail("C1")
        self.assertFalse(row["evidence"][0]["alert_available"])
        self.assertIn("alert_unavailable", row["uncertainty"]["reasons"])

    def test_state_machine_reopen_conflict_and_manager_history(self) -> None:
        manager = CaseManager(self.store)
        self.assertFalse(manager.update("C1", status="invalid"))
        self.assertIsNone(self.store.get_meta("incident.schema_version"))
        self.assertTrue(manager.update("C1", status="investigating"))
        self.assertTrue(manager.update("C1", status="contained"))
        self.assertFalse(manager.update("C1", status="open"))
        self.assert_error(400, "status", dict(case_id="C1", status="invalid", reason="x"))
        self.assert_error(
            409, "status", dict(case_id="C1", status="closed", expected_status="open", reason="x")
        )
        close = dict(
            case_id="C1",
            status="closed",
            verdict="tp",
            expected_status="contained",
            reason="复核完毕",
            request_id="c",
        )
        self.writer.apply("status", close)
        closed = manager.get("C1")
        self.assertTrue(closed["closed_at"])
        self.assertEqual(closed["verdict"], "tp")
        self.assertFalse(self.writer.apply("status", close)["changed"])
        self.assert_error(409, "status", dict(case_id="C1", status="contained", reason="非法流转"))
        self.assertEqual(self.service.detail("C1")["timeline_total"], 4)
        self.writer.apply("status", dict(case_id="C1", status="open", reason="重开复核"))
        self.assertFalse(self.writer.apply("status", close)["changed"])
        self.assertIsNone(manager.get("C1")["closed_at"])
        steps = self.store.query("SELECT * FROM case_timeline ORDER BY id")
        self.assertEqual(
            [json.loads(r["payload"])["changes"]["status"][1] for r in steps],
            ["investigating", "contained", "closed", "open"],
        )
        self.assertEqual([r["actor"] for r in steps], ["__system__"] * 2 + ["reviewer"] * 2)
        self.assertEqual(self.service.detail("C1")["timeline_total"], 5)

    def test_reviews_notes_integrity_and_existing_action_chain(self) -> None:
        prev = ""
        for i in range(2):
            rec = dict(
                case_id="C1",
                actor="fixture",
                action_id=f"X{i}",
                ts=T2,
                action="fixture",
                target="hidden-target",
                mode="observe",
                result="observed",
                prev_hash=prev,
            )
            rec["hash"] = prev = compute_hash(prev, rec)
            self.store.audit_append(rec)
        chain = self.store.audit_rows()
        self.assertEqual(verify_chain(chain), (True, None))
        before = self.store.get_case("C1")
        refs = [dict(ref_type="alert", ref_id="A1"), dict(ref_type="event", ref_id="E1")]
        self.assert_error(409, "reviews", {**REVIEW, "evidence_refs": refs})
        self.writer.apply("confirm", LINK)
        for change in (
            {"outcome": "pass"},
            {"summary": ""},
            {"next_due": "yesterday"},
            {"evidence_refs": [{}]},
        ):
            self.assert_error(400, "reviews", {**REVIEW, **change})
        note = dict(case_id="C1", kind="decision", summary="决策记录", refs=refs)
        self.assertTrue(self.writer.apply("notes", note)["changed"])
        self.assertFalse(self.writer.apply("notes", note)["changed"])
        req = {**REVIEW, "evidence_refs": refs}
        self.assertTrue(self.writer.apply("reviews", req)["changed"])
        self.assertFalse(self.writer.apply("reviews", req)["changed"])
        self.writer.apply("reviews", {**REVIEW, "outcome": "confirmed"})
        detail = self.service.detail("C1", limit=1, review_offset=1)
        self.assertEqual(detail["review_total"], 2)
        self.assertEqual(detail["reviews"][0]["evidence_refs"], refs)
        self.assertEqual(detail["reviews"][0]["actor"], "reviewer")
        self.assertEqual(self.store.get_case("C1"), before)
        self.assertEqual(self.store.audit_rows(), chain)
        self.assertEqual(verify_chain(self.store.audit_rows()), (True, None))
        self.assertNotIn("hidden-", json.dumps(self.service.detail("C1")))

    def test_simultaneous_requests_are_serialized(self) -> None:
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(
                    lambda i: self.writer.apply("confirm", {**LINK, "request_id": str(i)}),
                    range(10),
                )
            )
        self.assertEqual(sum(r["changed"] for r in results), 1)
        self.assertEqual(len({r["link_id"] for r in results}), 1)
        self.assertEqual(len(self.store.query("SELECT * FROM case_timeline")), 1)
        self.assertEqual(self.store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_control_handler_and_verdict_only_keep_original_close_time(self) -> None:
        # 只直接调用工单更新处理函数，使用替身对象，不启动守护进程或执行流程。
        from hornwork.daemon import HornworkDaemon

        handler = SimpleNamespace(cases=CaseManager(self.store))
        reply = HornworkDaemon._h_case_update(handler, {"case_id": "C1", "status": "closed"})
        self.assertTrue(reply["ok"])
        self.store.execute("UPDATE case_ SET closed_at=? WHERE case_id='C1'", (T1,))
        self.writer.apply(
            "status", dict(case_id="C1", status="closed", verdict="fp", reason="复核修订")
        )
        self.assertEqual(self.store.get_case("C1")["closed_at"], T1)
        self.assertEqual(len(self.store.query("SELECT * FROM case_timeline")), 2)

    def test_automatic_case_reuse_does_not_decide_or_migrate(self) -> None:
        manager = CaseManager(self.store)
        self.assertEqual(manager.create_from_alert(dict(dedup_key="one"))["case_id"], "C1")
        self.assertIsNone(self.store.get_meta("incident.schema_version"))
        ensure_incident_schema(self.store)
        self.assertEqual(manager.create_from_alert(dict(dedup_key="one"))["case_id"], "C1")
        self.assertEqual(self.store.query("SELECT * FROM case_link"), [])
        self.assertEqual(self.service.detail("C1")["incident"]["alert_count"], 0)


class IncidentHttpWriteTest(RecordWebCase):
    def setUp(self) -> None:
        super().setUp()
        seed_case(self.store)

    def test_roles_loa_write_audit_and_input_validation(self) -> None:
        viewer = self._login("carol", loa3=True)["token"]
        limited = self._login("bob")["token"]
        operator = self._login("bob", loa3=True)["token"]
        admin = self._login("alice", loa3=True)["token"]
        prefix = "/api/incidents/"
        for path in ("links", "links/reject", "links/revoke", "status", "notes", "reviews"):
            self.assertEqual(self.request(prefix + path)[0], 405)
            for token, code in (("", 401), (viewer, 403), (limited, 403)):
                self.assertEqual(
                    self.request(prefix + path, token=token, method="POST", body={})[0], code
                )
        self.assertIsNone(self.store.get_meta("incident.schema_version"))

        def post(path: str, body: dict, token: str = operator) -> tuple[int, dict]:
            return self.request(prefix + path, token=token, method="POST", body=body)

        self.assertEqual(post("links", {**LINK, "actor": "alice"})[0], 400)
        code, result = post("links", LINK)
        self.assertEqual(code, 200, result)
        self.assertEqual(
            self.store.query_one("SELECT created_by FROM case_link")["created_by"], "bob"
        )
        self.assertEqual(post("links/reject", LINK)[0], 409)
        self.assertEqual(
            post("links/revoke", dict(link_id=result["link_id"], reason="撤销"))[0], 200
        )
        self.assertEqual(post("links/reject", LINK)[0], 200)
        self.assertEqual(post("notes", dict(case_id="C1", summary="备注"))[0], 200)
        self.assertEqual(
            post("status", dict(case_id="C1", status="contained", reason="确认"))[0], 200
        )
        self.assertEqual(post("reviews", REVIEW, admin)[0], 200)
        for name in ("bob", "alice"):
            row = audit.tail(self.store, name, 1)[0]
            self.assertEqual(
                (row["event"], row["factor"], row["result"]), ("console_access", "write", "allow")
            )
        code, data = self.request(prefix + "detail?case_id=C1", token=viewer)
        self.assertEqual((code, data["reviews"][0]["actor"]), (200, "alice"))
        self.assertEqual(self.request("/api/cases")[1]["items"][0]["status"], "contained")
        for key in ("evidence_offset", "review_offset", "rejected_offset"):
            self.assertEqual(self.request(prefix + "detail?case_id=C1&" + key + "=-1")[0], 400)

    def test_static_and_loopback_actor(self) -> None:
        body = dict(case_id="C1", summary="业务备注")
        self.assertEqual(self.request("/api/incidents/notes", method="POST", body=body)[0], 200)
        with patch.object(self.server, "token", ""):
            self.assertEqual(
                self.request("/api/incidents/notes", method="POST", token="", body=body)[0], 200
            )
        actors = self.store.query("SELECT actor FROM case_timeline ORDER BY id")
        self.assertEqual([r["actor"] for r in actors], ["__token__", "__loopback__"])

    def test_audit_or_storage_failure_does_not_save(self) -> None:
        token = self._login("bob", loa3=True)["token"]
        with patch("hornwork.auth.audit.append", side_effect=RuntimeError("fixture")):
            code, _ = self.request("/api/incidents/links", token=token, method="POST", body=LINK)
            self.assertEqual(code, 500)
        self.assertIsNone(self.store.get_meta("incident.schema_version"))
        ensure_incident_schema(self.store)
        self.store.execute("""CREATE TRIGGER fail BEFORE INSERT ON case_timeline
            BEGIN SELECT raise(ABORT,'hidden-error'); END""")
        code, data = self.request("/api/incidents/links", token=token, method="POST", body=LINK)
        self.assertEqual(code, 503)
        self.assertTrue(data["retryable"])
        self.assertNotIn("hidden-", json.dumps(data))
        self.assertEqual(self.store.query("SELECT * FROM case_link"), [])
