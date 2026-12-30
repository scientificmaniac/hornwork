"""M1–M3 业务一致性回归：实际时间排序、可信覆盖、身份冲突与幂等回执。"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from hornwork.incident.service import IncidentService
from hornwork.incident.write import IncidentWriter
from hornwork.posture.service import PostureService
from hornwork.records import RecordError
from hornwork.respond.case import CaseManager
from hornwork.store import Store
from tests.record_helpers import T2, seed_case, seed_posture
from tests.test_scan_report import add_item, add_task

LINK = dict(
    case_id="C1",
    ref_id="A1",
    ref_type="alert",
    role="supporting_alert",
    reason="人工核对工单与告警",
)


class TimelineConsistencyTest(unittest.TestCase):
    """问题1：不同精度/时区的时间戳必须按实际时间值排序与比较。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "case.db")
        self.addCleanup(self.store.close)
        seed_case(self.store)
        self.service = IncidentService(self.store)

    def test_list_order_actual_time_and_since_filter(self) -> None:
        # 字典序下 "Z" > "."，旧实现会把整秒的 CP 排在更晚的 CF 前面。
        self.store.insert_case(
            dict(case_id="CP", title="整秒", dedup_key="", created_at="2026-10-01T12:02:01Z")
        )
        self.store.insert_case(
            dict(
                case_id="CF",
                title="毫秒",
                dedup_key="",
                created_at="2026-10-01T12:02:01.500Z",
            )
        )
        self.store.insert_case(
            dict(
                case_id="CT",
                title="带时区",
                dedup_key="",
                # 实际为 12:02:02.250Z，比 CF 晚 0.75 秒。
                created_at="2026-10-01T20:02:02.250+08:00",
            )
        )
        items = self.service.list(limit=10)["items"]
        self.assertEqual([item["case_id"] for item in items[:4]], ["CT", "CF", "CP", "C1"])
        # since 允许非整秒输入，应按实际时间筛出 CF/CT，而不是按字符串筛。
        filtered = self.service.list(since="2026-10-01T12:02:01.400Z")["items"]
        self.assertEqual([item["case_id"] for item in filtered], ["CT", "CF"])
        until = self.service.list(
            since="2026-10-01T12:02:01Z", until="2026-10-01T12:02:01.500Z"
        )["items"]
        self.assertEqual([item["case_id"] for item in until], ["CF", "CP"])

    def test_timeline_order_and_latest_activity_use_actual_time(self) -> None:
        for action_id, ts in (
            ("Z0", "2026-10-01T12:04:00Z"),
            ("Z1", "2026-10-01T12:04:00.750Z"),
        ):
            self.store.audit_append(
                dict(case_id="C1", action_id=action_id, ts=ts, action="fixture")
            )
        detail = self.service.detail("C1")
        self.assertEqual(
            detail["incident"]["latest_activity"], "2026-10-01T12:04:00.750Z"
        )
        action_ids = [
            row["ref_id"] for row in detail["timeline"] if row["ref_id"] in ("Z0", "Z1")
        ]
        self.assertEqual(action_ids, ["Z0", "Z1"])
        desc = self.service.detail("C1", order="desc")["timeline"]
        self.assertEqual(
            [row["ref_id"] for row in desc if row["ref_id"] in ("Z0", "Z1")], ["Z1", "Z0"]
        )
        listed = self.service.list(q="C1")["items"][0]
        self.assertEqual(listed["latest_activity"], "2026-10-01T12:04:00.750Z")

    def test_resolver_candidate_order_window_and_recurrence(self) -> None:
        self.store.update_case("C1", status="closed", closed_at="2026-10-01T12:02:00.500Z")
        self.store.insert_case(dict(case_id="C2", title="合成规则", dedup_key="", created_at=T2))
        self.store.update_case("C2", status="closed", closed_at="2026-10-01T12:02:00.500Z")
        for alert_id, ts in (
            ("B0", "2026-10-01T12:02:00Z"),
            ("B1", "2026-10-01T12:02:00.750Z"),
        ):
            self.store.insert_alert(
                dict(
                    alert_id=alert_id,
                    ts=ts,
                    rule=dict(id="R1", name="合成规则", engine="fixture"),
                    host={"host_id": "host-b"},
                )
            )
        hits = self.service.detail("C2")["candidates"]
        ids = [hit["alert_id"] for hit in hits]
        self.assertLess(ids.index("B1"), ids.index("B0"))
        recurrence = {hit["alert_id"]: hit["possible_recurrence"] for hit in hits}
        self.assertFalse(recurrence["B0"])  # 实际早于关闭时间
        self.assertTrue(recurrence["B1"])  # 实际晚于关闭时间


class PostureConsistencyTest(unittest.TestCase):
    """问题2/3：可信证据覆盖与任务完成率分离，身份冲突规则与归属判断一致。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = {"general": {"data_dir": tmp.name}}
        self.enterContext(
            patch.dict(os.environ, {"HORNWORK_HARDEN_DIR": str(self.root / "harden")})
        )
        self.store = Store(self.root / "fixture.db")
        self.addCleanup(self.store.close)

    def service(self, now: datetime | None = None) -> PostureService:
        return PostureService(self.store, self.cfg, now=now)

    def test_unknown_snapshot_item_revokes_trusted_coverage_only(self) -> None:
        seed_posture(self.store, self.cfg)
        add_item(self.store, "S2", "A", "mystery", "alien", "unknown-evidence")
        svc = self.service()
        detail = svc.detail("A")
        scan = detail["sources"]["scan"]
        self.assertEqual(scan["state"], "partial")
        self.assertEqual(detail["coverage"], 0)
        self.assertEqual(detail["task_completion_rate"], 1)
        self.assertEqual(scan["task_completion_rate"], 1)
        self.assertEqual(detail["overall"], "unknown")
        self.assertEqual((detail["delta"]["state"], detail["delta"]["fixed"]), ("partial", 0))
        self.assertEqual(detail["delta"]["unverified"], 1)
        history = svc.history("A")
        latest = history["items"][0]
        self.assertEqual(latest["snapshot_id"], "S2")
        self.assertEqual((latest["state"], latest["coverage"]), ("partial", 0))
        self.assertEqual(latest["task_completion_rate"], 1)

    def test_missing_snapshot_item_table_not_reported_as_full_coverage(self) -> None:
        seed_posture(self.store, self.cfg)
        self.store.execute("DROP TABLE scan_snapshot_item")
        svc = self.service()
        detail = svc.detail("A")
        self.assertEqual(detail["sources"]["scan"]["state"], "partial")
        self.assertEqual(detail["coverage"], 0)
        self.assertEqual(detail["task_completion_rate"], 1)
        history = svc.history("A")
        self.assertEqual((history["items"][0]["state"], history["items"][0]["coverage"]), ("partial", 0))
        self.assertEqual(history["items"][0]["task_completion_rate"], 1)

    def test_failed_engine_or_partial_task_keeps_declared_completion(self) -> None:
        seed_posture(self.store, self.cfg)
        doc = {
            "domains": {f"D{i}": {"status": "done"} for i in range(1, 7)},
            "engines": {"fixture": {"status": "error"}},
        }
        self.store.execute(
            "UPDATE scan_task SET checkpoint=? WHERE snapshot_id='S2'", (json.dumps(doc),)
        )
        a = self.service().detail("A")
        self.assertEqual(a["sources"]["scan"]["state"], "partial")
        self.assertEqual((a["coverage"], a["task_completion_rate"]), (0, 1))
        # 任务状态仍未完成时同样不能把声明完成的域当成可信覆盖。
        self.store.execute("UPDATE scan_task SET status='partial' WHERE snapshot_id='S2'")
        self.store.execute(
            "UPDATE scan_task SET checkpoint=? WHERE snapshot_id='S2'",
            (json.dumps({"domains": {f"D{i}": {"status": "done"} for i in range(1, 7)},
                         "engines": {"fixture": {"status": "done"}}}),),
        )
        a = self.service().detail("A")
        self.assertEqual(a["sources"]["scan"]["state"], "partial")
        self.assertEqual((a["coverage"], a["task_completion_rate"]), (0, 1))

    def test_history_ranking_and_last_success_use_actual_time(self) -> None:
        seed_posture(self.store, self.cfg)
        now = datetime.now(timezone.utc)
        base = (now - timedelta(hours=2)).replace(microsecond=0)
        plain = base.strftime("%Y-%m-%dT%H:%M:%SZ")
        frac = base.strftime("%Y-%m-%dT%H:%M:%S") + ".500Z"
        for snap, ts in (("S1", plain), ("S2", frac)):
            self.store.execute("UPDATE scan_snapshot SET ts=? WHERE snapshot_id=?", (ts, snap))
            self.store.execute(
                "UPDATE scan_task SET started_at=?, finished_at=? WHERE snapshot_id=?",
                (ts, ts, snap),
            )
        svc = self.service(now=now)
        detail = svc.detail("A")
        self.assertEqual(detail["sources"]["scan"]["snapshot_id"], "S2")
        self.assertEqual(detail["last_success"], frac)
        self.assertEqual(detail["coverage"], 1)
        history = svc.history("A")
        self.assertEqual([row["snapshot_id"] for row in history["items"]], ["S2", "S1"])

    def test_unmatched_task_later_by_value_is_flagged(self) -> None:
        seed_posture(self.store, self.cfg)
        now = datetime.now(timezone.utc)
        base = (now - timedelta(hours=1)).replace(microsecond=0)
        plain = base.strftime("%Y-%m-%dT%H:%M:%SZ")
        frac = base.strftime("%Y-%m-%dT%H:%M:%S") + ".500Z"
        self.store.execute("UPDATE scan_snapshot SET ts=? WHERE snapshot_id='S2'", (plain,))
        self.store.execute(
            "UPDATE scan_task SET started_at=?, finished_at=? WHERE snapshot_id='S2'",
            (plain, plain),
        )
        add_task(self.store, "T-ghost", "A", None, {}, started_at=frac)
        self.store.execute(
            "UPDATE scan_task SET finished_at=? WHERE task_id='T-ghost'", (frac,)
        )
        detail = self.service(now=now).detail("A")
        self.assertIn("task_without_snapshot", detail["uncertainty"]["reasons"])
        self.assertEqual(detail["sources"]["scan"]["state"], "unknown")
        self.assertEqual(detail["coverage"], 0)

    def test_cross_namespace_alias_collision_marks_all_assets_unresolved(self) -> None:
        seed_posture(self.store, self.cfg)
        svc = self.service()
        self.assertEqual(svc.identity.resolve("host-a"), "A")
        self.assertEqual(svc.identity.resolve("NODE-B."), "B")
        # A 以本机 host_id=host-a 归属；B 的 hostname 规范化为 host-a 后跨命名空间撞名。
        self.store.execute("UPDATE asset SET hostname=? WHERE asset_id='B'", ("HOST-A.",))
        svc = self.service()
        self.assertIsNone(svc.identity.resolve("host-a"))
        self.assertIsNone(svc.identity.resolve("HOST-A."))
        a, b = svc.detail("A"), svc.detail("B")
        self.assertEqual(a["sources"]["identity"]["state"], "identity_unresolved")
        self.assertEqual(b["sources"]["identity"]["state"], "identity_unresolved")
        self.assertEqual(
            set(a["sources"]["identity"]["conflicts"]) | set(b["sources"]["identity"]["conflicts"]),
            {"host_id", "hostname"},
        )
        self.assertEqual((a["coverage"], b["coverage"]), (0, 0))
        self.assertEqual((a["overall"], b["overall"]), ("unknown", "unknown"))


class IdempotentReceiptTest(unittest.TestCase):
    """问题4：无状态变化的成功写入也必须落事务内回执，并支持延迟重试。"""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "case.db")
        self.addCleanup(self.store.close)
        seed_case(self.store)
        self.writer = IncidentWriter(self.store, "reviewer")

    def assert_error(self, code: int, action: str, body: dict) -> None:
        with self.assertRaises(RecordError) as error:
            self.writer.apply(action, body)
        self.assertEqual(error.exception.status, code)

    def receipt_count(self) -> int:
        return self.store.query_one(
            "SELECT count(*) AS n FROM meta WHERE k LIKE 'incident.receipt.%'"
        )["n"]

    def test_confirmed_noop_receipt_survives_revoke_and_blocks_replay(self) -> None:
        first = self.writer.apply("confirm", {**LINK, "request_id": "confirm-first"})
        self.assertTrue(first["changed"])
        link_id = first["link_id"]
        timeline_before = len(self.store.query("SELECT * FROM case_timeline"))
        noop_request = {**LINK, "request_id": "confirm-noop"}
        noop = self.writer.apply("confirm", noop_request)
        self.assertFalse(noop["changed"])
        self.assertEqual(noop["link_id"], link_id)
        self.assertEqual(len(self.store.query("SELECT * FROM case_timeline")), timeline_before)
        self.assertEqual(self.receipt_count(), 1)
        self.assert_error(409, "confirm", {**noop_request, "reason": "同一个编号换了内容"})
        revoked = self.writer.apply("revoke", dict(link_id=link_id, reason="人工纠正"))
        self.assertTrue(revoked["changed"])
        # 撤销后延迟重试旧的“已是确认状态”请求，不得重新确认出一条新关联。
        retry = self.writer.apply("confirm", noop_request)
        self.assertEqual(retry, noop)
        rows = self.store.query("SELECT * FROM case_link")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "revoked")
        self.assertEqual(
            [row["kind"] for row in self.store.query("SELECT kind FROM case_timeline ORDER BY id")],
            ["link_change", "link_change"],
        )
        self.store.execute(
            "UPDATE meta SET v=? WHERE k LIKE 'incident.receipt.%'", ("{bad",)
        )
        self.assert_error(503, "confirm", noop_request)

    def test_rejected_noop_receipt_survives_revoke(self) -> None:
        first = self.writer.apply("reject", {**LINK, "request_id": "reject-first"})
        self.assertTrue(first["changed"])
        link_id = first["link_id"]
        noop_request = {**LINK, "request_id": "reject-noop"}
        noop = self.writer.apply("reject", noop_request)
        self.assertFalse(noop["changed"])
        self.assertEqual(noop["link_id"], link_id)
        self.assertTrue(self.writer.apply("revoke", dict(link_id=link_id, reason="复核撤销"))["changed"])
        retry = self.writer.apply("reject", noop_request)
        self.assertEqual(retry, noop)
        rows = self.store.query("SELECT * FROM case_link")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "revoked")
        self.assertEqual(
            [row["kind"] for row in self.store.query("SELECT kind FROM case_timeline ORDER BY id")],
            ["link_change", "link_change"],
        )

    def test_status_noop_receipt_survives_reopen_and_blocks_reclose(self) -> None:
        manager = CaseManager(self.store)
        self.assertTrue(manager.update("C1", status="investigating"))
        self.assertTrue(manager.update("C1", status="contained"))
        close = dict(case_id="C1", status="closed", reason="复核完毕", request_id="close-first")
        closed = self.writer.apply("status", close)
        self.assertTrue(closed["changed"])
        closed_at = self.store.get_case("C1")["closed_at"]
        self.assertTrue(closed_at)
        steps_before = len(self.store.query("SELECT * FROM case_timeline"))
        noop_request = dict(
            case_id="C1", status="closed", reason="复核完毕", request_id="close-noop"
        )
        noop = self.writer.apply("status", noop_request)
        self.assertFalse(noop["changed"])
        self.assertEqual(len(self.store.query("SELECT * FROM case_timeline")), steps_before)
        self.assertEqual(self.receipt_count(), 1)
        self.assert_error(409, "status", {**noop_request, "reason": "修改内容"})
        reopened = self.writer.apply(
            "status",
            dict(case_id="C1", status="open", reason="重开复核", request_id="reopen-1"),
        )
        self.assertTrue(reopened["changed"])
        case = self.store.get_case("C1")
        self.assertEqual(case["status"], "open")
        self.assertIsNone(case["closed_at"])
        # 延迟重试旧的关闭 no-op 请求，不得把已重开的工单再次关闭。
        retry = self.writer.apply("status", noop_request)
        self.assertEqual(retry, noop)
        case = self.store.get_case("C1")
        self.assertEqual(case["status"], "open")
        self.assertIsNone(case["closed_at"])
        self.assertEqual(case["closed_at"], None)
        steps = self.store.query("SELECT * FROM case_timeline ORDER BY id")
        self.assertEqual(
            [
                json.loads(row["payload"])["changes"]["status"][1]
                for row in steps
                if row["kind"] == "status_change"
            ],
            ["investigating", "contained", "closed", "open"],
        )

    def test_revoke_noop_receipt_is_stable_and_checks_request_hash(self) -> None:
        link = self.writer.apply("confirm", {**LINK, "request_id": "confirm-for-revoke"})
        self.assertTrue(
            self.writer.apply("revoke", dict(link_id=link["link_id"], reason="首次撤销"))["changed"]
        )
        revoked_at = self.store.query_one(
            "SELECT revoked_at FROM case_link WHERE link_id=?", (link["link_id"],)
        )["revoked_at"]
        noop_request = dict(link_id=link["link_id"], reason="再次撤销", request_id="revoke-noop")
        noop = self.writer.apply("revoke", noop_request)
        self.assertFalse(noop["changed"])
        self.assertEqual((noop["link_id"], noop["ts"]), (link["link_id"], revoked_at))
        self.assertEqual(self.receipt_count(), 1)
        self.assert_error(409, "revoke", {**noop_request, "reason": "换一个原因"})
        again = self.writer.apply("revoke", noop_request)
        self.assertEqual(again, noop)

    def test_unidentified_noop_keeps_legacy_semantics_without_receipt(self) -> None:
        first = self.writer.apply("confirm", {**LINK, "request_id": "identified-first"})
        self.assertTrue(first["changed"])
        noop = self.writer.apply("confirm", LINK)
        self.assertFalse(noop["changed"])
        self.assertEqual(self.receipt_count(), 0)
        self.writer.apply("revoke", dict(link_id=first["link_id"], reason="撤销后重新确认"))
        again = self.writer.apply("confirm", LINK)
        self.assertTrue(again["changed"])
        self.assertEqual(len(self.store.query("SELECT * FROM case_link")), 2)


if __name__ == "__main__":
    unittest.main()
