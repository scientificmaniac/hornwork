"""M2 隔离的单资产记录、覆盖度和变化验收。"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from hornwork import schema
from hornwork.auth import audit
from hornwork.posture.service import PostureService
from hornwork.store import Store
from hornwork.vuln.store import init_schema as init_archive
from tests.record_helpers import RecordWebCase, schema_state, seed_posture
from tests.test_scan_report import add_asset, add_finding, add_item, add_snapshot


class PostureReadTest(unittest.TestCase):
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

    def service(self) -> PostureService:
        return PostureService(self.store, self.cfg)

    def test_optional_tables_absent_no_ddl(self) -> None:
        before = schema_state(self.store)
        service = self.service()
        self.assertEqual(service.list()["inventory_state"], "not_covered")
        self.assertIsNone(service.detail("A"))
        self.assertIsNone(service.history("A"))
        self.assertEqual(schema_state(self.store), before)
        self.assertFalse((self.root / "harden").exists())

    def test_single_asset_counts_and_frozen_diff(self) -> None:
        _, last = seed_posture(self.store, self.cfg)
        add_item(self.store, "S2", "B", "elsewhere", "config", "example", severity="严重")
        before = schema_state(self.store)
        writes = self.store.conn.total_changes
        svc = self.service()
        a = svc.detail("A", limit=2)
        self.assertEqual((a["overall"], a["highest_known"]), ("high", "high"))
        self.assertEqual((a["coverage"], a["last_success"]), (1, last))
        self.assertEqual((a["open_count"], a["pending_count"]), (3, 3))
        self.assertEqual([i["id"] for i in a["todos"]], ["back", "same"])
        self.assertEqual(a["todos"][0]["advice"], "核对变更单")
        self.assertEqual(svc.detail("A", offset=2)["todos"][0]["id"], "added")
        self.assertEqual(
            [a["delta"][k] for k in ("new", "fixed", "persisting", "regressed")], [1] * 4
        )
        self.assertEqual(a["delta"]["state"], "comparable")
        self.assertNotIn("hidden-", json.dumps(a))
        self.assertEqual(svc.detail("B")["overall"], "unknown")
        self.assertEqual(svc.detail("B")["sources"]["fim"]["state"], "not_covered")
        self.assertEqual(svc.history("B")["items"][0]["state"], "unknown")
        self.assertEqual(svc.history("A", limit=1)["items"][0]["delta"]["fixed"], 1)
        self.assertEqual(svc.history("A", offset=1)["items"][0]["delta"]["state"], "baseline")
        self.assertEqual(svc.history("A", offset=99)["total"], 2)
        self.assertEqual(schema_state(self.store), before)
        self.assertEqual(self.store.conn.total_changes, writes)
        self.assertFalse((self.root / "harden").exists())

    def test_absence_partial_error_and_dry_run(self) -> None:
        first, _ = seed_posture(self.store, self.cfg)
        b = self.service().detail("B")
        self.assertEqual((b["overall"], b["coverage"], b["last_success"]), ("unknown", 0, None))
        self.assertEqual(b["delta"]["state"], "unknown")
        for status in ("partial", "failed", "running"):
            self.store.execute("UPDATE scan_task SET status=? WHERE snapshot_id='S2'", (status,))
            a = self.service().detail("A")
            self.assertEqual(a["overall"], "unknown")
            self.assertEqual(a["last_success"], first)
            self.assertEqual((a["delta"]["state"], a["delta"]["fixed"]), ("partial", 0))
            self.assertEqual(a["delta"]["unverified"], 1)
        self.store.execute("UPDATE scan_task SET status='done' WHERE snapshot_id='S2'")
        for value in ("error", "dry_run", "timeout"):
            doc = {"domains": {"D1": {"status": "done"}}, "engines": {"test": {"status": value}}}
            self.store.execute(
                "UPDATE scan_task SET checkpoint=? WHERE snapshot_id='S2'", (json.dumps(doc),)
            )
            a = self.service().detail("A")
            self.assertEqual(a["last_success"], first)
            self.assertEqual(a["delta"]["fixed"], 0)
        self.store.execute("UPDATE scan_task SET checkpoint='{'")
        self.assertEqual(self.service().detail("A")["coverage"], 0)

    def test_stale_future_unmatched_task_disabled_and_missing_cve(self) -> None:
        seed_posture(self.store, self.cfg)
        later = datetime.now(timezone.utc) + timedelta(days=32)
        svc = PostureService(self.store, self.cfg, now=later)
        a = svc.detail("A")
        self.assertEqual(
            (a["sources"]["scan"]["state"], a["coverage"], a["overall"]), ("stale", 0, "unknown")
        )
        self.assertEqual(svc.history("A")["items"][0]["coverage"], 1)
        self.assertEqual(svc.history("A")["items"][0]["freshness"], "stale")
        self.store.execute("DELETE FROM cve_cache")
        a = self.service().detail("A")
        self.assertIn("cve_unavailable", a["uncertainty"]["reasons"])
        self.assertEqual(a["delta"]["fixed"], 0)
        self.store.execute("UPDATE scan_task SET snapshot_id=NULL WHERE snapshot_id='S2'")
        self.assertIn("task_without_snapshot", self.service().detail("A")["uncertainty"]["reasons"])
        self.store.execute("UPDATE asset SET enabled=0 WHERE asset_id='A'")
        self.assertEqual(self.service().detail("A")["sources"]["scan"]["state"], "disabled")
        self.store.execute(
            "UPDATE scan_snapshot SET ts=? WHERE snapshot_id='S2'", (schema.to_utc(later),)
        )
        self.assertEqual(self.service().history("A")["items"][0]["freshness"], "unknown")

    def test_frozen_history_independent_of_live_lifecycle(self) -> None:
        seed_posture(self.store, self.cfg)
        svc = self.service()
        old_delta = svc.history("A")["items"][0]["delta"]
        self.store.execute("UPDATE scan_finding SET status='reopened' WHERE finding_key='removed'")
        self.assertEqual(svc.history("A")["items"][0]["delta"], old_delta)
        delta = svc.detail("A")["delta"]
        self.assertEqual((delta["state"], delta["fixed"], delta["unverified"]), ("partial", 0, 1))
        self.store.execute("""UPDATE scan_snapshot SET stats_json='{"engines":{"test":{"timeout":1}}}'
                              WHERE snapshot_id='S2'""")
        self.assertEqual(svc.history("A")["items"][0]["delta"]["fixed"], 0)

    def test_historical_findings_and_optional_source_failure(self) -> None:
        seed_posture(self.store, self.cfg)
        self.store.execute("UPDATE scan_finding SET last_seen=NULL WHERE finding_id='same'")
        self.store.execute("CREATE TABLE vuln_record(id TEXT)")
        row = self.service().detail("A")
        self.assertIn("historical_findings", row["uncertainty"]["reasons"])
        self.assertEqual(row["overall"], "unknown")
        self.assertEqual(row["uncertainty"]["source_errors"], ["advice"])
        self.assertEqual(len(row["todos"]), 3)
        self.assertEqual(row["todos"][0]["advice_source"], "finding")

    def test_conflicts_and_unbound_or_malformed_runs(self) -> None:
        seed_posture(self.store, self.cfg)
        self.assertEqual(self.service().identity.resolve("host-a"), "A")
        self.assertEqual(self.service().identity.resolve("NODE-B."), "B")
        self.assertIsNone(self.service().identity.resolve("outside"))
        add_asset(self.store, "C", "192.0.2.1", hostname="node-b")
        runs = self.root / "harden" / "runs"
        runs.mkdir(parents=True)
        path = runs / "run-test.json"
        path.write_text(json.dumps({"asset_id": "A", "results": [{"status": "verified"}]}))
        svc = self.service()
        for item in svc.list()["items"]:
            self.assertEqual(item["sources"]["identity"]["state"], "identity_unresolved")
            self.assertEqual(item["sources"]["hardening"]["state"], "unbound")
            self.assertEqual(item["overall"], "unknown")
        self.assertIsNone(svc.identity.resolve("192.0.2.1"))
        self.assertIsNone(svc.identity.resolve("host-a"))
        path.write_text("{bad")
        self.assertEqual(svc.detail("A")["sources"]["hardening"]["state"], "source_error")
        self.assertEqual(path.read_text(), "{bad")

    def test_fim_only_for_unambiguous_local_asset(self) -> None:
        first, second = seed_posture(self.store, self.cfg)
        self.store.execute(
            "INSERT INTO baseline(path,sha256,updated_at) VALUES(?,?,?)",
            ("fixture/path", "before", first),
        )
        for host in ("host-a", "node-b"):
            self.store.insert_event(
                dict(
                    event_id=host,
                    ts=second,
                    event_type="file_modify",
                    source_layer="host",
                    host={"host_id": host},
                    file={"path": "fixture/path", "sha256": "after"},
                    raw={"collector": "fim"},
                )
            )
        svc = self.service()
        self.assertEqual(svc.detail("A")["pending_count"], 4)
        self.assertEqual(svc.detail("A", offset=3)["todos"][0]["id"], "host-a")
        self.assertEqual(svc.detail("B")["sources"]["fim"]["changes"], 0)
        self.store.execute("UPDATE baseline SET updated_at=?", (schema.utc_now(),))
        self.assertEqual(svc.detail("A")["sources"]["fim"]["changes"], 0)
        self.store.execute("UPDATE asset SET is_self=1")
        self.assertIsNone(self.service().identity.resolve("host-a"))

    def test_advice_archive_no_instance_or_duplicate(self) -> None:
        seed_posture(self.store, self.cfg)
        init_archive(self.store)
        self.store.execute(
            """INSERT INTO vuln_record(id,cve,title,component,cwe,cvss_vector,cvss_score,
            yaml_path,updated_at,payload) VALUES('sample','fixture','title','item','test','test',2,
            'hidden-path','ts',?)""",
            (json.dumps({"fix": {"patch_version": "1.2.3"}}),),
        )
        add_finding(self.store, "note", "B", "k", "config", "fixture", severity="中")
        row = self.service().detail("B")
        self.assertEqual(row["open_count"], 1)
        self.assertEqual(row["todos"][0]["advice_source"], "archive")
        self.assertIn("1.2.3", row["todos"][0]["advice"])
        self.assertNotIn("hidden-", json.dumps(row))

    def test_cross_asset_paging_and_query_bound(self) -> None:
        seed_posture(self.store, self.cfg)
        add_snapshot(self.store, "outside", schema.utc_now())
        for i in range(201):
            add_asset(self.store, f"X{i:03}", f"198.51.100.{i + 1}", enabled=0)
        svc = self.service()
        statements = []
        self.store.conn.set_trace_callback(statements.append)
        page = svc.list(limit=200)
        self.store.conn.set_trace_callback(None)
        self.assertLessEqual(len(statements), 10)
        self.assertEqual((page["count"], page["total"]), (200, 203))
        self.assertEqual(svc.list(offset=200)["count"], 3)
        self.assertEqual(svc.list(pending="yes")["total"], 1)
        self.assertEqual(svc.list(enabled="0", q="X", criticality="3")["total"], 201)
        self.assertEqual(svc.list(status="unknown")["total"], 202)
        self.assertEqual(svc.list(coverage="covered", severity="high")["total"], 1)
        self.assertEqual(svc.history("A")["total"], 2)


class PostureHttpTest(RecordWebCase):
    def test_get_permissions_empty_source_audit_and_legacy(self) -> None:
        before = schema_state(self.store)
        self.assertEqual(self.request("/api/posture")[1]["inventory_state"], "not_covered")
        self.assertEqual(schema_state(self.store), before)
        seed_posture(self.store, self.cfg)
        before = schema_state(self.store)
        for path in (
            "/api/posture",
            "/api/posture/detail?asset_id=A",
            "/api/posture/history?asset_id=A",
        ):
            self.assertEqual(self.request(path, token="")[0], 401)
            self.assertEqual(self.request(path, method="POST")[0], 405)
            for user in ("carol", "bob", "alice"):
                status, data = self.request(path, token=self._login(user)["token"])
                self.assertEqual(status, 200, data)
                self.assertNotIn("hidden-", json.dumps(data))
                row = audit.tail(self.store, user, 1)[0]
                self.assertEqual((row["event"], row["factor"]), ("console_access", "read"))
        self.assertEqual(schema_state(self.store), before)
        for suffix in ("?coverage=bad", "/detail", "/history?limit=x&asset_id=A"):
            self.assertEqual(self.request("/api/posture" + suffix)[0], 400)
        self.assertEqual(self.request("/api/posture/detail?asset_id=unknown")[0], 404)
        self.assertEqual(self.request("/api/scan/findings")[0], 200)
        self.assertEqual(self.request("/api/scan/assets")[0], 404)
