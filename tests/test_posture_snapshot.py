"""Synthetic governance acceptance, isolated SQLite and run directory."""

import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from hornwork.posture.service import PostureService
from hornwork.posture.store import apply, records
from hornwork.records import RecordError
from hornwork.store import Store
from tests.record_helpers import RecordWebCase, seed_posture


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            patch.dict(os.environ, HORNWORK_HARDEN_DIR=str(root / "harden"))
        )
        self.runs = root / "harden" / "runs"
        self.cfg = {"general": {"data_dir": str(root)}}
        self.store = Store(root / "test.db")
        self.addCleanup(self.store.close)
        seed_posture(self.store, self.cfg)

    def save(self, action="refresh", asset_id="A", **kwargs):
        return apply(
            self.store, self.cfg, "operator", action, dict(asset_id=asset_id, **kwargs)
        )

    def read(self):
        return records(PostureService(self.store, self.cfg), "A", 20, 0)

    def test_snapshots(self):
        with ThreadPoolExecutor(4) as pool:
            ids = {x["snapshot_id"] for x in pool.map(lambda _: self.save(), range(6))}
        self.assertEqual(len(ids), 1)
        first = ids.pop()
        refs = [dict(ref_type="posture_snapshot", ref_id=first)]
        review = dict(summary="follow up", outcome="needs_action", evidence_refs=refs)
        with self.assertRaises(RecordError):
            self.save("reviews", "B", **review)
        self.assertTrue(self.save("reviews", **review)["changed"])
        self.assertFalse(self.save("reviews", **review)["changed"])
        self.save()
        frames = self.read()["snapshots"]
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0]["prev_snapshot_id"], first)
        self.assertEqual(frames[1]["delta"]["state"], "baseline")
        self.store.execute("UPDATE asset SET enabled=0 WHERE asset_id='A'")
        self.store.execute("UPDATE scan_finding SET status='fixed' WHERE asset_id='A'")
        self.save()
        delta = self.read()["snapshots"][0]["delta"]
        self.assertEqual(delta["state"], "partial")
        self.assertEqual(delta["fixed"], 0)
        self.assertGreater(delta["unverified"], 0)
        self.store.execute("DELETE FROM posture_snapshot")
        self.assertTrue(self.save()["changed"])
        self.assertEqual(self.read()["review_total"], 1)

    def test_comparison_and_source_versions(self):
        first = self.save()
        latest = PostureService(self.store, self.cfg).list()["items"][0][
            "last_posture_snapshot"
        ]
        self.assertEqual(latest["snapshot_id"], first["snapshot_id"])
        self.store.execute(
            "UPDATE scan_finding SET status='fixed' WHERE finding_id='same'"
        )
        self.save()
        diff = self.read()["snapshots"][0]["delta"]
        self.assertEqual(
            (diff["state"], diff["fixed"], diff["persisting"]), ("comparable", 1, 2)
        )
        self.store.execute(
            "UPDATE scan_finding SET status='reopened' WHERE finding_id='same'"
        )
        self.save()
        self.assertEqual(self.read()["snapshots"][0]["delta"]["regressed"], 1)
        self.store.execute(
            "UPDATE scan_snapshot SET stats_json=json_set(stats_json,'$.revision',2) WHERE snapshot_id='S2'"
        )
        self.assertTrue(self.save()["changed"])
        self.store.execute(
            "INSERT INTO baseline(path,sha256) VALUES ('fixture-only','v1')"
        )
        self.save()
        self.store.execute("UPDATE baseline SET sha256='v2'")
        self.assertTrue(self.save()["changed"])
        self.assertNotIn("fixture-only", json.dumps(self.read()))

    def test_rollback_and_restore(self):
        import sqlite3
        from tests.record_helpers import schema_state

        before = schema_state(self.store)
        with self.assertRaises(RecordError):
            self.save(
                "aliases", namespace="hostname", alias="node-b", reason="conflict"
            )
        self.assertEqual(before, schema_state(self.store))
        with self.assertRaises(RecordError):
            self.save("refresh", actor="spoof")
        backup = sqlite3.connect(":memory:")
        self.addCleanup(backup.close)
        self.store.conn.backup(backup)
        self.save()
        self.save("reviews", outcome="resolved", summary="verified")
        self.assertEqual(
            self.store.query_one("PRAGMA integrity_check")["integrity_check"], "ok"
        )
        backup.backup(self.store.conn)
        self.assertEqual(schema_state(self.store), before)
        self.assertEqual(self.read()["snapshot_total"], 0)
        self.assertEqual(
            self.store.query_one("SELECT count(*) n FROM scan_snapshot")["n"], 2
        )
        self.assertTrue(self.save()["changed"])

    def test_binding(self):
        self.runs.mkdir(parents=True)
        path = self.runs / "run-1.json"
        path.write_text(json.dumps(dict(asset_id="A", results=[])))

        def state():
            return PostureService(self.store, self.cfg).detail("A")["sources"][
                "hardening"
            ]["state"]

        self.assertEqual(state(), "unbound")
        args = dict(namespace="harden_asset", alias="A", reason="manual")
        uid = self.save("aliases", **args)["alias_id"]
        self.assertEqual(state(), "recorded")
        self.save()
        path.write_text(json.dumps(dict(asset_id="A", results=[{}])))
        self.assertTrue(self.save()["changed"])
        with self.assertRaises(RecordError):
            self.save("aliases", "B", **args)
        self.save("aliases", alias_id=uid, reason="expired")
        self.assertEqual(state(), "unbound")
        with self.assertRaises(RecordError):
            self.save(
                "aliases", namespace="hostname", alias="NODE-B.", reason="collision"
            )
        self.save("aliases", namespace="host_id", alias="alternate", reason="inventory")
        self.assertEqual(
            PostureService(self.store, self.cfg).identity.resolve("alternate"), "A"
        )


class GovernanceHttp(RecordWebCase):
    def test_audit_blocks_migration(self):
        seed_posture(self.store, self.cfg)
        token = self._login("bob", loa3=True)["token"]
        with patch("hornwork.auth.audit.append", side_effect=RuntimeError("fixture")):
            status, _ = self.request(
                "/api/posture/refresh",
                method="POST",
                token=token,
                body={"asset_id": "A"},
            )
            self.assertEqual(status, 500)
        self.assertIsNone(self.store.get_meta("posture.schema_version"))
        self.assertEqual(self.request("/api/governance", token="")[0], 401)
        self.assertEqual(
            self.request("/api/governance?kind=invalid", token=token)[0], 400
        )
        self.assertEqual(
            self.request(
                "/api/posture/records?asset_id=A&review_offset=-1", token=token
            )[0],
            400,
        )

    def test_access(self):
        seed_posture(self.store, self.cfg)
        viewer = self._login("carol", loa3=True)["token"]
        limited = self._login("bob")["token"]
        operator = self._login("bob", loa3=True)["token"]
        for action in ("aliases", "refresh", "reviews"):
            path = "/api/posture/" + action
            for token, status in (("", 401), (viewer, 403), (limited, 403)):
                self.assertEqual(
                    self.request(path, method="POST", token=token, body={})[0], status
                )
        self.assertEqual(
            self.request(
                "/api/posture/refresh",
                method="POST",
                token=operator,
                body={"asset_id": "A"},
            )[0],
            200,
        )
        self.assertEqual(
            self.request("/api/posture/records?asset_id=A", token=viewer)[1][
                "snapshot_total"
            ],
            1,
        )

    def test_queue_and_confirmed_identity(self):
        from tests.record_helpers import seed_case
        from tests.test_incident_links import LINK

        seed_case(self.store)
        seed_posture(self.store, self.cfg)
        token = self._login("bob", loa3=True)["token"]

        def get(kind):
            code, data = self.request("/api/governance?kind=" + kind, token=token)
            self.assertEqual(code, 200, data)
            return data

        self.assertTrue(get("assets")["total"])
        self.assertFalse(get("overdue")["reviews_available"])
        self.assertEqual(
            self.request("/api/incidents/links", token=token, method="POST", body=LINK)[
                0
            ],
            200,
        )
        svc = PostureService(self.store, self.cfg)
        self.assertEqual(
            svc.detail("A")["sources"]["incidents"]["items"][0]["case_id"], "C1"
        )
        self.assertNotIn("items", svc.detail("B")["sources"]["incidents"])
        for due, kind in [
            ("2000-01-01", "overdue"),
            ("2099-01-01", "scheduled"),
            (None, None),
        ]:
            apply(
                self.store,
                self.cfg,
                "bob",
                "reviews",
                dict(
                    asset_id="A", summary="check", outcome="needs_action", next_due=due
                ),
            )
            for tab in ("overdue", "scheduled"):
                self.assertEqual(get(tab)["total"], int(kind == tab))
        self.assertTrue(get("cases")["total"])
