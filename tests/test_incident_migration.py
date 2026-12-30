"""在合成临时库演练辅助表迁移、备份恢复和业务事务失败。"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from hornwork.incident.service import IncidentService
from hornwork.incident.store import ensure_incident_schema
from hornwork.incident.write import IncidentWriter
from hornwork.records import RecordError
from hornwork.store import Store
from tests.record_helpers import schema_state, seed_case


class IncidentMigrationTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / "old.db")
        self.addCleanup(self.store.close)
        seed_case(self.store)
        self.store.set_meta("fixture", "original")
        self.before = schema_state(self.store)

    def test_migrate_twice_no_backfill_or_old_schema_changes(self) -> None:
        store = self.store
        original = store.get_case("C1")
        self.assertEqual(len(IncidentService(store).detail("C1")["candidates"]), 1)
        self.assertEqual(schema_state(store), self.before)
        ensure_incident_schema(store)
        migrated = schema_state(store)
        changes = store.conn.total_changes
        ensure_incident_schema(store)
        self.assertEqual(schema_state(store), migrated)
        self.assertEqual(store.conn.total_changes, changes)
        self.assertEqual(store.get_meta("fixture"), "original")
        self.assertEqual(store.get_meta("incident.schema_version"), "1")
        new = {r["name"] for r in migrated[0]} - {r["name"] for r in self.before[0]}
        self.assertEqual(new, {"case_link", "case_timeline", "review_record"})
        for row in self.before[1]:
            self.assertIn(row, migrated[1])
        for table in new:
            self.assertEqual(store.query(f"SELECT * FROM {table}"), [])
        self.assertEqual(store.get_case("C1"), original)
        self.assertEqual(len(IncidentService(store).detail("C1")["candidates"]), 1)
        self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_sqlite_backup_restore_and_version_guard(self) -> None:
        store = self.store
        before = store.get_case("C1")
        backup = sqlite3.connect(self.root / "copy.db")
        self.addCleanup(backup.close)
        store.conn.backup(backup)
        self.assertEqual(backup.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        ensure_incident_schema(store)
        writer = IncidentWriter(store, "fixture")
        writer.apply("status", {"case_id": "C1", "status": "closed", "reason": "合成演练"})
        store.set_meta("incident.schema_version", "future")
        with self.assertRaises(RecordError):
            ensure_incident_schema(store)
        self.assertEqual(store.get_meta("incident.schema_version"), "future")
        # 此处只对刚创建的临时数据库演练恢复。
        backup.backup(store.conn)
        self.assertEqual(schema_state(store), self.before)
        self.assertEqual(store.get_case("C1"), before)
        self.assertIsNone(store.get_meta("incident.schema_version"))
        self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(IncidentService(store).list()["total"], 1)

    def test_schema_collision_and_invalid_first_write_rollback(self) -> None:
        store = self.store
        with self.assertRaises(RecordError):
            IncidentWriter(store, "fixture").apply("notes", {"case_id": "C1", "summary": " "})
        self.assertEqual(schema_state(store), self.before)
        store.execute("CREATE TABLE review_record(id TEXT PRIMARY KEY)")
        snapshot = schema_state(store)
        with self.assertRaises(RecordError):
            ensure_incident_schema(store)
        self.assertIsNone(store.get_meta("incident.schema_version"))
        self.assertEqual(schema_state(store), snapshot)
        self.assertFalse(store.conn.in_transaction)

    def test_failure_rolls_back_link_or_case_with_timeline(self) -> None:
        store = self.store
        ensure_incident_schema(store)
        original = store.get_case("C1")
        store.execute("""CREATE TRIGGER fixture_failure BEFORE INSERT ON case_timeline
            BEGIN SELECT raise(ABORT,'fixture'); END""")
        writer = IncidentWriter(store, "fixture")
        for action, params in (
            ("confirm", {"ref_id": "A1"}),
            ("reject", {"ref_id": "A1"}),
            ("status", {"status": "closed", "verdict": "tp"}),
        ):
            with self.assertRaises(sqlite3.IntegrityError):
                writer.apply(action, {"case_id": "C1", "reason": "演练", **params})
            self.assertFalse(store.conn.in_transaction)
            self.assertEqual(store.get_case("C1"), original)
            self.assertEqual(store.query("SELECT * FROM case_link"), [])
            self.assertEqual(store.query("SELECT * FROM case_timeline"), [])
        self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
