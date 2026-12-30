"""Isolated profile assembly and authorized history checks."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hornwork import cli, daemon
from hornwork.config import load_config
from hornwork.ctl import CtlError
from hornwork.store import Store
from tests.record_helpers import RecordWebCase, seed_posture, seed_case


class ProfileTest(unittest.TestCase):
    def test_profile(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        config = root / "profile.toml"
        self.assertEqual(load_config()["general"]["profile"], "full")
        config.write_text('[general]\nprofile="invalid"')
        with self.assertRaises(ValueError):
            load_config(config)
        config.write_text('[general]\nprofile="lite"')
        cfg = load_config(config)
        cfg["general"].update(data_dir=str(root), rule_dir=str(root))
        cfg["web"]["enabled"] = False
        store = Store(root / "lite.db")
        self.addCleanup(store.close)
        for name in ("ensure_dirs", "setup_logging"):
            self.enterContext(patch.object(daemon, name))
        self.enterContext(patch.object(daemon, "open_store", return_value=store))
        self.enterContext(patch.object(daemon, "load_config", return_value=cfg))
        for target in (
            "engines.yara_bridge.YaraEngine",
            "engines.clamd_client.ClamavEngine",
            "collectors.netcap.NetPipeline",
            "scan.window.ScanWindowGate",
            "verify.forensics.Forensics",
            "verify.runner.VerifyRunner",
            "respond.actions.ActionExecutor",
            "collectors.memscan.MemoryScanner",
        ):
            self.enterContext(
                patch("hornwork." + target, side_effect=AssertionError(target))
            )
        with patch(
            "subprocess.run", side_effect=AssertionError("no process")
        ) as process:
            app = daemon.HornworkDaemon()
            self.assertIsNone(app._scan_pool)
            app.maybe_scan("fixture")
            self.assertEqual(app.status()["capabilities"]["profile"], "lite")
            for method in (
                "scan.file",
                "mem.scan",
                "verify.run",
                "respond.run",
                "forensics.collect",
                "scan.window_refresh",
            ):
                with self.assertRaises(CtlError):
                    app._build_handlers()[method]({})
            self.assertEqual(
                cli.main(["--config", str(config), "scan", "file", "fixture"]), 2
            )
            process.assert_not_called()


class LiteWebTest(RecordWebCase):
    def test_history(self):
        self.cfg["general"]["profile"] = "lite"
        seed_case(self.store)
        seed_posture(self.store, self.cfg)
        self.assertEqual(self.request("/api/capabilities", token="")[0], 401)
        token = self._login("bob", loa3=True)["token"]
        data = self.request("/api/capabilities", token=token)[1]
        self.assertEqual(data["modules"]["network"], "not_loaded")
        with patch(
            "hornwork.scan.store.init_schema", side_effect=AssertionError("no ddl")
        ):
            for path in ("scan/overview", "harden/status", "lab/envs"):
                code, data = self.request("/api/" + path, token=token)
                self.assertEqual(code, 200)
                self.assertEqual(data["execution"], "not_loaded")
        for path in ("incidents", "posture", "cases", "alerts", "events"):
            self.assertEqual(self.request("/api/" + path, token=token)[0], 200)
        self.assertEqual(
            self.request(
                "/api/incidents/notes",
                token=token,
                method="POST",
                body={"case_id": "C1", "summary": "fixture"},
            )[0],
            200,
        )
