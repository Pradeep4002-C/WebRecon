"""Regression tests for dashboard startup with and without a saved assessment.

The dashboard hydrates its restored state from ``GET /api/assessment``: the
stored identity, each module's state, and the per-module summaries under
``analysis``. These tests start a fresh interpreter against a temporary
database so the real startup restore path (``_restore_latest_assessment()`` at
import time) is exercised, not a mocked one.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

# Importing the tests package first configures the isolated database path.
from tests.fixtures import real_scan, real_tls, real_traffic

import app as web_app
from modules.storage import AssessmentRepository


MODULE_NAMES = ("scan", "traffic", "tls", "http")
REPOSITORY_ROOT = Path(__file__).resolve().parent.parent

READ_STARTUP_SCRIPT = """
import json
import app

client = app.app.test_client()
view = client.get("/api/assessment").get_json()
history = client.get("/api/assessments").get_json()
print(json.dumps({
    "view": view,
    "history_total": history["pagination"]["total"],
}))
"""

READ_RESTART_REPORT_SCRIPT = """
import json
from pathlib import Path
import app

client = app.app.test_client()
view = client.get("/api/assessment").get_json()
detail = client.get("/api/assessments/" + view["assessment_id"]).get_json()
current_report = client.get("/api/report")
historical_report = client.get(
    "/api/report?assessment_id=" + view["assessment_id"]
)
output_dir = Path(app.assessment_repository.path).parent
(output_dir / "restart-current.pdf").write_bytes(current_report.data)
(output_dir / "restart-historical.pdf").write_bytes(historical_report.data)
print(json.dumps({
    "view": view,
    "detail": detail,
    "current_report_status": current_report.status_code,
    "historical_report_status": historical_report.status_code,
}))
"""


def pdf_text(path: Path) -> str:
    result = subprocess.run(
        ["pdftotext", "-layout", str(path), "-"],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout


HTTP_RESULT = {
    "success": True,
    "initial_url": "http://127.0.0.1:8000/",
    "final_url": "http://127.0.0.1:8000/",
    "status_code": 200,
    "reason": "OK",
    "security_headers": {
        "Content-Security-Policy": None,
        "X-Frame-Options": None,
    },
    "headers": {"Server": "SimpleHTTP/0.6 Python/3.14.10"},
    "cookies": [],
    "server": "SimpleHTTP/0.6 Python/3.14.10",
    "powered_by": None,
    "allowed_methods": [],
    "redirects": [],
    "redirect_loop": False,
    "response_bytes_read": 251,
    "truncated": False,
}


class RestoredAssessmentStartupTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self.directory.name) / "assessments.sqlite3"
        self.original_repository = web_app.assessment_repository
        self.original_data = {
            name: web_app.assessment_data[name] for name in MODULE_NAMES
        }
        self.original_meta = {
            name: dict(web_app.assessment_meta[name]) for name in MODULE_NAMES
        }
        self.original_current = dict(web_app.current_assessment)
        web_app.assessment_repository = AssessmentRepository(self.db_path)
        self.client = web_app.app.test_client()
        self._clear_state()

    def tearDown(self):
        web_app.assessment_repository = self.original_repository
        with web_app._assessment_lock:
            for name in MODULE_NAMES:
                web_app.assessment_data[name] = self.original_data[name]
                web_app.assessment_meta[name] = self.original_meta[name]
            web_app.current_assessment.clear()
            web_app.current_assessment.update(self.original_current)
        web_app.assessment_store.reset()
        self.directory.cleanup()

    def _clear_state(self):
        with web_app._assessment_lock:
            for name in MODULE_NAMES:
                web_app.assessment_data[name] = None
                web_app.assessment_meta[name] = {}
            web_app.current_assessment.update(
                id=None,
                target=None,
                target_kind=None,
                created_at=None,
                updated_at=None,
                completed_at=None,
            )
        web_app.assessment_store.reset()

    def _create_complete_assessment(self):
        with patch("app.scan_target", return_value=real_scan()), patch(
            "app.capture_traffic", return_value=real_traffic()
        ), patch("app.analyze_tls", return_value=real_tls()), patch(
            "app.analyze_http", return_value=dict(HTTP_RESULT)
        ):
            for path in (
                "/api/scan",
                "/api/traffic",
                "/api/tls",
                "/api/http",
            ):
                response = self.client.post(
                    path, json={"target": "127.0.0.1"}
                )
                self.assertEqual(
                    response.status_code,
                    200,
                    response.get_data(as_text=True),
                )

        return self.client.get("/api/assessment").get_json()

    def _start_fresh_server(self, script=READ_STARTUP_SCRIPT):
        """Read the startup state from a new interpreter on this database."""

        environment = os.environ.copy()
        environment["WEBRECON_DB_PATH"] = str(self.db_path)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"

        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=REPOSITORY_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout.strip().splitlines()[-1])

    def test_startup_without_a_saved_assessment_keeps_the_empty_state(self):
        payload = self._start_fresh_server()
        view = payload["view"]

        self.assertEqual(payload["history_total"], 0)
        self.assertIsNone(view.get("assessment_id"))
        self.assertFalse(view["complete"])
        self.assertEqual(
            {name: view["modules"][name]["state"] for name in MODULE_NAMES},
            {name: "not_run" for name in MODULE_NAMES},
        )
        self.assertEqual(view["findings"], [])
        self.assertEqual(view["observations"], [])

        # Nothing in the analysis summaries may look completed, otherwise the
        # dashboard would hydrate modules that were never run.
        for name in MODULE_NAMES:
            summary = view["analysis"].get(name) or {}
            self.assertNotEqual(summary.get("state"), "completed")

    def test_startup_with_a_saved_assessment_hydrates_the_stored_state(self):
        created = self._create_complete_assessment()

        self.assertTrue(created["complete"])
        self.assertTrue(created["assessment_id"])

        payload = self._start_fresh_server()
        view = payload["view"]

        self.assertEqual(payload["history_total"], 1)
        self.assertEqual(view["assessment_id"], created["assessment_id"])
        self.assertTrue(view["complete"])
        self.assertEqual(view["target"], "127.0.0.1")
        self.assertTrue(view["updated_at"])
        self.assertEqual(
            {name: view["modules"][name]["state"] for name in MODULE_NAMES},
            {name: "completed" for name in MODULE_NAMES},
        )
        self.assertGreater(len(view["findings"]), 0)

        # Values the Overview summary cards read from the restored summaries.
        analysis = view["analysis"]

        self.assertGreater(analysis["scan"]["host_count"], 0)
        self.assertEqual(
            analysis["scan"]["open_port_count"],
            len(analysis["scan"]["open_ports"]),
        )
        self.assertIn("packet_count", analysis["traffic"])
        self.assertIn(
            "days_remaining", analysis["tls"]["certificate"]
        )
        self.assertEqual(analysis["http"]["status_code"], 200)
        self.assertIsNotNone(analysis["http"]["headers"])

    def test_restart_preserves_complete_assessment_and_report_identity(self):
        fixed_as_of = datetime(2026, 1, 1, tzinfo=timezone.utc)

        with patch.object(
            web_app.assessment_store, "_clock", return_value=fixed_as_of
        ):
            created = self._create_complete_assessment()

        payload = self._start_fresh_server(READ_RESTART_REPORT_SCRIPT)
        view = payload["view"]
        detail = payload["detail"]

        self.assertEqual(payload["current_report_status"], 200)
        self.assertEqual(payload["historical_report_status"], 200)

        # The restored current view must be the stored view, including the
        # timestamp, findings identity, findings/evidence, and analysis.
        for field in (
            "assessment_id",
            "target",
            "as_of",
            "findings_id",
            "findings",
            "observations",
            "checks",
            "coverage_gaps",
            "analysis",
        ):
            with self.subTest(field=field):
                self.assertEqual(view[field], created[field])

        self.assertTrue(any(item.get("evidence") for item in view["findings"]))
        self.assertEqual(view, created)
        self.assertEqual(detail, created)

        current_report = pdf_text(
            self.db_path.parent / "restart-current.pdf"
        )
        historical_report = pdf_text(
            self.db_path.parent / "restart-historical.pdf"
        )

        self.assertEqual(current_report, historical_report)
        self.assertIn(
            "Service banners disclose software and version information",
            current_report,
        )
        self.assertIn("Certificate is self-signed", current_report)


if __name__ == "__main__":
    unittest.main()
