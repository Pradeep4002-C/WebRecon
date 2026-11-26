"""Tests for target-isolated, persistent assessment history."""

from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

# Importing the tests package first configures the isolated database path.
# ``unittest discover -s tests`` imports test modules as top-level modules, so
# package initialisation is not guaranteed to run before the Flask app import.
from tests.fixtures import real_scan, real_tls, real_traffic

import app as web_app
from modules.storage import AssessmentRepository, StorageError


MODULE_NAMES = ("scan", "traffic", "tls", "http")
ASSESSMENT_ID_PATTERN = re.compile(r"^WRA-[0-9a-f]{32}$")
REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
APP_REPOSITORY_PATH_AT_IMPORT = Path(
    web_app.assessment_repository.path
).resolve()
PRODUCTION_DATABASE_PATH = (
    REPOSITORY_ROOT / "data" / "assessments" / "assessments.sqlite3"
).resolve()


class AssessmentHistoryTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self.directory.name) / "assessments.sqlite3"
        self.original_repository = web_app.assessment_repository
        self.original_data = copy.deepcopy(web_app.assessment_data)
        self.original_meta = copy.deepcopy(web_app.assessment_meta)
        self.original_current = copy.deepcopy(web_app.current_assessment)
        web_app.assessment_repository = AssessmentRepository(self.db_path)
        self.client = web_app.app.test_client()
        self._clear_state()

    def tearDown(self):
        web_app.assessment_repository = self.original_repository
        with web_app._assessment_lock:
            web_app.assessment_data.clear()
            web_app.assessment_data.update(copy.deepcopy(self.original_data))
            web_app.assessment_meta.clear()
            web_app.assessment_meta.update(copy.deepcopy(self.original_meta))
            web_app.current_assessment.clear()
            web_app.current_assessment.update(copy.deepcopy(self.original_current))
        web_app.assessment_store.reset()
        self.directory.cleanup()

    def _clear_state(self):
        with web_app._assessment_lock:
            web_app.assessment_data.update({name: None for name in MODULE_NAMES})
            web_app.assessment_meta.clear()
            web_app.assessment_meta.update({name: {} for name in MODULE_NAMES})
            web_app.current_assessment.update({
                "id": None,
                "target": None,
                "target_kind": None,
                "created_at": None,
                "updated_at": None,
                "completed_at": None,
            })
        web_app.assessment_store.reset()

    def _current(self):
        response = self.client.get("/api/assessment")
        self.assertEqual(
            response.status_code,
            200,
            response.get_data(as_text=True),
        )
        return response.get_json()

    def _history(self, *, limit=20, offset=0):
        response = self.client.get(
            f"/api/assessments?limit={limit}&offset={offset}"
        )
        self.assertEqual(
            response.status_code,
            200,
            response.get_data(as_text=True),
        )
        return response.get_json()

    def _detail(self, assessment_id):
        return self.client.get(f"/api/assessments/{assessment_id}")

    def _post(self, path, payload=None, *, expect_success=True):
        response = self.client.post(path, json=payload or {})
        self.assertEqual(
            response.status_code,
            200,
            response.get_data(as_text=True),
        )
        if expect_success:
            self.assertTrue(response.get_json()["success"])
        else:
            self.assertFalse(response.get_json()["success"])
        return response.get_json()

    def _run_script(self, script):
        """Run a short child process against this test's database."""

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

    def _run_complete(self, target="127.0.0.1"):
        with patch(
            "app.scan_target", return_value=real_scan()
        ), patch(
            "app.capture_traffic", return_value=real_traffic()
        ), patch(
            "app.analyze_tls", return_value=real_tls()
        ):
            for path in ("/api/scan", "/api/traffic", "/api/tls"):
                self._post(path, {"target": target})

        return self._current()

    def test_suite_uses_an_isolated_database(self):
        self.assertNotEqual(
            APP_REPOSITORY_PATH_AT_IMPORT,
            PRODUCTION_DATABASE_PATH,
        )
        self.assertNotEqual(
            self.db_path.resolve(),
            PRODUCTION_DATABASE_PATH,
        )

    def test_scan_creates_a_unique_assessment_with_target_provenance(self):
        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.1"})

        current = self._current()

        self.assertRegex(current["assessment_id"], ASSESSMENT_ID_PATTERN)
        self.assertEqual(current["target"], "127.0.0.1")
        self.assertEqual(current["target_kind"], "ipv4")
        self.assertEqual(current["status"], "partial")
        self.assertFalse(current["complete"])
        self.assertIsNotNone(current["created_at"])
        self.assertIsNotNone(current["updated_at"])
        self.assertIsNone(current["completed_at"])
        self.assertEqual(current["modules"]["scan"]["state"], "completed")
        self.assertEqual(current["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(current["modules"]["tls"]["state"], "not_run")

        history = self._history()
        self.assertEqual(history["pagination"]["total"], 1)
        self.assertEqual(
            history["assessments"][0]["assessment_id"],
            current["assessment_id"],
        )

        detail = self._detail(current["assessment_id"])
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.get_json(), current)

    def test_new_target_starts_a_new_assessment_and_keeps_the_old_one(self):
        first = self._run_complete("127.0.0.1")

        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.2"})

        second = self._current()

        self.assertNotEqual(first["assessment_id"], second["assessment_id"])
        self.assertEqual(second["target"], "127.0.0.2")
        self.assertEqual(second["modules"]["scan"]["state"], "completed")
        self.assertEqual(second["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(second["modules"]["tls"]["state"], "not_run")
        self.assertEqual(second["modules"]["http"]["state"], "not_run")

        stored_first = self._detail(first["assessment_id"]).get_json()
        self.assertEqual(stored_first["target"], "127.0.0.1")
        self.assertTrue(stored_first["complete"])
        self.assertEqual(
            stored_first["modules"]["traffic"]["state"], "completed"
        )
        self.assertEqual(stored_first["findings"], first["findings"])

        with patch("app.capture_traffic") as capture:
            stale = self.client.post(
                "/api/traffic",
                json={
                    "assessment_id": first["assessment_id"],
                    "target": "127.0.0.1",
                },
            )

        self.assertEqual(stale.status_code, 409)
        capture.assert_not_called()
        self.assertEqual(self._history()["pagination"]["total"], 2)

    def test_traffic_and_tls_bind_to_the_active_target(self):
        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.2"})

        before = self._current()

        with patch(
            "app.capture_traffic", return_value=real_traffic()
        ) as capture, patch(
            "app.analyze_tls", return_value=real_tls()
        ) as tls:
            self._post("/api/traffic", {"target": "127.0.0.2"})
            self._post("/api/tls", {"target": "127.0.0.2"})

        after = self._current()

        self.assertEqual(after["assessment_id"], before["assessment_id"])
        self.assertEqual(after["target"], "127.0.0.2")
        self.assertTrue(after["complete"])
        self.assertEqual(
            capture.call_args.args[0].pinned.requested.normalized,
            "127.0.0.2",
        )
        self.assertEqual(
            tls.call_args.args[0].pinned.requested.normalized,
            "127.0.0.2",
        )

    def test_explicit_assessment_id_updates_only_the_current_assessment(self):
        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.1"})

        assessment_id = self._current()["assessment_id"]

        with patch("app.capture_traffic", return_value=real_traffic()):
            self._post(
                "/api/traffic",
                {"assessment_id": assessment_id, "target": "127.0.0.1"},
            )

        with patch("app.analyze_tls", return_value=real_tls()):
            self._post(
                "/api/tls",
                {
                    "assessment_id": assessment_id,
                    "target": "127.0.0.1",
                },
            )

        current = self._current()

        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertTrue(current["complete"])

        with patch("app.capture_traffic") as capture:
            conflict = self.client.post(
                "/api/traffic",
                json={
                    "assessment_id": assessment_id,
                    "target": "127.0.0.2",
                },
            )
            unknown = self.client.post(
                "/api/traffic",
                json={
                    "assessment_id": "WRA-" + "0" * 32,
                    "target": "127.0.0.1",
                },
            )
            malformed = self.client.post(
                "/api/traffic",
                json={
                    "assessment_id": "not-an-assessment",
                    "target": "127.0.0.1",
                },
            )

        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(unknown.status_code, 404)
        self.assertEqual(malformed.status_code, 400)
        capture.assert_not_called()

    def test_failed_collector_replaces_stale_successful_data(self):
        complete = self._run_complete("127.0.0.1")
        assessment_id = complete["assessment_id"]

        with patch(
            "app.capture_traffic",
            return_value={
                "success": False,
                "error": "TShark exited after a partial capture.",
            },
        ):
            self._post(
                "/api/traffic",
                {"assessment_id": assessment_id, "target": "127.0.0.1"},
                expect_success=False,
            )

        current = self._current()

        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertFalse(current["complete"])
        self.assertEqual(current["status"], "partial")
        self.assertEqual(current["modules"]["traffic"]["state"], "failed")
        self.assertEqual(
            current["modules"]["traffic"]["error"],
            "TShark exited after a partial capture.",
        )
        self.assertEqual(current["modules"]["scan"]["state"], "completed")
        self.assertEqual(current["modules"]["tls"]["state"], "completed")

        stored = self._detail(assessment_id).get_json()
        self.assertEqual(stored["modules"]["traffic"]["state"], "failed")
        self.assertFalse(stored["complete"])

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertEqual(record["modules"]["traffic"]["state"], "failed")
        self.assertEqual(
            record["modules"]["traffic"]["result"],
            {
                "success": False,
                "error": "TShark exited after a partial capture.",
            },
        )
        self.assertNotIn("packets", record["modules"]["traffic"]["result"])

    def test_failed_scan_for_a_new_target_does_not_reuse_old_results(self):
        first = self._run_complete("127.0.0.1")

        with patch(
            "app.scan_target",
            return_value={"success": False, "error": "Nmap failed."},
        ):
            self._post(
                "/api/scan",
                {"target": "127.0.0.2"},
                expect_success=False,
            )

        current = self._current()

        self.assertNotEqual(current["assessment_id"], first["assessment_id"])
        self.assertEqual(current["target"], "127.0.0.2")
        self.assertEqual(current["modules"]["scan"]["state"], "failed")
        self.assertEqual(current["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(current["modules"]["tls"]["state"], "not_run")
        self.assertEqual(current["modules"]["http"]["state"], "not_run")
        self.assertFalse(current["complete"])

        old = self._detail(first["assessment_id"]).get_json()
        self.assertTrue(old["complete"])
        self.assertEqual(old["target"], "127.0.0.1")

    def test_partial_assessment_is_persisted_with_accurate_states(self):
        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.1"})

        current = self._current()
        history = self._history()
        item = history["assessments"][0]

        self.assertEqual(item["assessment_id"], current["assessment_id"])
        self.assertEqual(item["status"], "partial")
        self.assertFalse(item["complete"])
        self.assertEqual(
            item["modules"],
            {
                "scan": "completed",
                "traffic": "not_run",
                "tls": "not_run",
                "http": "not_run",
            },
        )
        self.assertEqual(item["summary"]["finding_count"], len(
            current["findings"]
        ))
        self.assertGreater(
            item["summary"]["check_counts"]["not_run"],
            0,
        )

        stored = self._detail(current["assessment_id"]).get_json()
        self.assertEqual(stored["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(stored["modules"]["http"]["state"], "not_run")
        self.assertIsNone(stored["analysis"]["traffic"]["packet_count"])

    def test_scanning_the_same_target_creates_a_new_assessment(self):
        first = self._run_complete("127.0.0.1")

        with patch("app.scan_target", return_value=real_scan()):
            self._post("/api/scan", {"target": "127.0.0.1"})

        second = self._current()

        self.assertNotEqual(first["assessment_id"], second["assessment_id"])
        self.assertEqual(second["target"], "127.0.0.1")
        self.assertEqual(second["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(second["modules"]["tls"]["state"], "not_run")
        self.assertEqual(second["modules"]["http"]["state"], "not_run")

        old = self._detail(first["assessment_id"]).get_json()
        self.assertTrue(old["complete"])

        self.assertEqual(self._history()["pagination"]["total"], 2)

    def test_explicit_target_on_traffic_creates_an_isolated_partial(self):
        with patch("app.capture_traffic", return_value=real_traffic()):
            self._post("/api/traffic", {"target": "127.0.0.2"})

        current = self._current()

        self.assertEqual(current["target"], "127.0.0.2")
        self.assertEqual(current["modules"]["scan"]["state"], "not_run")
        self.assertEqual(current["modules"]["traffic"]["state"], "completed")
        self.assertEqual(current["modules"]["tls"]["state"], "not_run")
        self.assertFalse(current["complete"])

    def test_history_pagination_and_validation(self):
        for target in ("127.0.0.1", "127.0.0.2", "127.0.0.3"):
            with patch("app.scan_target", return_value=real_scan()):
                self._post("/api/scan", {"target": target})

        first_page = self._history(limit=2, offset=0)
        second_page = self._history(limit=2, offset=2)

        self.assertEqual(first_page["pagination"]["total"], 3)
        self.assertEqual(len(first_page["assessments"]), 2)
        self.assertTrue(first_page["pagination"]["has_more"])
        self.assertEqual(len(second_page["assessments"]), 1)
        self.assertFalse(second_page["pagination"]["has_more"])
        self.assertEqual(
            first_page["assessments"][0]["target"],
            "127.0.0.3",
        )

        for query in ("limit=0", "limit=101", "limit=text", "offset=-1"):
            with self.subTest(query):
                response = self.client.get(f"/api/assessments?{query}")
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.get_json()["success"])

    def test_unknown_and_malformed_assessment_ids_return_404(self):
        unknown = self.client.get("/api/assessments/" + "WRA-" + "0" * 32)
        malformed = self.client.get("/api/assessments/not-an-assessment")

        self.assertEqual(unknown.status_code, 404)
        self.assertEqual(malformed.status_code, 404)
        self.assertFalse(unknown.get_json()["success"])
        self.assertFalse(malformed.get_json()["success"])

    def test_history_and_detail_do_not_expose_raw_collector_output(self):
        current = self._run_complete("127.0.0.1")

        history_text = self.client.get("/api/assessments").get_data(as_text=True)
        detail_text = self._detail(current["assessment_id"]).get_data(
            as_text=True
        )

        for text in (history_text, detail_text):
            with self.subTest(text=text[:20]):
                self.assertNotIn("Nmap scan report", text)
                self.assertNotIn("raw_certificate", text)
                self.assertNotIn("raw_connection", text)
                self.assertNotIn('"number":', text)
                self.assertNotIn('"output":', text)
                self.assertNotIn("(raw tshark output)", text)

    def test_database_failure_rejects_write_and_preserves_committed_current(self):
        current = self._run_complete("127.0.0.1")
        with patch.object(
            web_app.assessment_repository,
            "save",
            side_effect=StorageError("storage down"),
        ), patch("app.scan_target", return_value=real_scan()):
            response = self.client.post(
                "/api/scan",
                json={"target": "127.0.0.2"},
            )

        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.get_json()["success"])
        self.assertNotIn("assessment_id", response.get_json())
        self.assertEqual(self._current(), current)
        self.assertEqual(web_app.assessment_repository.list_page(10, 0)[1], 1)

        with patch.object(
            web_app.assessment_repository,
            "list_page",
            side_effect=StorageError("storage down"),
        ):
            history = self.client.get("/api/assessments")

        with patch.object(
            web_app.assessment_repository,
            "get_record",
            side_effect=StorageError("storage down"),
        ):
            detail = self.client.get(
                f"/api/assessments/{current['assessment_id']}"
            )

        self.assertEqual(history.status_code, 503)
        self.assertEqual(detail.status_code, 503)
        self.assertFalse(history.get_json()["success"])
        self.assertFalse(detail.get_json()["success"])

    def test_authorization_and_target_validation_are_preserved(self):
        with patch("app.scan_target") as scanner:
            out_of_scope = self.client.post(
                "/api/scan",
                json={"target": "8.8.8.8"},
            )
            unauthorized = self.client.post(
                "/api/scan",
                json={"target": "127.0.0.1", "authorized": False},
            )
            invalid_target = self.client.post(
                "/api/scan",
                json={"target": "not a target!"},
            )
            malformed = self.client.post(
                "/api/scan",
                data="not-json",
                content_type="application/json",
            )

        scanner.assert_not_called()
        self.assertEqual(out_of_scope.status_code, 403)
        self.assertEqual(unauthorized.status_code, 403)
        self.assertEqual(invalid_target.status_code, 400)
        self.assertEqual(malformed.status_code, 400)
        self.assertEqual(self._history()["pagination"]["total"], 0)
        self.assertIsNone(self._current().get("assessment_id"))

    def test_concurrent_scans_create_distinct_isolated_assessments(self):
        targets = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]

        def scan(target):
            client = web_app.app.test_client()
            response = client.post("/api/scan", json={"target": target})
            return response.status_code, response.get_json()

        with patch("app.scan_target", return_value=real_scan()):
            with ThreadPoolExecutor(max_workers=3) as pool:
                results = list(pool.map(scan, targets))

        self.assertEqual([status for status, _ in results], [200, 200, 200])
        self.assertTrue(all(payload["success"] for _, payload in results))

        history = self._history(limit=10)
        self.assertEqual(history["pagination"]["total"], 3)

        identifiers = {
            item["assessment_id"] for item in history["assessments"]
        }
        self.assertEqual(len(identifiers), 3)
        self.assertEqual(
            {item["target"] for item in history["assessments"]},
            set(targets),
        )

        for item in history["assessments"]:
            stored = self._detail(item["assessment_id"]).get_json()
            self.assertEqual(stored["target"], item["target"])
            self.assertEqual(
                stored["modules"]["scan"]["state"],
                "completed",
            )
            self.assertEqual(
                stored["modules"]["traffic"]["state"],
                "not_run",
            )
            self.assertEqual(
                stored["modules"]["tls"]["state"],
                "not_run",
            )
            self.assertEqual(
                stored["modules"]["http"]["state"],
                "not_run",
            )

    def test_get_current_assessment_does_not_write_history(self):
        self._run_complete("127.0.0.1")
        before = self._history()["pagination"]["total"]

        with patch("app.scan_target") as scanner, patch(
            "app.capture_traffic"
        ) as capture, patch("app.analyze_tls") as analyzer:
            for _ in range(3):
                self._current()

        scanner.assert_not_called()
        capture.assert_not_called()
        analyzer.assert_not_called()
        self.assertEqual(self._history()["pagination"]["total"], before)

    def test_current_assessment_survives_an_application_restart(self):
        create_script = """
import json
import app
from tests.fixtures import real_scan, real_traffic, real_tls

app.scan_target = lambda decision, policy: real_scan()
app.capture_traffic = lambda decision, policy, duration=10: real_traffic()
app.analyze_tls = lambda decision, policy, port=8443: real_tls()

client = app.app.test_client()
for path in ("/api/scan", "/api/traffic", "/api/tls"):
    response = client.post(path, json={"target": "127.0.0.1"})
    if response.status_code != 200:
        raise SystemExit(response.get_data(as_text=True))

current = client.get("/api/assessment").get_json()
print(json.dumps({
    "id": current["assessment_id"],
    "complete": current["complete"],
    "findings_id": current["findings_id"],
    "as_of": current["as_of"],
}))
"""

        read_script = """
import json
import app

client = app.app.test_client()
current = client.get("/api/assessment").get_json()
history = client.get("/api/assessments").get_json()
detail = client.get(
    "/api/assessments/" + current["assessment_id"]
).get_json()
print(json.dumps({
    "id": current.get("assessment_id"),
    "complete": current.get("complete"),
    "findings_id": current.get("findings_id"),
    "as_of": current.get("as_of"),
    "target": current.get("target"),
    "history_total": history["pagination"]["total"],
    "detail_id": detail.get("assessment_id"),
    "detail_findings": len(detail.get("findings", [])),
}))
"""

        environment = os.environ.copy()
        environment["WEBRECON_DB_PATH"] = str(self.db_path)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"

        created = subprocess.run(
            [sys.executable, "-c", create_script],
            cwd=REPOSITORY_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(
            created.returncode,
            0,
            created.stderr,
        )
        first = json.loads(created.stdout.strip().splitlines()[-1])

        restored = subprocess.run(
            [sys.executable, "-c", read_script],
            cwd=REPOSITORY_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )

        self.assertEqual(
            restored.returncode,
            0,
            restored.stderr,
        )
        second = json.loads(restored.stdout.strip().splitlines()[-1])

        self.assertEqual(second["id"], first["id"])
        self.assertEqual(second["complete"], first["complete"])
        self.assertEqual(second["findings_id"], first["findings_id"])
        self.assertEqual(second["as_of"], first["as_of"])
        self.assertEqual(second["target"], "127.0.0.1")
        self.assertEqual(second["history_total"], 1)
        self.assertEqual(second["detail_id"], first["id"])
        self.assertGreater(second["detail_findings"], 0)

    def test_corrupt_latest_record_is_not_partially_restored(self):
        current = self._run_complete("127.0.0.1")

        with sqlite3.connect(self.db_path) as connection:
            row = connection.execute(
                "SELECT assessment_json FROM assessments WHERE id = ?",
                (current["assessment_id"],),
            ).fetchone()
            self.assertIsNotNone(row)

            view = json.loads(row[0])
            view["target"] = "127.0.0.2"
            connection.execute(
                "UPDATE assessments SET assessment_json = ? WHERE id = ?",
                (json.dumps(view), current["assessment_id"]),
            )

        self._clear_state()
        web_app._restore_latest_assessment()

        response = self.client.get("/api/assessment")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(self.client.get("/api/report").status_code, 503)
        self.assertEqual(self.client.get(f"/api/assessments/{current['assessment_id']}").status_code, 503)

        with web_app._assessment_lock:
            self.assertIsNone(web_app.current_assessment["id"])
            self.assertTrue(
                all(
                    value is None
                    for value in web_app.assessment_data.values()
                )
            )

    def test_partial_assessment_survives_an_application_restart(self):
        create_script = """
import json
import app
from tests.fixtures import real_scan

app.scan_target = lambda decision, policy: real_scan()

client = app.app.test_client()
response = client.post("/api/scan", json={"target": "127.0.0.2"})
if response.status_code != 200:
    raise SystemExit(response.get_data(as_text=True))

current = client.get("/api/assessment").get_json()
print(json.dumps({
    "id": current["assessment_id"],
    "status": current["status"],
    "complete": current["complete"],
    "findings_id": current["findings_id"],
    "as_of": current["as_of"],
}))
"""

        read_script = """
import json
import app

client = app.app.test_client()
current = client.get("/api/assessment").get_json()
history = client.get("/api/assessments").get_json()
detail = client.get(
    "/api/assessments/" + current["assessment_id"]
).get_json()
print(json.dumps({
    "id": current.get("assessment_id"),
    "status": current.get("status"),
    "complete": current.get("complete"),
    "findings_id": current.get("findings_id"),
    "as_of": current.get("as_of"),
    "target": current.get("target"),
    "modules": {
        name: value["state"]
        for name, value in current["modules"].items()
    },
    "history_total": history["pagination"]["total"],
    "detail_status": detail.get("status"),
    "detail_modules": {
        name: value["state"]
        for name, value in detail["modules"].items()
    },
}))
"""

        first = self._run_script(create_script)
        second = self._run_script(read_script)

        self.assertEqual(second["id"], first["id"])
        self.assertEqual(second["status"], "partial")
        self.assertFalse(second["complete"])
        self.assertEqual(second["findings_id"], first["findings_id"])
        self.assertEqual(second["as_of"], first["as_of"])
        self.assertEqual(second["target"], "127.0.0.2")
        self.assertEqual(
            second["modules"],
            {
                "scan": "completed",
                "traffic": "not_run",
                "tls": "not_run",
                "http": "not_run",
            },
        )
        self.assertEqual(second["history_total"], 1)
        self.assertEqual(second["detail_status"], "partial")
        self.assertEqual(second["detail_modules"], second["modules"])


if __name__ == "__main__":
    unittest.main()
