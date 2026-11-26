"""Phase 2 completion tests.

These cover the behaviours that the P2.1-P2.3 suites do not already assert:

* P2.8 partial failures: one failing collector must never discard the evidence
  another collector produced, and every failure must be represented accurately.
* P2.4 mismatch protection at the read/report boundary: a historical
  assessment keeps its own target and findings while a newer one is current,
  and a scan cannot be pointed at the current id with a different target.
* P2.9 consistency: dashboard identity, history and PDF all resolve to the
  same assessment.

Binding, replacement, persistence identity, queued requests and late results
are already covered by ``tests/test_target_integrity.py`` and are not repeated
here.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.fixtures import real_tls, real_traffic

import app as web_app
from modules import report as report_module
from modules.storage import AssessmentRepository


MODULE_NAMES = ("scan", "traffic", "tls", "http")
TARGET_X = "127.0.0.2"
TARGET_Y = "127.0.0.3"
PDFTOTEXT = shutil.which("pdftotext")


def scan_result(target: str) -> dict[str, object]:
    return {
        "success": True,
        "output": (
            "Starting Nmap 7.99 ( https://nmap.org ) at 2026-01-01 00:00 UTC\n"
            f"Nmap scan report for {target}\n"
            "Host is up (0.0001s latency).\n\n"
            "PORT     STATE SERVICE\n"
            "8000/tcp open  http\n\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds\n"
        ),
        "error": "",
    }


def http_result(target: str) -> dict[str, object]:
    url = f"http://{target}:8000/"

    return {
        "success": True,
        "initial_url": url,
        "final_url": url,
        "status_code": 200,
        "reason": "OK",
        "security_headers": {"Content-Security-Policy": None},
        "headers": {"server": "test"},
        "cookies": [],
        "server": "test",
        "powered_by": None,
        "allowed_methods": [],
        "redirects": [],
        "redirect_loop": False,
        "response_bytes_read": 10,
        "truncated": False,
    }


def pdf_text(path: Path) -> str:
    result = subprocess.run(
        ["pdftotext", "-layout", str(path), "-"],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout


class _ObservedAssessmentLock:
    """RLock wrapper with deterministic ownership and contention signals.

    The production code uses a re-entrant lock. This wrapper preserves that
    behaviour while recording which thread owns the lock and signalling when
    the replacement thread is forced to wait. Tests can therefore prove that
    the capture itself holds the lock instead of merely observing that some
    unrelated thread briefly held it.
    """

    def __init__(self, lock):
        self._lock = lock
        self._state_lock = threading.Lock()
        self._owner = None
        self._depth = 0
        self._interval = 1
        self.replacement_thread_id = None
        self.replacement_blocked = threading.Event()
        self.replacement_acquired = threading.Event()

    def mark_replacement_thread(self, thread_id):
        self.replacement_thread_id = thread_id

    def current_lock_interval(self):
        with self._state_lock:
            return self._interval if self._owner == threading.get_ident() else None

    def acquire(self, blocking=True, timeout=-1):
        thread_id = threading.get_ident()

        # Try without blocking first so contention is observable before the
        # caller parks. This preserves RLock semantics: the underlying lock
        # still decides whether the acquisition succeeds.
        if self._lock.acquire(blocking=False):
            with self._state_lock:
                self._owner = thread_id
                self._depth += 1
            if thread_id == self.replacement_thread_id:
                self.replacement_acquired.set()
            return True

        if thread_id == self.replacement_thread_id:
            self.replacement_blocked.set()

        if not blocking:
            return False

        acquired = self._lock.acquire(blocking=True, timeout=timeout)
        if acquired:
            with self._state_lock:
                self._owner = thread_id
                self._depth += 1
            if thread_id == self.replacement_thread_id:
                self.replacement_acquired.set()
        return acquired

    def release(self):
        with self._state_lock:
            if self._owner != threading.get_ident():
                raise RuntimeError("cannot release an unowned assessment lock")
            self._depth -= 1
            if self._depth == 0:
                self._owner = None
                self._interval += 1
        self._lock.release()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.release()
        return False


class _AssessmentTestCase(unittest.TestCase):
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

    def _post(self, path, payload):
        response = self.client.post(path, json=payload)
        return response.status_code, response.get_json()

    def _current(self):
        response = self.client.get("/api/assessment")
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def _detail(self, assessment_id):
        response = self.client.get(f"/api/assessments/{assessment_id}")
        self.assertEqual(response.status_code, 200)
        return response.get_json()

    def _history_total(self):
        response = self.client.get("/api/assessments")
        self.assertEqual(response.status_code, 200)
        return response.get_json()["pagination"]["total"]

    def _states(self, view):
        return {
            name: view["modules"][name]["state"] for name in MODULE_NAMES
        }

    def _start_scan(self, target):
        with patch("app.scan_target", return_value=scan_result(target)):
            status, created = self._post("/api/scan", {"target": target})

        self.assertEqual(status, 200, created)
        self.assertTrue(created["success"])
        return created["assessment_id"]


class PartialFailureTests(_AssessmentTestCase):
    def test_restored_partial_capture_keeps_packets_and_sibling_states(self):
        assessment_id = self._start_scan(TARGET_X)
        traffic = {**real_traffic(), "success": False, "error": "Capture interrupted."}
        payload = {"target": TARGET_X, "assessment_id": assessment_id}
        with patch("app.capture_traffic", return_value=traffic), patch(
            "app.analyze_tls", return_value={"success": False, "error": "TLS failed."}
        ):
            self.assertEqual(self._post("/api/traffic", payload)[0], 200)
            self.assertEqual(self._post("/api/tls", payload)[0], 200)

        stored = self._detail(assessment_id)
        self._clear_state()
        web_app._restore_latest_assessment()
        restored = self._current()
        self.assertEqual(restored, stored)
        self.assertEqual(self._states(restored), {
            "scan": "completed", "traffic": "partial", "tls": "failed", "http": "not_run",
        })
        self.assertFalse(restored["complete"])
        self.assertEqual(restored["modules"]["traffic"]["error"], "Capture interrupted.")
        self.assertEqual(restored["analysis"]["traffic"]["packet_count"], traffic["packet_count"])
        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertEqual(record["modules"]["traffic"]["result"]["packets"], traffic["packets"])

    def test_scan_evidence_survives_a_tls_failure(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.capture_traffic", return_value=real_traffic()), patch(
            "app.analyze_tls",
            return_value={
                "success": False,
                "error": "OpenSSL exited with status 1.",
            },
        ), patch("app.analyze_http", return_value=http_result(TARGET_X)):
            for path in ("/api/traffic", "/api/tls", "/api/http"):
                status, data = self._post(
                    path, {"target": TARGET_X, "assessment_id": assessment_id}
                )
                self.assertEqual(status, 200, data)

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertFalse(view["complete"])
        self.assertEqual(view["status"], "partial")
        self.assertEqual(
            self._states(view),
            {
                "scan": "completed",
                "traffic": "completed",
                "tls": "failed",
                "http": "completed",
            },
        )
        self.assertEqual(
            view["modules"]["tls"]["error"], "OpenSSL exited with status 1."
        )
        self.assertGreater(len(view["findings"]), 0)

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertIn(TARGET_X, record["modules"]["scan"]["result"]["output"])
        self.assertIsNotNone(record["modules"]["traffic"]["result"])
        self.assertEqual(record["modules"]["tls"]["state"], "failed")
        self.assertEqual(record["target"], TARGET_X)

    def test_traffic_evidence_survives_an_http_failure(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.capture_traffic", return_value=real_traffic()), patch(
            "app.analyze_http",
            return_value={
                "success": False,
                "error": "The target refused the HTTP connection.",
            },
        ):
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)
            self.assertTrue(data["success"])

            status, data = self._post(
                "/api/http",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)
            self.assertFalse(data["success"])

        view = self._current()
        states = self._states(view)
        self.assertEqual(states["scan"], "completed")
        self.assertEqual(states["traffic"], "completed")
        self.assertEqual(states["http"], "failed")
        self.assertEqual(states["tls"], "not_run")

        # Available evidence is still analysed and the missing HTTP evidence is
        # reported as a coverage gap rather than as clean results.
        self.assertGreater(view["summary"]["implemented_check_count"], 0)
        self.assertFalse(
            any(
                finding["module"] == "http"
                for finding in view["findings"]
            ),
            "a failed HTTP collector must not produce HTTP findings",
        )
        gap_modules = {gap["module"] for gap in view["coverage_gaps"]}
        self.assertTrue(gap_modules)
        self.assertEqual(
            view["summary"]["not_tested_count"], len(view["coverage_gaps"])
        )
        self.assertGreater(
            view["summary"]["check_counts"].get("not_run", 0), 0,
            "checks with no available evidence must be reported as not run",
        )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertIsNotNone(record["modules"]["traffic"]["result"])
        self.assertEqual(record["modules"]["traffic"]["state"], "completed")
        self.assertEqual(record["modules"]["http"]["state"], "failed")

    def test_collector_timeout_preserves_successful_results(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.capture_traffic", return_value=real_traffic()), patch(
            "app.analyze_tls",
            side_effect=TimeoutError("TLS analysis exceeded its deadline."),
        ):
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)

            status, data = self._post(
                "/api/tls",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )

        self.assertEqual(status, 200, data)
        self.assertFalse(data["success"])
        self.assertEqual(
            data["error"], "TLS analysis failed unexpectedly."
        )
        self.assertEqual(data["assessment_id"], assessment_id)
        self.assertEqual(data["target"], TARGET_X)

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertEqual(self._states(view)["scan"], "completed")
        self.assertEqual(self._states(view)["traffic"], "completed")
        self.assertEqual(self._states(view)["tls"], "failed")
        self.assertIn(
            "TLS analysis failed unexpectedly.",
            view["modules"]["tls"]["error"],
        )
        self.assertGreater(view["summary"]["implemented_check_count"], 0)
        self.assertFalse(
            any(finding["module"] == "tls" for finding in view["findings"]),
            "a timed-out TLS collector must not produce TLS findings",
        )
        self.assertIn(
            "tls", {gap["module"] for gap in view["coverage_gaps"]}
        )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertIsNotNone(record["modules"]["scan"]["result"])
        self.assertIsNotNone(record["modules"]["traffic"]["result"])

    def test_malformed_collector_response_is_handled_safely(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.analyze_http", return_value={"success": True, "final_url": 42}):
            status, data = self._post(
                "/api/http",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )

        self.assertEqual(status, 200, data)
        self.assertFalse(data["success"])
        self.assertEqual(data["error"], "The module returned an invalid result.")
        self.assertEqual(data["assessment_id"], assessment_id)

        with patch("app.analyze_http", return_value="not a mapping"):
            status, data = self._post(
                "/api/http",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )

        self.assertEqual(status, 200, data)
        self.assertFalse(data["success"])
        self.assertEqual(data["error"], "The module returned an invalid result.")

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertEqual(self._states(view)["http"], "failed")
        self.assertEqual(self._states(view)["scan"], "completed")

    def test_collector_returning_none_is_recorded_as_a_failure(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.capture_traffic", return_value=None):
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )

        self.assertEqual(status, 200, data)
        self.assertFalse(data["success"])
        self.assertEqual(data["assessment_id"], assessment_id)
        self.assertIn("returned no result", data["error"])

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        states = self._states(view)
        self.assertEqual(states["scan"], "completed")
        self.assertEqual(states["traffic"], "failed")
        self.assertEqual(states["tls"], "not_run")
        self.assertIn("returned no result", view["modules"]["traffic"]["error"])
        self.assertFalse(
            any(finding["module"] == "traffic" for finding in view["findings"]),
            "a collector that returned no result must not produce findings",
        )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertEqual(record["modules"]["traffic"]["state"], "failed")
        self.assertFalse(record["modules"]["traffic"]["result"]["success"])
        self.assertNotIn("packets", record["modules"]["traffic"]["result"])
        self.assertIsNone(record["modules"]["tls"]["result"])

    def test_all_collectors_failing_records_an_accurate_failed_state(self):
        with patch(
            "app.scan_target",
            return_value={"success": False, "error": "Nmap exited with status 1."},
        ):
            status, created = self._post("/api/scan", {"target": TARGET_X})

        self.assertEqual(status, 200, created)
        assessment_id = created["assessment_id"]

        failures = {
            "app.capture_traffic": "TShark exited with status 1.",
            "app.analyze_tls": "OpenSSL exited with status 1.",
            "app.analyze_http": "The target refused the HTTP connection.",
        }
        paths = {
            "app.capture_traffic": "/api/traffic",
            "app.analyze_tls": "/api/tls",
            "app.analyze_http": "/api/http",
        }

        for name, message in failures.items():
            with patch(name, return_value={"success": False, "error": message}):
                status, data = self._post(
                    paths[name],
                    {"target": TARGET_X, "assessment_id": assessment_id},
                )
            self.assertEqual(status, 200, data)
            self.assertFalse(data["success"])
            self.assertEqual(data["assessment_id"], assessment_id)

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertFalse(view["complete"])
        self.assertEqual(view["status"], "partial")
        self.assertEqual(
            self._states(view), {name: "failed" for name in MODULE_NAMES}
        )
        self.assertEqual(view["findings"], [])

        for name in MODULE_NAMES:
            self.assertTrue(
                view["modules"][name]["error"],
                f"{name} reported no error message",
            )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertEqual(record["target"], TARGET_X)
        self.assertFalse(record["complete"])
        self.assertEqual(
            {name: record["modules"][name]["state"] for name in MODULE_NAMES},
            {name: "failed" for name in MODULE_NAMES},
        )
        self.assertEqual(self._history_total(), 1)

    def test_retry_after_partial_failure_keeps_the_same_assessment(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.capture_traffic", return_value=real_traffic()):
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)

        with patch(
            "app.analyze_tls",
            return_value={"success": False, "error": "OpenSSL exited with status 1."},
        ):
            status, data = self._post(
                "/api/tls",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)

        partial = self._current()
        self.assertFalse(partial["complete"])
        self.assertEqual(self._states(partial)["tls"], "failed")

        # Retrying the failed module must update the same assessment.
        with patch("app.analyze_tls", return_value=real_tls()):
            status, data = self._post(
                "/api/tls",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)
            self.assertTrue(data["success"])
            self.assertEqual(data["assessment_id"], assessment_id)

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertTrue(view["complete"])
        self.assertEqual(view["status"], "complete")
        self.assertEqual(self._states(view)["tls"], "completed")
        self.assertEqual(self._states(view)["scan"], "completed")
        self.assertEqual(self._states(view)["traffic"], "completed")
        self.assertEqual(self._history_total(), 1)

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertTrue(record["complete"])
        self.assertIsNotNone(record["modules"]["scan"]["result"])
        self.assertIsNotNone(record["modules"]["traffic"]["result"])
        self.assertEqual(record["modules"]["tls"]["state"], "completed")


class Phase2ConsistencyTests(_AssessmentTestCase):
    def _complete_assessment(self, target):
        assessment_id = self._start_scan(target)

        with patch("app.capture_traffic", return_value=real_traffic()), patch(
            "app.analyze_tls", return_value=real_tls()
        ), patch("app.analyze_http", return_value=http_result(target)):
            for path in ("/api/traffic", "/api/tls", "/api/http"):
                status, data = self._post(
                    path, {"target": target, "assessment_id": assessment_id}
                )
                self.assertEqual(status, 200, data)

        return assessment_id

    def test_scan_cannot_reuse_the_current_id_for_a_different_target(self):
        assessment_id = self._start_scan(TARGET_X)

        with patch("app.scan_target") as scan:
            status, data = self._post(
                "/api/scan",
                {"target": TARGET_Y, "assessment_id": assessment_id},
            )

        self.assertEqual(status, 409, data)
        self.assertFalse(data["success"])
        scan.assert_not_called()

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertEqual(self._history_total(), 1)

    def test_historical_detail_keeps_its_own_target_and_findings(self):
        first_id = self._complete_assessment(TARGET_X)
        second_id = self._start_scan(TARGET_Y)

        self.assertNotEqual(first_id, second_id)

        first = self._detail(first_id)
        second = self._detail(second_id)

        self.assertEqual(first["target"], TARGET_X)
        self.assertEqual(second["target"], TARGET_Y)
        self.assertTrue(first["complete"])
        self.assertFalse(second["complete"])

        first_rules = {finding["id"] for finding in first["findings"]}
        second_rules = {finding["id"] for finding in second["findings"]}
        self.assertGreater(len(first_rules), 0)
        self.assertFalse(
            second_rules - first_rules,
            "the second assessment reported findings only the first one had",
        )
        self.assertTrue(
            any(finding["module"] == "http" for finding in first["findings"]),
            "the complete assessment should include HTTP findings",
        )
        self.assertFalse(
            any(finding["module"] == "http" for finding in second["findings"]),
            "a scan-only assessment must not report HTTP findings",
        )

        # The current view stays on the second assessment.
        current = self._current()
        self.assertEqual(current["assessment_id"], second_id)
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(
            {finding["id"] for finding in current["findings"]}, second_rules
        )

    def test_dashboard_and_history_resolve_to_one_assessment(self):
        first_id = self._complete_assessment(TARGET_X)
        second_id = self._start_scan(TARGET_Y)

        current = self._current()
        self.assertEqual(current["assessment_id"], second_id)
        self.assertEqual(current["target"], TARGET_Y)

        response = self.client.get("/api/assessments")
        items = response.get_json()["assessments"]
        self.assertEqual(
            [(item["assessment_id"], item["target"]) for item in items],
            [(second_id, TARGET_Y), (first_id, TARGET_X)],
        )

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is required to read the PDF")
    def test_historical_pdf_uses_the_historical_assessment_only(self):
        first_id = self._complete_assessment(TARGET_X)
        second_id = self._start_scan(TARGET_Y)

        response = self.client.get(f"/api/report?assessment_id={first_id}")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertIn(first_id, response.headers.get("Content-Disposition", ""))
        self.assertEqual(response.headers.get("X-Assessment-Id"), first_id)
        self.assertEqual(response.headers.get("X-Assessment-Target"), TARGET_X)
        self.assertIn(first_id, response.headers.get("X-Report-Filename", ""))

        path = Path(self.directory.name) / "historical.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn(first_id, text)
        self.assertIn(TARGET_X, text)
        self.assertNotIn(TARGET_Y, text)
        self.assertNotIn(second_id, text)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is required to read the PDF")
    def test_historical_pdf_keeps_one_committed_revision(self):
        assessment_id = self._complete_assessment(TARGET_X)
        repo = web_app.assessment_repository
        first = repo.get_record(assessment_id)
        updated_scan = scan_result(TARGET_X)
        updated_scan["output"] += "\nSECOND-REVISION-FIXTURE\n"
        with patch("app.scan_target", return_value=updated_scan):
            status, _ = self._post("/api/scan", {
                "target": TARGET_X, "assessment_id": assessment_id,
            })
        self.assertEqual(status, 200)
        second = repo.get_record(assessment_id)
        repo.save(first)
        self._start_scan(TARGET_Y)

        connect = repo._connect
        committed = []

        def reading_connection():
            connection = connect()

            def commit_before_module_read(statement):
                if "FROM assessment_modules" in statement and not committed:
                    AssessmentRepository(repo.path).save(second)
                    committed.append(True)

            connection.set_trace_callback(commit_before_module_read)
            return connection

        with patch.object(repo, "_connect", side_effect=reading_connection), patch.object(
            report_module, "generate_report", wraps=report_module.generate_report
        ) as render:
            response = self.client.get(f"/api/report?assessment_id={assessment_id}")
        self.assertEqual(committed, [True])
        self.assertEqual(response.status_code, 200)
        self.assertEqual(render.call_args.args[0], first)
        for module in MODULE_NAMES:
            self.assertEqual(render.call_args.kwargs[f"{module}_result"], first["modules"][module]["result"])
        self.assertEqual(response.headers["X-Assessment-Id"], assessment_id)
        self.assertEqual(response.headers["X-Assessment-Target"], TARGET_X)
        self.assertEqual(response.headers["X-Report-Filename"], f"WebRecon_Report_{assessment_id}.pdf")
        path = Path(self.directory.name) / "revision.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)
        self.assertIn(assessment_id, text)
        self.assertIn(f"http://{TARGET_X}:8000/", text)
        self.assertNotIn("SECOND-REVISION-FIXTURE", text)
        self.assertNotIn(TARGET_Y, text)
        self.assertEqual(repo.get_record(assessment_id)["modules"], second["modules"])

    def test_historical_download_rejects_a_superseded_selection(self):
        assessment_id = self._start_scan(TARGET_X)
        detail = self.client.get(f"/api/assessments/{assessment_id}")
        headers = {"X-Assessment-Revision": detail.headers["X-Assessment-Revision"]}
        url = f"/api/report?assessment_id={assessment_id}"
        self.assertEqual(self.client.get(url, headers=headers).status_code, 200)
        with patch("app.analyze_http", return_value=http_result(TARGET_X)):
            status, _ = self._post("/api/http", {"target": TARGET_X, "assessment_id": assessment_id})
        self.assertEqual(status, 200)
        response = self.client.get(url, headers=headers)
        self.assertEqual(response.status_code, 412)
        self.assertFalse(response.get_json()["success"])

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is required to read the PDF")
    def test_current_pdf_is_atomic_under_a_concurrent_replacement(self):
        """A PDF must use one assessment's identity and evidence atomically.

        The report capture is paused inside ``_identity_locked`` while it owns
        the assessment lock. A replacement scan is then started. Its attempt
        to acquire the same lock is observed deterministically, and it cannot
        enter assessment creation until the capture resumes. The report is
        generated only after the replacement has completed, so any unlocked
        evidence or identity read would be visible as mixed content.
        """

        first_id = self._complete_assessment(TARGET_X)
        self.assertEqual(self._history_total(), 1)

        capture_paused = threading.Event()
        release_capture = threading.Event()
        replacement_started = threading.Event()
        replacement_entered = threading.Event()
        replacement_finished = threading.Event()
        report = {}
        replacement = {}
        report_thread_id = {}
        observations = {
            "identity": [],
            "evidence": [],
            "snapshot": [],
            "metadata": [],
        }

        original_lock = web_app._assessment_lock
        observed_lock = _ObservedAssessmentLock(original_lock)
        original_identity = web_app._identity_locked
        original_evidence = web_app._normalized_results_locked
        original_snapshot = web_app.assessment_store.snapshot
        original_begin = web_app._begin_assessment_locked

        original_meta = web_app._meta_locked

        def checking_meta():
            observations["metadata"].append((threading.get_ident(), observed_lock.current_lock_interval()))
            return original_meta()

        def checking_evidence(*args, **kwargs):
            observations["evidence"].append(
                (
                    threading.get_ident(),
                    observed_lock.current_lock_interval(),
                )
            )
            return original_evidence(*args, **kwargs)

        def blocking_identity(*args, **kwargs):
            observations["identity"].append(
                (
                    threading.get_ident(),
                    observed_lock.current_lock_interval(),
                )
            )

            if threading.get_ident() == report_thread_id.get("value"):
                capture_paused.set()
                release_capture.wait(10)

            return original_identity(*args, **kwargs)

        def checking_snapshot(*args, **kwargs):
            observations["snapshot"].append(
                (
                    threading.get_ident(),
                    observed_lock.current_lock_interval(),
                )
            )
            return original_snapshot(*args, **kwargs)

        def signalling_begin(*args, **kwargs):
            replacement_entered.set()
            return original_begin(*args, **kwargs)

        def download():
            report_thread_id["value"] = threading.get_ident()
            client = web_app.app.test_client()
            report["response"] = client.get("/api/report")

        def replace():
            replacement_started.set()
            observed_lock.mark_replacement_thread(threading.get_ident())

            with patch("app.scan_target", return_value=scan_result(TARGET_Y)):
                client = web_app.app.test_client()
                response = client.post("/api/scan", json={"target": TARGET_Y})

            replacement["status"] = response.status_code
            replacement["payload"] = response.get_json()
            replacement_finished.set()

        original_generate = report_module.generate_report

        def generate_after_replacement(*args, **kwargs):
            # Make the PDF generation happen only after B is the current
            # assessment. A split capture would therefore be visible as B's
            # identity paired with A's evidence (or the reverse).
            if replacement_started.is_set() and not replacement_finished.wait(10):
                raise RuntimeError(
                    "the replacement did not finish before report generation"
                )
            return original_generate(*args, **kwargs)

        report_thread = None
        replacement_thread = None

        with patch.object(web_app, "_assessment_lock", observed_lock), patch.object(
            web_app, "_meta_locked", side_effect=checking_meta
        ), patch.object(
            web_app, "_identity_locked", side_effect=blocking_identity
        ), patch.object(
            web_app,
            "_normalized_results_locked",
            side_effect=checking_evidence,
        ), patch.object(
            web_app.assessment_store, "snapshot", side_effect=checking_snapshot
        ), patch.object(
            web_app, "_begin_assessment_locked", side_effect=signalling_begin
        ), patch(
            "modules.report.generate_report",
            side_effect=generate_after_replacement,
        ):
            try:
                report_thread = threading.Thread(target=download)
                report_thread.start()
                self.assertTrue(
                    capture_paused.wait(10),
                    "the report never paused inside the capture",
                )

                # The capture thread itself, not some unrelated thread, must
                # own the lock at the point it reads identity.
                self.assertEqual(
                    observations["identity"][0][0],
                    report_thread_id["value"],
                )
                self.assertTrue(
                    observations["identity"][0][1],
                    "the capture read identity without holding the lock",
                )

                replacement_thread = threading.Thread(target=replace)
                replacement_thread.start()
                self.assertTrue(
                    observed_lock.replacement_blocked.wait(10),
                    "the replacement never contended for the assessment lock",
                )

                # The replacement is blocked before assessment creation. It
                # must not have entered the critical section or completed.
                self.assertFalse(
                    replacement_entered.is_set(),
                    "the replacement entered assessment creation while the "
                    "capture held the lock",
                )
                self.assertFalse(
                    replacement_finished.is_set(),
                    "the replacement completed while the capture held the lock",
                )
            finally:
                release_capture.set()

                if report_thread is not None:
                    report_thread.join(30)
                if replacement_thread is not None:
                    replacement_thread.join(30)

        self.assertFalse(report_thread.is_alive())
        self.assertFalse(replacement_thread.is_alive())

        # Every evidence and snapshot read performed by the report thread must
        # have happened under the same lock as the identity read.
        for name in ("evidence", "identity", "snapshot", "metadata"):
            report_calls = [
                owned
                for thread_id, owned in observations[name]
                if thread_id == report_thread_id["value"]
            ]
            self.assertTrue(report_calls, f"the report never read {name}")
            self.assertTrue(
                all(interval == observations["identity"][0][1] for interval in report_calls),
                f"the report read {name} outside the identity read’s lock interval",
            )

        self.assertEqual(replacement["status"], 200, replacement["payload"])
        second_id = replacement["payload"]["assessment_id"]
        self.assertNotEqual(second_id, first_id)

        response = report["response"]
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertEqual(response.headers.get("X-Assessment-Id"), first_id)
        self.assertEqual(response.headers.get("X-Assessment-Target"), TARGET_X)

        path = Path(self.directory.name) / "atomic.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        # One assessment only: its id, target and evidence.
        self.assertIn(first_id, text)
        self.assertIn(TARGET_X, text)
        self.assertIn(f"Nmap scan report for {TARGET_X}", text)
        self.assertIn(f"http://{TARGET_X}:8000/", text)
        self.assertNotIn(second_id, text)
        self.assertNotIn(TARGET_Y, text)

        current = self._current()
        self.assertEqual(current["assessment_id"], second_id)
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(self._history_total(), 2)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is required to read the PDF")
    def test_current_pdf_matches_the_current_assessment(self):
        first_id = self._complete_assessment(TARGET_X)
        second_id = self._start_scan(TARGET_Y)

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Assessment-Id"), second_id)
        self.assertEqual(response.headers.get("X-Assessment-Target"), TARGET_Y)
        self.assertEqual(
            response.headers.get("X-Report-Filename"),
            "WebRecon_Report_current.pdf",
        )

        path = Path(self.directory.name) / "current.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn(second_id, text)
        self.assertIn(TARGET_Y, text)
        self.assertNotIn(first_id, text)
        self.assertNotIn(TARGET_X, text)


if __name__ == "__main__":
    unittest.main()
