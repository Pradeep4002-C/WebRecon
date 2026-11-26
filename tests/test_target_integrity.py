"""Regression tests for explicit target and assessment binding.

These tests exercise the API contract the dashboard relies on:

* every collector request must name its target explicitly;
* all four collectors for one run share one assessment id and one target;
* requests cannot silently create, replace or overwrite another assessment;
* a missing or mismatched binding is rejected, never redirected to localhost.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.fixtures import real_tls, real_traffic

import app as web_app
from modules.storage import AssessmentConflict, AssessmentRepository


MODULE_NAMES = ("scan", "traffic", "tls", "http")
TARGET_X = "127.0.0.2"
TARGET_Y = "127.0.0.3"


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



def _pinned_requested_normalized(call):
    """Return the requested target carried by a collector invocation."""

    argument = call.args[0]
    pinned = getattr(argument, "pinned", None)
    if pinned is None:
        capability = getattr(argument, "capability", None)
        pinned = getattr(capability, "pinned", None)
    if pinned is None:
        return None
    return pinned.requested.normalized


class TargetIntegrityTestCase(unittest.TestCase):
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

    def _history_total(self):
        response = self.client.get("/api/assessments")
        self.assertEqual(response.status_code, 200)
        return response.get_json()["pagination"]["total"]

    def _collector_patches(self, target):
        return (
            patch("app.scan_target", return_value=scan_result(target)),
            patch("app.capture_traffic", return_value=real_traffic()),
            patch("app.analyze_tls", return_value=real_tls()),
            patch("app.analyze_http", return_value=http_result(target)),
        )

    def _complete_assessment(self, target):
        with self._collector_patches(target)[0] as scan, patch(
            "app.capture_traffic", return_value=real_traffic()
        ), patch("app.analyze_tls", return_value=real_tls()), patch(
            "app.analyze_http", return_value=http_result(target)
        ):
            status, created = self._post("/api/scan", {"target": target})
            self.assertEqual(status, 200, created)
            self.assertTrue(created["success"])
            assessment_id = created["assessment_id"]

            for path in ("/api/traffic", "/api/tls", "/api/http"):
                status, data = self._post(
                    path,
                    {"target": target, "assessment_id": assessment_id},
                )
                self.assertEqual(status, 200, data)
                self.assertTrue(data["success"])

        return self._current()

    # ------------------------------------------------------------------
    # A. one target, one assessment, all collectors
    # ------------------------------------------------------------------

    def test_all_four_collectors_share_one_assessment_and_target(self):
        with self._collector_patches(TARGET_X)[0] as scan, patch(
            "app.capture_traffic", return_value=real_traffic()
        ) as traffic, patch(
            "app.analyze_tls", return_value=real_tls()
        ) as tls, patch(
            "app.analyze_http", return_value=http_result(TARGET_X)
        ) as http:
            status, first = self._post("/api/scan", {"target": TARGET_X})
            self.assertEqual(status, 200, first)
            self.assertEqual(first["target"], TARGET_X)
            assessment_id = first["assessment_id"]
            self.assertTrue(assessment_id)

            for path in ("/api/traffic", "/api/tls", "/api/http"):
                status, data = self._post(
                    path,
                    {"target": TARGET_X, "assessment_id": assessment_id},
                )
                self.assertEqual(status, 200, data)
                self.assertEqual(data["assessment_id"], assessment_id)
                self.assertEqual(data["target"], TARGET_X)

        for collector in (scan, traffic, tls, http):
            collector.assert_called_once()

        # Every collector must receive the same explicitly requested target,
        # not a synthesized localhost or stale assessment target.
        self.assertEqual(
            _pinned_requested_normalized(scan.call_args), TARGET_X
        )
        self.assertEqual(
            _pinned_requested_normalized(traffic.call_args), TARGET_X
        )
        self.assertEqual(
            _pinned_requested_normalized(tls.call_args), TARGET_X
        )
        self.assertEqual(
            _pinned_requested_normalized(http.call_args), TARGET_X
        )

        view = self._current()
        self.assertEqual(view["assessment_id"], assessment_id)
        self.assertEqual(view["target"], TARGET_X)
        self.assertTrue(view["complete"])
        self.assertEqual(
            {name: view["modules"][name]["state"] for name in MODULE_NAMES},
            {name: "completed" for name in MODULE_NAMES},
        )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertEqual(record["target"], TARGET_X)
        for name in MODULE_NAMES:
            self.assertEqual(record["modules"][name]["state"], "completed")
            self.assertIsNotNone(record["modules"][name]["result"])

        self.assertIn(TARGET_X, record["modules"]["scan"]["result"]["output"])
        self.assertIn(
            TARGET_X, record["modules"]["http"]["result"]["final_url"]
        )

    # ------------------------------------------------------------------
    # A2. each collector receives the explicitly requested target
    # ------------------------------------------------------------------

    def test_each_collector_receives_the_explicitly_requested_target(self):
        with self._collector_patches(TARGET_X)[0] as scan, patch(
            "app.capture_traffic", return_value=real_traffic()
        ) as traffic, patch(
            "app.analyze_tls", return_value=real_tls()
        ) as tls, patch(
            "app.analyze_http", return_value=http_result(TARGET_X)
        ) as http:
            status, first = self._post("/api/scan", {"target": TARGET_X})
            self.assertEqual(status, 200, first)
            assessment_id = first["assessment_id"]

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

            status, data = self._post(
                "/api/http",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, data)

        self.assertEqual(_pinned_requested_normalized(scan.call_args), TARGET_X)
        self.assertEqual(
            _pinned_requested_normalized(traffic.call_args), TARGET_X
        )
        self.assertEqual(_pinned_requested_normalized(tls.call_args), TARGET_X)
        self.assertEqual(_pinned_requested_normalized(http.call_args), TARGET_X)

    # ------------------------------------------------------------------
    # C2. missing targets are rejected without localhost fallback
    # ------------------------------------------------------------------

    def test_missing_target_does_not_create_an_assessment_or_fallback(self):
        with patch("app.scan_target") as scan, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls, patch(
            "app.analyze_http"
        ) as http:
            for path in ("/api/scan", "/api/traffic", "/api/tls", "/api/http"):
                with self.subTest(path=path, body="empty"):
                    status, data = self._post(path, {})
                    self.assertEqual(status, 400, data)
                    self.assertFalse(data["success"])
                    self.assertEqual(data["error"], "A target is required.")

                with self.subTest(path=path, body="blank"):
                    status, data = self._post(
                        path, {"target": "   ", "assessment_id": "WRA-" + "0" * 32}
                    )
                    self.assertEqual(status, 400, data)
                    self.assertFalse(data["success"])
                    self.assertEqual(data["error"], "A target is required.")

        for collector in (scan, traffic, tls, http):
            collector.assert_not_called()

        current = self._current()
        self.assertIsNone(current.get("assessment_id"))
        self.assertIsNone(current.get("target"))
        self.assertEqual(self._history_total(), 0)

    # ------------------------------------------------------------------
    # C3. invalid targets are rejected for every collector
    # ------------------------------------------------------------------

    def test_invalid_targets_are_rejected_for_every_collector(self):
        invalid_values = (
            "not a target!",
            "http://127.0.0.1",
            "127.0.0.1/33",
            "127.0.0.1 extra",
            123,
            ["127.0.0.1"],
        )

        with patch("app.scan_target") as scan, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls, patch(
            "app.analyze_http"
        ) as http:
            for value in invalid_values:
                for path in (
                    "/api/scan",
                    "/api/traffic",
                    "/api/tls",
                    "/api/http",
                ):
                    with self.subTest(value=value, path=path):
                        status, data = self._post(path, {"target": value})
                        self.assertEqual(status, 400, data)
                        self.assertFalse(data["success"])
                        self.assertIn(
                            data["error"],
                            {
                                "A target is required.",
                                "Invalid target.",
                                "Invalid target configuration.",
                            },
                        )

        for collector in (scan, traffic, tls, http):
            collector.assert_not_called()

        current = self._current()
        self.assertIsNone(current.get("assessment_id"))
        self.assertEqual(self._history_total(), 0)

    # ------------------------------------------------------------------
    # C4. non-object and malformed bodies never reach target resolution
    # ------------------------------------------------------------------

    def test_malformed_and_non_object_bodies_are_rejected(self):
        with patch("app.scan_target") as scan, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls, patch(
            "app.analyze_http"
        ) as http:
            for path in ("/api/scan", "/api/traffic", "/api/tls", "/api/http"):
                with self.subTest(path=path, case="non-object"):
                    response = self.client.post(path, json=["127.0.0.1"])
                    self.assertEqual(response.status_code, 400)
                    self.assertEqual(
                        response.get_json()["error"], "Invalid request."
                    )

                with self.subTest(path=path, case="malformed"):
                    response = self.client.post(
                        path,
                        data="{not json",
                        content_type="application/json",
                    )
                    self.assertEqual(response.status_code, 400)
                    self.assertEqual(
                        response.get_json()["error"], "Invalid request."
                    )

        for collector in (scan, traffic, tls, http):
            collector.assert_not_called()

        current = self._current()
        self.assertIsNone(current.get("assessment_id"))
        self.assertIsNone(current.get("target"))
        self.assertEqual(self._history_total(), 0)

    # ------------------------------------------------------------------
    # D2. stale targets and assessment ids are rejected for all collectors
    # ------------------------------------------------------------------

    def test_stale_target_and_assessment_are_rejected_for_all_collectors(self):
        first = self._complete_assessment(TARGET_X)
        first_id = first["assessment_id"]

        second = self._complete_assessment(TARGET_Y)
        self.assertEqual(second["target"], TARGET_Y)

        with patch("app.capture_traffic") as traffic, patch(
            "app.analyze_tls"
        ) as tls, patch("app.analyze_http") as http, patch(
            "app.scan_target"
        ) as scan:
            for path in ("/api/traffic", "/api/tls", "/api/http"):
                with self.subTest(path=path, case="old-id-old-target"):
                    status, data = self._post(
                        path,
                        {"target": TARGET_X, "assessment_id": first_id},
                    )
                    self.assertEqual(status, 409, data)
                    self.assertFalse(data["success"])

                with self.subTest(path=path, case="no-id-old-target"):
                    status, data = self._post(path, {"target": TARGET_X})
                    self.assertEqual(status, 409, data)
                    self.assertFalse(data["success"])

                with self.subTest(path=path, case="old-id-new-target"):
                    status, data = self._post(
                        path,
                        {"target": TARGET_Y, "assessment_id": first_id},
                    )
                    self.assertEqual(status, 409, data)
                    self.assertFalse(data["success"])

            with self.subTest(path="/api/scan", case="old-id"):
                status, data = self._post(
                    "/api/scan",
                    {"target": TARGET_X, "assessment_id": first_id},
                )
                self.assertEqual(status, 409, data)
                self.assertFalse(data["success"])

        for collector in (scan, traffic, tls, http):
            collector.assert_not_called()

        current = self._current()
        self.assertEqual(current["assessment_id"], second["assessment_id"])
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(self._history_total(), 2)

    # ------------------------------------------------------------------
    # B. two targets never share results
    # ------------------------------------------------------------------

    def test_second_target_does_not_inherit_first_target_results(self):
        first = self._complete_assessment(TARGET_X)
        first_id = first["assessment_id"]

        second = self._complete_assessment(TARGET_Y)
        second_id = second["assessment_id"]

        self.assertNotEqual(first_id, second_id)
        self.assertEqual(second["target"], TARGET_Y)
        self.assertEqual(self._history_total(), 2)

        second_record = web_app.assessment_repository.get_record(second_id)
        self.assertEqual(second_record["target"], TARGET_Y)
        self.assertIn(
            TARGET_Y, second_record["modules"]["scan"]["result"]["output"]
        )
        self.assertNotIn(
            TARGET_X, second_record["modules"]["scan"]["result"]["output"]
        )
        self.assertIn(
            TARGET_Y, second_record["modules"]["http"]["result"]["final_url"]
        )

        first_record = web_app.assessment_repository.get_record(first_id)
        self.assertEqual(first_record["target"], TARGET_X)
        self.assertIn(
            TARGET_X, first_record["modules"]["scan"]["result"]["output"]
        )
        self.assertEqual(
            first_record["modules"]["http"]["result"]["final_url"],
            f"http://{TARGET_X}:8000/",
        )

    # ------------------------------------------------------------------
    # C. no target is rejected, never localhost
    # ------------------------------------------------------------------

    def test_requests_without_a_target_are_rejected(self):
        established = self._complete_assessment(TARGET_X)
        assessment_id = established["assessment_id"]

        with patch("app.scan_target") as scan, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls, patch(
            "app.analyze_http"
        ) as http:
            for path in ("/api/scan", "/api/traffic", "/api/tls", "/api/http"):
                with self.subTest(path=path):
                    status, data = self._post(path, {})
                    self.assertEqual(status, 400, data)
                    self.assertEqual(
                        data["error"], "A target is required."
                    )
                    self.assertFalse(data["success"])

                    status, data = self._post(
                        path, {"target": "", "assessment_id": assessment_id}
                    )
                    self.assertEqual(status, 400, data)
                    self.assertEqual(
                        data["error"], "A target is required."
                    )

        for collector in (scan, traffic, tls, http):
            collector.assert_not_called()

        current = self._current()
        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["target"], TARGET_X)
        self.assertEqual(self._history_total(), 1)

    # ------------------------------------------------------------------
    # D. wrong assessment id never overwrites anything
    # ------------------------------------------------------------------

    def test_wrong_assessment_id_is_rejected_without_overwrite(self):
        first = self._complete_assessment(TARGET_X)
        first_id = first["assessment_id"]
        before = json.dumps(
            web_app.assessment_repository.get_record(first_id),
            sort_keys=True,
            default=str,
        )

        with patch("app.capture_traffic") as traffic:
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": "WRA-" + "0" * 32},
            )
            self.assertEqual(status, 404, data)
            self.assertFalse(data["success"])

            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": "not-an-id"},
            )
            self.assertEqual(status, 400, data)

        traffic.assert_not_called()
        self.assertEqual(self._current()["assessment_id"], first_id)

        after = json.dumps(
            web_app.assessment_repository.get_record(first_id),
            sort_keys=True,
            default=str,
        )
        self.assertEqual(before, after)

        second = self._complete_assessment(TARGET_Y)

        with patch("app.capture_traffic") as traffic:
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": first_id},
            )
            self.assertEqual(status, 409, data)
            self.assertFalse(data["success"])

        traffic.assert_not_called()
        self.assertEqual(self._current()["assessment_id"], second["assessment_id"])
        self.assertEqual(
            web_app.assessment_repository.get_record(first_id)["target"],
            TARGET_X,
        )

    # ------------------------------------------------------------------
    # E. target changes during an active assessment are rejected
    # ------------------------------------------------------------------

    def test_changing_target_mid_assessment_is_rejected(self):
        with patch("app.scan_target", return_value=scan_result(TARGET_X)):
            status, created = self._post("/api/scan", {"target": TARGET_X})
            self.assertEqual(status, 200, created)

        assessment_id = created["assessment_id"]

        with patch("app.capture_traffic") as traffic, patch(
            "app.analyze_tls"
        ) as tls:
            # Mismatched id/target pair.
            status, data = self._post(
                "/api/traffic",
                {"target": TARGET_Y, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 409, data)

            # A different target without an id must not replace the active one.
            status, data = self._post("/api/traffic", {"target": TARGET_Y})
            self.assertEqual(status, 409, data)

        traffic.assert_not_called()
        tls.assert_not_called()

        current = self._current()
        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["target"], TARGET_X)
        self.assertEqual(
            current["modules"]["scan"]["state"], "completed"
        )
        self.assertEqual(self._history_total(), 1)

        # A scan is the explicit way to start a new assessment for a new target.
        with patch("app.scan_target", return_value=scan_result(TARGET_Y)):
            status, created = self._post("/api/scan", {"target": TARGET_Y})
            self.assertEqual(status, 200, created)

        current = self._current()
        self.assertNotEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(self._history_total(), 2)

    # ------------------------------------------------------------------
    # F. a failing collector keeps the rest of the assessment intact
    # ------------------------------------------------------------------

    def test_failed_collector_keeps_one_assessment_and_reports_partial(self):
        with patch("app.scan_target", return_value=scan_result(TARGET_X)):
            status, created = self._post("/api/scan", {"target": TARGET_X})
            self.assertEqual(status, 200, created)

        assessment_id = created["assessment_id"]

        with patch(
            "app.capture_traffic",
            return_value={
                "success": False,
                "error": "TShark exited after a partial capture.",
            },
        ):
            status, failed = self._post(
                "/api/traffic",
                {"target": TARGET_X, "assessment_id": assessment_id},
            )
            self.assertEqual(status, 200, failed)
            self.assertFalse(failed["success"])
            self.assertEqual(failed["assessment_id"], assessment_id)

        with patch("app.analyze_tls", return_value=real_tls()), patch(
            "app.analyze_http", return_value=http_result(TARGET_X)
        ):
            for path in ("/api/tls", "/api/http"):
                status, data = self._post(
                    path,
                    {"target": TARGET_X, "assessment_id": assessment_id},
                )
                self.assertEqual(status, 200, data)
                self.assertEqual(data["assessment_id"], assessment_id)

        current = self._current()
        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["target"], TARGET_X)
        self.assertFalse(current["complete"])
        self.assertEqual(current["status"], "partial")
        self.assertEqual(current["modules"]["scan"]["state"], "completed")
        self.assertEqual(current["modules"]["tls"]["state"], "completed")
        self.assertEqual(current["modules"]["http"]["state"], "completed")
        self.assertEqual(current["modules"]["traffic"]["state"], "failed")
        self.assertEqual(
            current["modules"]["traffic"]["error"],
            "TShark exited after a partial capture.",
        )

        record = web_app.assessment_repository.get_record(assessment_id)
        self.assertFalse(record["complete"])
        self.assertEqual(
            record["modules"]["traffic"]["error"],
            "TShark exited after a partial capture.",
        )
        self.assertEqual(record["modules"]["scan"]["state"], "completed")
        self.assertEqual(record["modules"]["http"]["state"], "completed")

    # ------------------------------------------------------------------
    # G. an overlapping request cannot join a replaced assessment
    # ------------------------------------------------------------------

    def test_queued_collector_request_cannot_join_a_replaced_assessment(self):
        first = self._complete_assessment(TARGET_X)
        first_id = first["assessment_id"]

        started = threading.Event()
        release = threading.Event()

        def slow_scan(*args, **kwargs):
            started.set()
            release.wait(10)
            return scan_result(TARGET_Y)

        responses = {}

        def post(key, path, payload):
            client = web_app.app.test_client()
            response = client.post(path, json=payload)
            responses[key] = (response.status_code, response.get_json())

        with patch("app.scan_target", side_effect=slow_scan), patch(
            "app.capture_traffic"
        ) as traffic:
            scan_thread = threading.Thread(
                target=post, args=("scan", "/api/scan", {"target": TARGET_Y})
            )
            scan_thread.start()
            self.assertTrue(started.wait(10), "the scan never started")

            # This request is bound to the previous assessment and arrives
            # while the replacement scan is still running.
            traffic_thread = threading.Thread(
                target=post,
                args=(
                    "traffic",
                    "/api/traffic",
                    {"target": TARGET_X, "assessment_id": first_id},
                ),
            )
            traffic_thread.start()
            traffic_thread.join(0.2)
            self.assertTrue(
                traffic_thread.is_alive(),
                "the traffic request was not serialised behind the scan",
            )

            release.set()
            scan_thread.join(10)
            traffic_thread.join(10)

        self.assertFalse(scan_thread.is_alive())
        self.assertFalse(traffic_thread.is_alive())

        status, payload = responses["scan"]
        self.assertEqual(status, 200, payload)
        replacement_id = payload["assessment_id"]
        self.assertNotEqual(replacement_id, first_id)

        status, payload = responses["traffic"]
        self.assertEqual(status, 409, payload)
        self.assertFalse(payload["success"])
        traffic.assert_not_called()

        current = self._current()
        self.assertEqual(current["assessment_id"], replacement_id)
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(current["modules"]["traffic"]["state"], "not_run")

        # The replaced assessment keeps exactly the evidence it had.
        replaced = web_app.assessment_repository.get_record(first_id)
        self.assertEqual(replaced["target"], TARGET_X)
        self.assertEqual(replaced["modules"]["traffic"]["state"], "completed")
        self.assertEqual(self._history_total(), 2)

    # ------------------------------------------------------------------
    # H. a result arriving after an identity change is never stored
    # ------------------------------------------------------------------

    def test_late_result_for_a_replaced_assessment_is_not_stored(self):
        first = self._complete_assessment(TARGET_X)
        first_id = first["assessment_id"]

        previous = web_app.assessment_repository.get_record(first_id)

        with patch("app.scan_target", return_value=scan_result(TARGET_Y)):
            status, created = self._post("/api/scan", {"target": TARGET_Y})
            self.assertEqual(status, 200, created)

        replacement_id = created["assessment_id"]
        self.assertNotEqual(replacement_id, first_id)

        late = {
            "success": True,
            "packet_count": 0,
            "packets": [],
            "protocol_counts": {},
            "dns_queries": [],
            "dns_responses": [],
            "http_requests": [],
            "http_responses": [],
            "output": "late result from the replaced assessment",
            "error": "",
        }

        with self.assertRaises(AssessmentConflict):
            web_app._record_module_result(
                "traffic", late, web_app._utc_now(),
                assessment_id=first_id, expected_current=previous,
            )

        current = self._current()
        self.assertEqual(current["assessment_id"], replacement_id)
        self.assertEqual(current["target"], TARGET_Y)
        self.assertEqual(current["modules"]["traffic"]["state"], "not_run")

        replaced = web_app.assessment_repository.get_record(first_id)
        self.assertEqual(replaced["target"], TARGET_X)
        self.assertEqual(
            replaced["modules"]["traffic"]["state"], "completed"
        )
        self.assertNotEqual(
            replaced["modules"]["traffic"]["result"].get("output"),
            late["output"],
        )

        replacement = web_app.assessment_repository.get_record(replacement_id)
        self.assertEqual(replacement["target"], TARGET_Y)
        self.assertIsNone(replacement["modules"]["traffic"]["result"])


class HostnameContinuityTests(unittest.TestCase):
    target = "example.test"
    resolver = "core.resolver.SystemResolver.resolve"

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        repo = AssessmentRepository(Path(workspace.name) / "assessments.sqlite3")
        self.repo = repo
        self.state = dict.fromkeys(web_app.current_assessment)
        self.enterContext(patch.object(web_app, "assessment_repository", repo))
        self.enterContext(patch.object(web_app, "current_assessment", self.state))
        self.enterContext(patch.object(web_app, "assessment_data", dict.fromkeys(MODULE_NAMES)))
        self.enterContext(patch.object(web_app, "assessment_meta", {name: {} for name in MODULE_NAMES}))
        self.enterContext(patch.object(web_app, "assessment_store", web_app.AssessmentStore()))
        self.client = web_app.app.test_client()

    def start_scan(self, addresses):
        with patch(self.resolver, return_value=addresses), patch(
            "app.scan_target", return_value=scan_result(addresses[0])
        ):
            response = self.client.post("/api/scan", json={"target": self.target})
        self.assertEqual(response.status_code, 200)
        return response.get_json()["assessment_id"]

    def test_changed_address_rejects_all_collectors_and_preserves_evidence(self):
        assessment_id = self.start_scan((TARGET_X,))
        original = self.repo.get_record(assessment_id)
        current = self.client.get("/api/assessment").get_json()
        for module, collector in zip(
            MODULE_NAMES, ("scan_target", "capture_traffic", "analyze_tls", "analyze_http")
        ):
            with self.subTest(module=module), patch(self.resolver, return_value=(TARGET_Y,)), patch(
                f"app.{collector}"
            ) as run:
                response = self.client.post(
                    f"/api/{module}", json={"target": self.target, "assessment_id": assessment_id}
                )
                self.assertEqual(response.status_code, 409)
                self.assertFalse(response.get_json()["success"])
                run.assert_not_called()
        self.assertEqual(self.repo.get_record(assessment_id), original)
        self.assertEqual(self.client.get("/api/assessment").get_json(), current)
        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["target"], self.target)

    def test_unchanged_address_allows_attachment(self):
        assessment_id = self.start_scan((TARGET_X,))
        with patch(self.resolver, return_value=(TARGET_X,)), patch(
            "app.analyze_http", return_value=http_result(self.target)
        ) as run:
            response = self.client.post("/api/http", json={"target": self.target})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["assessment_id"], assessment_id)
        self.assertEqual(run.call_args.args[0].pinned.addresses, (TARGET_X,))

    def test_dual_stack_set_ignores_order_duplicates_and_mapped_ipv4(self):
        assessment_id = self.start_scan((TARGET_X, "::1"))
        payload = {"target": self.target, "assessment_id": assessment_id}
        with patch("app.scan_target", return_value=scan_result(TARGET_X)) as run:
            with patch(self.resolver, return_value=("::1", "::ffff:127.0.0.2", TARGET_X)):
                self.assertEqual(self.client.post("/api/scan", json=payload).status_code, 200)
            self.assertEqual(run.call_args.args[0].pinned.addresses, (TARGET_X, "::1"))
            with patch(self.resolver, return_value=(TARGET_Y, "::1")):
                self.assertEqual(self.client.post("/api/scan", json=payload).status_code, 409)
            run.assert_called_once()

    def test_added_removed_or_replaced_addresses_conflict(self):
        initial = (TARGET_X, TARGET_Y, "::1", "fd00::1")
        assessment_id = self.start_scan(initial)
        payload = {"target": self.target, "assessment_id": assessment_id}
        with patch("app.scan_target", return_value=scan_result(TARGET_X)) as run:
            with patch(self.resolver, return_value=initial[::-1]):
                self.assertEqual(self.client.post("/api/scan", json=payload).status_code, 200)
            self.assertEqual(run.call_args.args[0].pinned.addresses, tuple(sorted(initial)))
            for addresses in (
                (*initial, "fd00::2"), initial[:-1], (TARGET_X, TARGET_Y, "::1", "fd00::2")
            ):
                with self.subTest(addresses=addresses), patch(self.resolver, return_value=addresses):
                    self.assertEqual(self.client.post("/api/scan", json=payload).status_code, 409)
            run.assert_called_once()

    def test_pin_survives_process_restart(self):
        assessment_id = self.start_scan((TARGET_X,))
        result = subprocess.run(
            [sys.executable, "-c", """
import json
import sys
from unittest.mock import patch
import app

client = app.app.test_client()
assessment_id = sys.argv[1]
current = client.get("/api/assessment").get_json()
history = client.get(f"/api/assessments/{assessment_id}").get_json()
with patch("core.resolver.SystemResolver.resolve", return_value=("127.0.0.3",)), patch("app.analyze_http") as collector:
    response = client.post("/api/http", json={"target": current["target"], "assessment_id": assessment_id})
    collector.assert_not_called()
print(json.dumps([current, history, response.status_code]))
""", assessment_id],
            cwd=Path(web_app.__file__).resolve().parent,
            env={**os.environ, "WEBRECON_DB_PATH": str(self.repo.path)},
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        current, history, status = json.loads(result.stdout)
        self.assertEqual(current, history)
        self.assertEqual(current["assessment_id"], assessment_id)
        self.assertEqual(current["hostname_addresses"], [TARGET_X])
        self.assertEqual(status, 409)

    def test_legacy_hostname_remains_readable_and_requires_new_scan(self):
        assessment_id = self.start_scan((TARGET_X,))
        record = self.repo.get_record(assessment_id)
        del record["view_model"]["hostname_addresses"]
        with sqlite3.connect(self.repo.path) as connection:
            connection.execute("UPDATE assessments SET assessment_json = ? WHERE id = ?",
                               (json.dumps(record["view_model"]), assessment_id))
        web_app._restore_latest_assessment()
        self.assertEqual(self.client.get("/api/assessment").get_json(), record["view_model"])
        with patch(self.resolver, return_value=(TARGET_X,)), patch("app.analyze_http") as run:
            response = self.client.post("/api/http", json={"target": self.target})
        self.assertEqual(response.status_code, 409)
        run.assert_not_called()
        replacement_id = self.start_scan((TARGET_Y,))
        self.assertNotEqual(replacement_id, assessment_id)
        self.assertEqual(self.repo.get_record(assessment_id), record)


if __name__ == "__main__":
    unittest.main()
