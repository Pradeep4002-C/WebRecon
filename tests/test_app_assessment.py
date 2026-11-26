"""Tests for the Flask ``GET /api/assessment`` integration.

The route must expose the existing assessment view-model without starting a
collector, fabricating findings, or treating unavailable module data as a
clean or zero-valued result.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

# Importing the tests package first configures the isolated database path.
# ``unittest discover -s tests`` imports test modules as top-level modules, so
# package initialisation is not guaranteed to run before the Flask app import.
from tests.fixtures import real_inputs, real_scan, real_tls, real_traffic

import app as web_app
from modules.analysis import analyze
from modules.assessment import build_assessment
from modules.storage import AssessmentRepository
from modules.findings import (
    CHECK_STATUSES,
    SEVERITY_RANK,
    evaluate,
)


MODULE_NAMES = ("scan", "traffic", "tls", "http")


class AssessmentEndpointTestCase(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(web_app, "assessment_repository", AssessmentRepository(directory / "app.sqlite3")))
        self.client = web_app.app.test_client()
        self._original_data = copy.deepcopy(web_app.assessment_data)
        self._original_meta = copy.deepcopy(web_app.assessment_meta)
        self._original_current = copy.deepcopy(web_app.current_assessment)
        self._clear_state()

    def tearDown(self):
        with web_app._assessment_lock:
            web_app.assessment_data.clear()
            web_app.assessment_data.update(copy.deepcopy(self._original_data))
            web_app.assessment_meta.clear()
            web_app.assessment_meta.update(copy.deepcopy(self._original_meta))
            web_app.current_assessment.clear()
            web_app.current_assessment.update(copy.deepcopy(self._original_current))
        web_app.assessment_store.reset()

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

    def _set_results(self, scan=None, traffic=None, tls=None, meta=None):
        # These view tests use synthetic, ID-less inputs. Collector tests use SQLite.
        self.enterContext(patch.object(web_app, "_refresh_current_locked", return_value=None))
        with web_app._assessment_lock:
            web_app.assessment_data.update(
                scan=scan, traffic=traffic, tls=tls
            )
            if meta is not None:
                web_app.assessment_meta.clear()
                web_app.assessment_meta.update(copy.deepcopy(meta))
            web_app.current_assessment.update({
                "id": None,
                "target": None,
                "target_kind": None,
                "created_at": None,
                "updated_at": None,
                "completed_at": None,
            })
        web_app.assessment_store.reset()

    def _get_assessment(self):
        response = self.client.get("/api/assessment")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertTrue(response.is_json)
        return response.get_json()


class AssessmentEndpointStateTests(AssessmentEndpointTestCase):
    def test_route_exists_and_rejects_post(self):
        self.assertEqual(self.client.get("/api/assessment").status_code, 200)
        self.assertEqual(self.client.post("/api/assessment").status_code, 405)

    def test_no_collector_has_run(self):
        data = self._get_assessment()

        self.assertFalse(data["complete"])
        self.assertEqual(
            {name: item["state"] for name, item in data["modules"].items()},
            {name: "not_run" for name in MODULE_NAMES},
        )
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["observations"], [])
        self.assertEqual(
            {item["status"] for item in data["checks"]},
            {"not_run"},
        )
        self.assertGreater(data["summary"]["not_tested_count"], 0)

    def test_missing_data_is_not_the_same_as_a_zero_packet_capture(self):
        not_run = self._get_assessment()

        self._set_results(
            scan=real_scan(),
            traffic={
                "success": True,
                "packet_count": 0,
                "protocol_counts": {},
                "packets": [],
                "error": None,
            },
            tls=real_tls(),
        )
        empty_capture = self._get_assessment()

        self.assertEqual(
            not_run["modules"]["traffic"]["state"], "not_run"
        )
        self.assertEqual(
            empty_capture["modules"]["traffic"]["state"], "completed"
        )
        self.assertEqual(
            self._check(not_run, "WR-TRF-01")["status"], "not_run"
        )
        self.assertEqual(
            self._check(empty_capture, "WR-TRF-01")["status"],
            "inconclusive",
        )
        self.assertEqual(empty_capture["analysis"]["traffic"]["packet_count"], 0)

    def test_successful_assessment_matches_the_shared_view_model(self):
        scan, traffic, tls = real_inputs()
        meta = {
            "scan": {
                "started_at": "2026-11-20T10:00:00Z",
                "completed_at": "2026-11-20T10:00:13Z",
                "duration_seconds": 13.2,
            },
            "traffic": {
                "started_at": "2026-11-20T10:00:14Z",
                "completed_at": "2026-11-20T10:00:24Z",
                "duration_seconds": 10.0,
            },
            "tls": {
                "started_at": "2026-11-20T10:00:25Z",
                "completed_at": "2026-11-20T10:00:26Z",
                "duration_seconds": 1.0,
            },
        }
        self._set_results(scan, traffic, tls, meta)

        data = self._get_assessment()
        as_of = datetime.fromisoformat(
            data["as_of"].replace("Z", "+00:00")
        )
        expected = build_assessment(
            scan, traffic, tls, meta, as_of=as_of
        )

        self.assertEqual(data, expected)
        self.assertTrue(data["complete"])
        self.assertEqual(
            {name: item["state"] for name, item in data["modules"].items()},
            {**{name: "completed" for name in ("scan", "traffic", "tls")}, "http": "not_run"},
        )
        self.assertEqual(
            data["modules"]["scan"]["duration_seconds"], 13.2
        )
        self.assertEqual(data["summary"]["finding_count"], len(data["findings"]))
        self.assertGreater(len(data["findings"]), 0)
        self.assertGreater(len(data["observations"]), 0)

    def test_findings_come_from_real_evidence_and_only_confirmed_items_have_severity(self):
        self._set_results(*real_inputs())
        data = self._get_assessment()

        findings = data["findings"]
        observations = data["observations"]

        self.assertTrue(findings)
        self.assertTrue(observations)
        for finding in findings:
            self.assertIn(finding["severity"], SEVERITY_RANK)
            self.assertTrue(finding["evidence"])
            self.assertEqual(finding["module"], "scan")
            self.assertTrue(finding["title"])
            self.assertTrue(finding["description"])
            self.assertTrue(finding["recommendation"])
        for observation in observations:
            self.assertNotIn("severity", observation)
            self.assertTrue(observation["evidence"])

        self.assertIn(
            "WR-NET-02", [finding["id"] for finding in findings]
        )
        self.assertIn(
            "WR-TLS-01", [observation["id"] for observation in observations]
        )

        expected = evaluate(analyze(*real_inputs(), datetime.fromisoformat(
            data["as_of"].replace("Z", "+00:00")
        )))
        self.assertEqual(data["findings"], expected["findings"])
        self.assertEqual(data["observations"], expected["observations"])
        self.assertEqual(data["checks"], expected["checks"])
        self.assertEqual(data["coverage_gaps"], expected["coverage_gaps"])

    def test_check_statuses_are_preserved(self):
        self._set_results(*real_inputs())
        data = self._get_assessment()

        statuses = {item["status"] for item in data["checks"]}
        self.assertTrue(statuses <= CHECK_STATUSES)
        self.assertIn("confirmed", statuses)
        self.assertIn("observed", statuses)
        self.assertIn("passed", statuses)
        self.assertEqual(
            data["status_definitions"]["not_tested"]["label"],
            "Not tested",
        )
        self.assertEqual(
            data["summary"]["not_tested_count"],
            len(data["coverage_gaps"]),
        )

    def test_local_certificate_is_not_presented_as_live(self):
        scan, traffic, tls = real_inputs()
        del tls["certificate_source"]
        self._set_results(scan, traffic, tls)
        data = self._get_assessment()

        self.assertEqual(data["analysis"]["tls"]["certificate_source"], "certs/server.crt")
        checks = {item["id"]: item["status"] for item in data["checks"]}
        self.assertEqual(checks["WR-TLS-01"], "inconclusive")

    def test_repeated_requests_keep_one_assessment_identity(self):
        self._set_results(*real_inputs())

        first = self._get_assessment()
        second = self._get_assessment()

        self.assertEqual(first["as_of"], second["as_of"])
        self.assertEqual(first["findings_id"], second["findings_id"])
        self.assertEqual(first, second)

    def test_partial_traffic_assessment_is_reported_as_partial(self):
        scan = real_scan()
        traffic = real_traffic()
        traffic["success"] = False
        traffic["error"] = "TShark exited after a partial capture."
        self._set_results(scan, traffic, real_tls())

        data = self._get_assessment()

        self.assertFalse(data["complete"])
        self.assertEqual(data["modules"]["traffic"]["state"], "partial")
        self.assertEqual(
            data["modules"]["traffic"]["error"],
            "TShark exited after a partial capture.",
        )
        self.assertEqual(data["analysis"]["traffic"]["packet_count"], 54)
        self.assertEqual(
            self._check(data, "WR-TRF-01")["status"], "observed"
        )

    def test_failed_and_unrun_modules_are_not_reported_as_clean(self):
        self._set_results(
            scan=real_scan(),
            traffic=None,
            tls={"success": False, "error": "OpenSSL is not installed."},
        )
        data = self._get_assessment()

        self.assertFalse(data["complete"])
        self.assertEqual(data["modules"]["scan"]["state"], "completed")
        self.assertEqual(data["modules"]["traffic"]["state"], "not_run")
        self.assertEqual(data["modules"]["tls"]["state"], "failed")
        self.assertEqual(
            data["modules"]["tls"]["error"], "OpenSSL is not installed."
        )
        self.assertEqual(
            self._check(data, "WR-TRF-01")["status"], "not_run"
        )
        self.assertEqual(
            self._check(data, "WR-TLS-02")["status"], "inconclusive"
        )
        self.assertNotIn(
            "WR-TLS-02", [finding["id"] for finding in data["findings"]]
        )

    def test_malformed_results_do_not_break_the_endpoint(self):
        self._set_results(
            scan={"success": True, "output": 123, "error": None},
            traffic={
                "success": True,
                "packet_count": "not-a-number",
                "packets": ["not a packet", None],
                "protocol_counts": "not-a-mapping",
                "http_requests": "not-a-list",
            },
            tls={
                "success": True,
                "certificate": "not-a-mapping",
                "connection": [],
                "protocol_tests": "not-a-list",
            },
        )

        data = self._get_assessment()

        self.assertFalse(data["complete"])
        self.assertEqual(
            {name: item["state"] for name, item in data["modules"].items()},
            {**{name: "failed" for name in ("scan", "traffic", "tls")}, "http": "not_run"},
        )
        for name in ("scan", "traffic", "tls"):
            self.assertEqual(
                data["modules"][name]["error"],
                "The module returned an invalid result.",
            )
        self.assertIsNone(data["analysis"]["tls"]["certificate"])
        self.assertEqual(data["analysis"]["tls"]["protocols"], [])
        self.assertIsInstance(data["findings"], list)
        json.dumps(data)

    def _check(self, data, check_id):
        return next(item for item in data["checks"] if item["id"] == check_id)


class AssessmentEndpointCollectorIntegrationTests(AssessmentEndpointTestCase):
    def test_collector_routes_populate_the_assessment(self):
        scan, traffic, tls = real_inputs()

        with patch("app.scan_target", return_value=scan) as scanner, patch(
            "app.capture_traffic", return_value=traffic
        ) as capture, patch(
            "app.analyze_tls", return_value=tls
        ) as analyzer:
            for path in ("/api/scan", "/api/traffic", "/api/tls"):
                response = self.client.post(path, json={"target": "127.0.0.1"})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_json()["success"])

        scanner.assert_called_once()
        capture.assert_called_once()
        analyzer.assert_called_once()

        data = self._get_assessment()

        self.assertTrue(data["complete"])
        self.assertEqual(
            {name: item["state"] for name, item in data["modules"].items()},
            {**{name: "completed" for name in ("scan", "traffic", "tls")}, "http": "not_run"},
        )
        for name in ("scan", "traffic", "tls"):
            module = data["modules"][name]
            self.assertRegex(
                module["started_at"],
                r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$",
            )
            self.assertRegex(
                module["completed_at"],
                r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$",
            )
            self.assertGreaterEqual(module["duration_seconds"], 0)

        self.assertEqual(data["analysis"]["scan"]["open_port_count"], 3)
        self.assertEqual(data["analysis"]["traffic"]["packet_count"], 54)
        self.assertEqual(
            data["analysis"]["tls"]["connection"]["connected"], True
        )

    def test_malformed_success_response_is_normalized_before_return(self):
        with patch(
            "app.scan_target",
            return_value={"success": True, "output": 123},
        ):
            response = self.client.post(
                "/api/scan", json={"target": "127.0.0.1"}
            )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["success"])
        self.assertEqual(
            payload["error"], "The module returned an invalid result."
        )
        self.assertEqual(payload["target"], "127.0.0.1")
        self.assertTrue(payload["assessment_id"])

        data = self._get_assessment()
        self.assertEqual(data["modules"]["scan"]["state"], "failed")

    def test_get_assessment_does_not_run_a_collector(self):
        self._set_results(*real_inputs())

        with patch("app.scan_target") as scanner, patch(
            "app.capture_traffic"
        ) as capture, patch("app.analyze_tls") as analyzer:
            self._get_assessment()

        scanner.assert_not_called()
        capture.assert_not_called()
        analyzer.assert_not_called()

    def test_collector_exception_is_recorded_as_a_failed_module(self):
        with patch("app.scan_target", return_value=real_scan()):
            self.assertEqual(self.client.post("/api/scan", json={"target": "127.0.0.1"}).status_code, 200)

        with patch(
            "app.scan_target", side_effect=RuntimeError("collector boom")
        ):
            response = self.client.post(
                "/api/scan", json={"target": "127.0.0.1"}
            )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["success"])
        self.assertEqual(
            payload["error"], "Nmap scan failed unexpectedly."
        )
        self.assertEqual(payload["target"], "127.0.0.1")
        self.assertTrue(payload["assessment_id"])

        data = self._get_assessment()
        self.assertEqual(data["modules"]["scan"]["state"], "failed")
        self.assertEqual(
            data["modules"]["scan"]["error"],
            "Nmap scan failed unexpectedly.",
        )
        self.assertFalse(data["complete"])


if __name__ == "__main__":
    unittest.main()
