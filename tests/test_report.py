"""Tests for professional WebRecon PDF report generation."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.fixtures import real_inputs, real_scan, real_tls, real_traffic

import app as web_app
import modules.report as report_module
from modules.assessment import build_assessment
from modules.report import (
    ReportBackendUnavailable,
    generate_report,
    safe_filename,
    safe_text,
)
from modules.storage import AssessmentRepository


MODULE_NAMES = ("scan", "traffic", "tls", "http")


def pdf_text(path: Path) -> str:
    result = subprocess.run(
        ["pdftotext", "-layout", str(path), "-"],
        capture_output=True,
        text=True,
        check=True,
    )

    return result.stdout


class ReportGenerationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self.directory.name) / "assessments.sqlite3"
        self.original_repository = web_app.assessment_repository
        self.original_data = {name: web_app.assessment_data[name] for name in MODULE_NAMES}
        self.original_meta = {name: dict(web_app.assessment_meta[name]) for name in MODULE_NAMES}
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

    def _set_current_results(self, scan=None, traffic=None, tls=None):
        # Rendering fixtures inject ID-less evidence. History cases run the real repository.
        self.enterContext(patch.object(web_app, "_refresh_current_locked", return_value=None))
        with web_app._assessment_lock:
            web_app.assessment_data["scan"] = scan
            web_app.assessment_data["traffic"] = traffic
            web_app.assessment_data["tls"] = tls
            web_app.assessment_meta.clear()
            web_app.assessment_meta.update({name: {} for name in MODULE_NAMES})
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
        ), patch("app.analyze_tls", return_value=real_tls()):
            for path in ("/api/scan", "/api/traffic", "/api/tls"):
                response = self.client.post(path, json={"target": "127.0.0.1"})
                self.assertEqual(response.status_code, 200)

        return self.client.get("/api/assessment").get_json()

    def _http_result(self):
        return {
            "success": True,
            "initial_url": "http://127.0.0.1:8000/old",
            "final_url": "http://127.0.0.1:8000/new",
            "status_code": 200,
            "reason": "OK",
            "security_headers": {
                "Strict-Transport-Security": None,
                "Content-Security-Policy": "default-src 'self'",
                "Cache-Control": "no-store",
                "Set-Cookie": "sid=abc; Secure; HttpOnly",
            },
            "headers": {"Server": "lab/1.0"},
            "cookies": [
                {
                    "name": "sid",
                    "secure": True,
                    "httponly": True,
                    "samesite": "Strict",
                    "raw": "sid=abc; Secure; HttpOnly",
                }
            ],
            "server": "lab/1.0",
            "powered_by": None,
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            "options_status": 204,
            "redirects": [
                {
                    "status_code": 302,
                    "location": "/new",
                    "url": "http://127.0.0.1:8000/new",
                }
            ],
            "redirect_count": 1,
            "redirect_loop": False,
            "response_bytes_read": 5,
            "truncated": False,
            "collection_error": None,
        }

    def test_report_includes_http_security_section(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)
        with web_app._assessment_lock:
            web_app.assessment_data["http"] = self._http_result()

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)

        path = Path(self.directory.name) / "http.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn("6. HTTP Security Analysis", text)
        self.assertIn("Security-relevant response headers", text)
        self.assertIn("Cookie security attributes", text)
        self.assertIn("sid", text)
        self.assertIn("Redirect chain", text)

    def test_absent_headers_are_not_reported_as_unavailable(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)
        result = self._http_result()
        result["security_headers"]["X-Frame-Options"] = None
        result["allowed_methods"] = None  # OPTIONS responded without an Allow header.
        with web_app._assessment_lock:
            web_app.assessment_data["http"] = result

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)

        path = Path(self.directory.name) / "absent.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn("Absent from response", text)
        self.assertRegex(
            text, r"Allowed methods\s+Absent from response"
        )
        self.assertRegex(text, r"(?i)x-frame-options\s+Absent from response")

    def test_executive_summary_shows_duration_for_completed_modules(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)
        with web_app._assessment_lock:
            web_app.assessment_meta["scan"]["duration_seconds"] = 1.5
            web_app.assessment_meta["traffic"]["duration_seconds"] = 10.25
            web_app.assessment_meta["tls"]["duration_seconds"] = 0.75

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)

        path = Path(self.directory.name) / "detail.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertRegex(text, r"Network scan\s+Completed\s+1\.5 s")
        self.assertRegex(text, r"Traffic capture\s+Completed\s+10\.25 s")
        self.assertRegex(text, r"TLS analysis\s+Completed\s+0\.75 s")

    def test_report_route_returns_503_when_pdf_backend_is_missing(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        with patch.object(report_module, "PDF_BACKEND_AVAILABLE", False), patch.object(
            report_module, "PDF_BACKEND_ERROR", "No module named 'reportlab'"
        ):
            response = self.client.get("/api/report")

        self.assertEqual(response.status_code, 503)
        payload = response.get_json()
        self.assertFalse(payload["success"])
        self.assertIn("reportlab", payload["error"])
        self.assertIn(".venv", payload["error"])

    def test_historical_report_returns_503_when_pdf_backend_is_missing(self):
        assessment = self._create_complete_assessment()
        assessment_id = assessment["assessment_id"]

        with patch.object(report_module, "PDF_BACKEND_AVAILABLE", False):
            response = self.client.get(
                f"/api/report?assessment_id={assessment_id}"
            )

        self.assertEqual(response.status_code, 503)
        self.assertIn("reportlab", response.get_json()["error"])

    def test_generate_report_raises_when_pdf_backend_is_missing(self):
        with patch.object(report_module, "PDF_BACKEND_AVAILABLE", False):
            with self.assertRaises(ReportBackendUnavailable):
                generate_report(None, None, None)

    def test_safe_text_and_filename_helpers(self):
        self.assertEqual(safe_text(None), "Not available")
        self.assertEqual(safe_text("<script>"), "&lt;script&gt;")
        self.assertEqual(safe_filename("WRA-abc/../evil"), "WRA-abc_.._evil")
        self.assertEqual(safe_filename(""), "current")

    def test_current_assessment_pdf_generation(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        assessment = self.client.get("/api/assessment").get_json()
        self.assertTrue(assessment["complete"])

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertIn("attachment", response.headers.get("Content-Disposition", ""))

        path = Path(self.directory.name) / "current.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn("WEBRECON", text)
        self.assertIn("Security Assessment Report", text)
        self.assertIn("Executive Summary", text)
        self.assertIn("Security Findings", text)
        self.assertIn("Coverage Gaps", text)
        self.assertIn("Technical Appendix", text)
        self.assertIn("Service banners disclose software and version information", text)
        self.assertIn("Live target, primary handshake", text)
        self.assertGreaterEqual(text.count("Page "), 2)

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext is required to read the PDF")
    def test_http_collection_error_appears_in_current_and_historical_reports(self):
        assessment = self._create_complete_assessment()
        assessment_id = assessment["assessment_id"]
        http = self._http_result()
        http["collection_error"] = "Body read timed out after 2 seconds."

        with patch("app.analyze_http", return_value=http):
            response = self.client.post(
                "/api/http",
                json={"target": "127.0.0.1", "assessment_id": assessment_id},
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])

        current = self.client.get("/api/report")
        historical = self.client.get(f"/api/report?assessment_id={assessment_id}")
        self.assertEqual(current.status_code, 200)
        self.assertEqual(historical.status_code, 200)

        current_path = Path(self.directory.name) / "current-http-error.pdf"
        historical_path = Path(self.directory.name) / "historical-http-error.pdf"
        current_path.write_bytes(current.data)
        historical_path.write_bytes(historical.data)

        current_text = pdf_text(current_path)
        historical_text = pdf_text(historical_path)

        # Raw HTTP evidence must reach the current report exactly as it does
        # the historical report for the same assessment.
        for label, text in (
            ("current", current_text),
            ("historical", historical_text),
        ):
            with self.subTest(report=label):
                self.assertIn(
                    "Collection error: Body read timed out after 2 seconds.",
                    text,
                )
                self.assertIn("http://127.0.0.1:8000/old", text)
                self.assertIn("http://127.0.0.1:8000/new", text)
                self.assertIn("302", text)

    def test_historical_assessment_pdf_generation(self):
        assessment = self._create_complete_assessment()
        assessment_id = assessment["assessment_id"]

        response = self.client.get(f"/api/report?assessment_id={assessment_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(assessment_id, response.headers.get("Content-Disposition", ""))

        path = Path(self.directory.name) / "historical.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn(assessment_id, text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("Service banners disclose software and version information", text)
        self.assertIn("Certificate is self-signed", text)

    def test_unknown_assessment_id_returns_404(self):
        response = self.client.get("/api/report?assessment_id=" + "WRA-" + "0" * 32)
        self.assertEqual(response.status_code, 404)
        self.assertFalse(response.get_json()["success"])

        response = self.client.post("/api/report", json={"assessment_id": "not-valid"})
        self.assertEqual(response.status_code, 404)

    def test_partial_assessment_report(self):
        scan, _, tls = real_inputs()
        self._set_current_results(scan=scan, traffic=None, tls=tls)

        assessment = self.client.get("/api/assessment").get_json()
        self.assertFalse(assessment["complete"])
        self.assertEqual(assessment["modules"]["traffic"]["state"], "not_run")

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)

        path = Path(self.directory.name) / "partial.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn("Partial", text)
        self.assertIn("Not run", text)
        self.assertIn("Traffic capture", text)
        self.assertNotIn("No Nmap output is available", text)

    def test_empty_and_unrun_modules(self):
        output_path = Path(self.directory.name) / "empty.pdf"
        path = generate_report(None, None, None, output_path=output_path)

        self.assertTrue(Path(path).is_file())
        text = pdf_text(Path(path))

        self.assertIn("Not run", text)
        self.assertIn("No Nmap output is available", text)
        self.assertIn("No observations were recorded", text)

    def test_confirmed_findings_and_evidence(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        path = Path(self.directory.name) / "findings.pdf"
        report_path = generate_report(
            self.client.get("/api/assessment").get_json(),
            output_path=path,
        )
        text = pdf_text(Path(report_path))

        assessment = self.client.get("/api/assessment").get_json()
        for finding in assessment["findings"]:
            self.assertIn(finding["title"], text)
            for evidence in finding.get("evidence", []):
                self.assertIn(str(evidence["label"]), text)
                self.assertIn(str(evidence["value"]), text)

        self.assertIn("Affected component", text)
        self.assertIn("Recommendation", text)
        self.assertIn("Verification", text)

    def test_coverage_gaps_and_certificate_provenance(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)
        path = Path(self.directory.name) / "coverage.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        self.assertIn("WR-GAP-01", text)
        self.assertIn("Live target, primary handshake", text)
        self.assertIn("WR-GAP-04", text)
        self.assertIn("same primary handshake", text)

    def test_malformed_assessment_data_does_not_crash(self):
        path = Path(self.directory.name) / "malformed.pdf"
        report_path = generate_report(
            {"target": 123, "modules": "not-a-mapping"},
            output_path=path,
        )

        self.assertTrue(Path(report_path).is_file())
        text = pdf_text(Path(report_path))
        self.assertIn("Security Assessment Report", text)

    def test_existing_report_api_compatibility(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))

    def test_pdf_structure_and_content(self):
        scan, traffic, tls = real_inputs()
        self._set_current_results(scan, traffic, tls)

        response = self.client.get("/api/report")
        self.assertEqual(response.status_code, 200)
        path = Path(self.directory.name) / "structure.pdf"
        path.write_bytes(response.data)
        text = pdf_text(path)

        for heading in (
            "1. Executive Summary",
            "2. Scope and Methodology",
            "3. Network Discovery Results",
            "4. Network Traffic Analysis",
            "5. TLS Security Assessment",
            "6. HTTP Security Analysis",
            "7. Security Findings",
            "8. Observations",
            "9. Remediation Recommendations",
            "10. Coverage Gaps and Limitations",
            "11. Technical Appendix",
        ):
            self.assertIn(heading, text)


if __name__ == "__main__":
    unittest.main()
