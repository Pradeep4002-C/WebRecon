"""Phase 9 evidence regressions using the public collection and read paths."""
from email.message import Message
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from modules.assessment import build_assessment
from modules.storage import AssessmentRepository
from tests.fixtures import AS_OF
from tests.phase8_lab import CURRENT, IPV4, REVISION, pdf_text, post, web_app
from tests.test_http import FakeResponse
from tests.test_phase8_integration import http_section


def assessment(**evidence):
    raw = {"success": True, "initial_url": "https://fixture.test/", "final_url": "https://fixture.test/",
           "status_code": 200, "security_headers": {}, **evidence}
    return build_assessment(None, None, None, as_of=AS_OF, http=raw)


def status(view, suffix):
    return next(check["status"] for check in view["checks"] if check["id"] == "WR-HTTP-" + suffix)


class RuleEvidenceTests(unittest.TestCase):
    def test_xfo(self):
        cases = {"DENY": "passed", " sAmEoRiGiN\t": "passed", "DENY, deny": "passed",
                 "other": "inconclusive", "DENY, SAMEORIGIN": "inconclusive", "deny,": "inconclusive",
                 "ALLOW-FROM https://fixture.test": "inconclusive", "deny sameorigin": "inconclusive",
                 "\u00a0DENY": "inconclusive", "": "inconclusive", None: "confirmed"}
        for value, expected in cases.items():
            with self.subTest(value=value):
                view = assessment(security_headers={"X-Frame-Options": value, "Content-Security-Policy": None})
                self.assertEqual(status(view, "05"), expected)
                self.assertEqual(view["analysis"]["http"]["x_frame_options"], value)
                if expected == "confirmed":
                    finding = next(f for f in view["findings"] if f["id"] == "WR-HTTP-05")
                    self.assertEqual((finding["title"], finding["severity"]), ("Clickjacking protection is missing", "low"))
                    self.assertIn("https://fixture.test/", str(finding["evidence"]))

    def test_frame_ancestors(self):
        cases = {"default-src 'self'; FRAME-ANCESTORS 'none'": "passed",
                 "frame-ancestors 'self' https://example.test": "passed",
                 "frame-ancestors *; frame-ancestors 'none'": "inconclusive",
                 "frame-ancestors *, frame-ancestors 'none'": "passed",
                 "frame-ancestors 'invalid'": "inconclusive", "frame-ancestors": "inconclusive",
                 "default-src 'self'": "confirmed", "report-to frame-ancestors": "confirmed",
                 "report-uri https://fixture.test/frame-ancestors": "confirmed",
                 "something-frame-ancestors 'none'": "confirmed"}
        for policy, expected in cases.items():
            with self.subTest(policy=policy):
                self.assertEqual(status(assessment(security_headers={"Content-Security-Policy": policy, "X-Frame-Options": None}), "05"), expected)
        self.assertEqual(status(assessment(security_headers={"Content-Security-Policy": "frame-ancestors *",
                                                            "X-Frame-Options": "DENY"}), "05"), "inconclusive")

    def test_other_value_sensitive_checks(self):
        for value in ("max-age=0", "unknown", "max-age=-1", "max-age=1;max-age=0"):
            self.assertEqual(status(assessment(security_headers={"Strict-Transport-Security": value}), "02"), "inconclusive")
        for value in ('Max-Age="120"; includeSubDomains', "max-age=12"):
            self.assertEqual(status(assessment(security_headers={"Strict-Transport-Security": value}), "02"), "passed")
        self.assertEqual(status(assessment(security_headers={"Content-Security-Policy": "unknown"}), "03"), "inconclusive")
        self.assertEqual(status(assessment(security_headers={"Referrer-Policy": "unknown"}), "06"), "inconclusive")
        self.assertEqual(status(assessment(security_headers={"Permissions-Policy": "unknown"}), "07"), "inconclusive")
        self.assertEqual(status(assessment(security_headers={"Permissions-Policy": "camera=(), invalid!"}), "07"), "inconclusive")
        for check in ("02", "03", "04", "05", "06", "07", "09"):
            self.assertEqual(status(assessment(security_headers=None), check), "inconclusive")
        self.assertEqual(status(assessment(), "08"), "inconclusive")
        self.assertEqual(status(assessment(status_code=None), "09"), "inconclusive")
        self.assertEqual(status(assessment(cookies=[{"secure": True, "httponly": True, "samesite": "other"}]), "08"), "confirmed")
        self.assertEqual(status(assessment(options_status=204, allowed_methods=["UNCLASSIFIED"]), "10"), "inconclusive")
        self.assertEqual(status(assessment(options_status=204, allowed_methods=["put"]), "10"), "inconclusive")
        self.assertEqual(status(assessment(allowed_methods=["GET"]), "10"), "inconclusive")
        self.assertEqual(assessment(options_status=204)["analysis"]["http"]["allowed_methods_text"], "Unavailable")


class CommittedHttpTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repository = AssessmentRepository(folder / "audit.sqlite3")
        self.enterContext(patch.object(web_app, "assessment_repository", self.repository))
        self.addCleanup(web_app._clear_current_locked)
        self.client = web_app.app.test_client()

    def collect(self, *responses):
        with patch("modules.http_analyzer.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect = responses
            return post(self.client, "http", IPV4)

    def views(self, receipt):
        key = receipt["assessment_id"]
        current = self.client.get(CURRENT)
        saved = self.client.get(f"/api/assessments/{key}?details=1")
        self.assertEqual(current.get_json(), saved.get_json())
        self.assertEqual(current.headers[REVISION], saved.headers[REVISION])
        listed = self.client.get("/api/assessments").get_json()["assessments"][0]
        view = saved.get_json()
        self.assertEqual(listed["modules"], {name: m["state"] for name, m in view["modules"].items()})
        report = http_section(pdf_text(self.client, key, saved.headers[REVISION]))
        return view["analysis"]["http"], report

    def test_failed_redirect_has_no_inherited_response(self):
        for error in (ConnectionRefusedError(), TimeoutError()):
            with self.subTest(error=type(error).__name__):
                first = FakeResponse(302, {"Location": "/next", "Server": "first-hop-only"}, b"old")
                receipt = self.collect(first, error)
                raw = self.repository.get_record(receipt["assessment_id"])["modules"]["http"]["result"]
                summary, report = self.views(receipt)
                for record in (receipt, raw, summary):
                    self.assertTrue(record["final_url"].endswith("/next"))
                    self.assertIsNone(record.get("status_code"))
                    self.assertIsNone(record.get("server"))
                    self.assertFalse(record.get("headers"))
                    self.assertIsNone(record.get("response_bytes_read"))
                    self.assertIsNone(record.get("response_url"))
                    self.assertIsNone(record.get("truncated"))
                    self.assertFalse(record.get("cookies"))
                    self.assertIsNone(record.get("reason"))
                    hop = record["redirects"][0]
                    self.assertEqual((hop["source_url"], hop["status_code"], hop["url"]),
                                     (record["initial_url"], 302, record["final_url"]))
                self.assertRegex(report, r"Status code\s+Not available")
                self.assertNotIn("first-hop-only", report)

    def test_ambiguous_pre_provenance_history_stays_immutable(self):
        receipt = self.collect(FakeResponse(302, {"Location": "/next"}), TimeoutError())
        key = receipt["assessment_id"]
        record = self.repository.get_record(key)
        summary = record["view_model"]["analysis"]["http"]
        del summary["redirects"][0]["source_url"]
        summary.update(status_code=302, server="old-hop-only")
        self.repository.save(record)
        exposed, report = self.views(receipt)
        self.assertIsNone(exposed["status_code"])
        self.assertIsNone(exposed["server"])
        self.assertRegex(report, r"Status code\s+Not available")
        self.assertNotIn("old-hop-only", report)
        self.assertEqual(self.repository.get_record(key)["view_model"]["analysis"]["http"], summary)

    def test_successive_responses_own_body_and_headers(self):
        first = FakeResponse(302, {"Location": "/next", "Server": "first"}, b"x" * 70000)
        receipt = self.collect(first, FakeResponse(200, {"Server": "final"}, b"ok"), FakeResponse(204))
        self.assertTrue(receipt["success"])
        self.assertEqual(receipt["response_url"], receipt["final_url"])
        self.assertEqual((receipt["status_code"], receipt["server"], receipt["response_bytes_read"]), (200, "final", 2))
        self.assertFalse(receipt["truncated"])
        summary, report = self.views(receipt)
        self.assertEqual((summary["response_bytes_read"], summary["truncated"]), (2, False))
        self.assertRegex(report, r"Response bytes\s+2\b")

    def test_repeated_allow_lines_are_one_method_list(self):
        response = FakeResponse(204)
        response.headers = Message()
        response.headers["Allow"] = "GET"
        response.headers["Allow"] = "PUT"
        receipt = self.collect(FakeResponse(200), response)
        summary, report = self.views(receipt)
        self.assertEqual(summary["allowed_methods"], ["GET", "PUT"])
        self.assertRegex(report, r"Allowed methods\s+GET, PUT")
        view = self.client.get(CURRENT).get_json()
        self.assertEqual(status(view, "10"), "confirmed")

    def test_blocked_destination_and_loop_preserve_the_observed_hop(self):
        blocked = self.collect(FakeResponse(302, {"Location": "http://127.0.0.2:8000/", "Server": "first"}))
        self.assertFalse(blocked["success"])
        self.assertIn("outside the authorized target", blocked["error"])
        self.assertEqual(blocked["final_url"], blocked["redirects"][0]["url"])
        self.assertIsNone(blocked.get("status_code"))
        self.assertIsNone(blocked.get("headers"))
        loop = self.collect(FakeResponse(302, {"Location": "/", "Server": "first"}))
        self.assertTrue(loop["redirect_loop"])
        self.assertEqual((loop["response_url"], loop["status_code"]), (loop["initial_url"], 302))
        self.assertEqual(loop["redirects"][0]["source_url"], loop["response_url"])

    def test_options_in_api_and_pdf(self):
        cases = [(FakeResponse(204, {"Allow": "GET, HEAD"}), "GET, HEAD"),
                 (FakeResponse(204), "Absent from response"), (FakeResponse(204, {"Allow": ""}), "Empty Allow header"),
                 (TimeoutError(), "Unavailable"), (FakeResponse(503), "Unavailable"),
                 (FakeResponse(503, {"Allow": "GET"}), "Unavailable")]
        for response, expected in cases:
            with self.subTest(expected=expected):
                receipt = self.collect(FakeResponse(200), response)
                summary, report = self.views(receipt)
                self.assertRegex(report, r"Allowed methods\s+" + re.escape(expected))
                self.assertEqual(summary["allowed_methods_text"], expected)
                if expected == "Unavailable":
                    self.assertIsNone(summary["allowed_methods"])
                    self.assertEqual(status(self.client.get(CURRENT).get_json(), "10"), "inconclusive")
        receipt = self.collect(FakeResponse(302, {"Location": "/"}))
        summary, report = self.views(receipt)
        self.assertRegex(report, r"Allowed methods\s+Not run")
        self.assertFalse(receipt["options_attempted"])
        self.assertEqual(summary["allowed_methods_text"], "Not run")
