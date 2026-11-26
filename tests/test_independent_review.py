"""Adversarial checks on committed evidence, recorded judgments and offline reports."""
from contextlib import closing
from email.message import Message
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from modules.assessment import build_assessment
from modules.findings import compute_findings_id
from modules.report import generate_report
from tests.fixtures import AS_OF, real_traffic, real_tls
from modules.storage import AssessmentRepository
from tests.phase8_lab import CURRENT, IPV4, REVISION, post, web_app
from tests.test_http import FakeResponse
from tests.test_phase9_evidence import assessment, status
from tests.test_storage import make_record
from tests.test_truth_integrity import extract, render


class IndependentReviewTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.repo = AssessmentRepository(Path(directory) / "audit.db")
        self.enterContext(patch.object(web_app, "assessment_repository", self.repo))
        self.addCleanup(web_app._clear_current_locked)
        self.client = web_app.app.test_client()

    def test_sparse_slots_cannot_prove_header_absence(self):
        for headers in ({}, {"Server": None}, {"Server": None, "Content-Security-Policy": 7}):
            with self.subTest(headers=headers):
                view = assessment(security_headers=headers)
                for suffix in ("02", "03", "04", "05", "06", "07", "09"):
                    self.assertEqual(status(view, suffix), "inconclusive", suffix)
        for name, suffix in (("Strict-Transport-Security", "02"), ("Content-Security-Policy", "03"),
                             ("X-Content-Type-Options", "04"), ("Referrer-Policy", "06"),
                             ("Permissions-Policy", "07")):
            self.assertEqual(status(assessment(security_headers={name: None}), suffix), "confirmed")
        self.assertEqual(status(assessment(security_headers={"Server": None, "X-Powered-By": None}), "09"), "passed")

    def test_redirect_through_http_keeps_observed_downgrade(self):
        source = "https://fixture.test/start"
        middle = "http://fixture.test/middle"
        end = "https://fixture.test/end"
        hops = [{"source_url": source, "status_code": 302, "url": middle},
                {"source_url": middle, "status_code": 308, "url": end}]
        for success in (True, False):
            with self.subTest(success=success):
                view = assessment(initial_url=source, final_url=end, redirects=hops, success=success)
                self.assertEqual(status(view, "01"), "confirmed")
                item = next(f for f in view["findings"] if f["id"] == "WR-HTTP-01")
                self.assertEqual({e["value"] for e in item["evidence"]}, {source, middle})
                self.assertNotIn("cleartext HTTP response", item["description"])

    def test_partial_cookie_and_traffic_evidence(self):
        view = assessment(cookies=[{"httponly": False}])
        cookie, = (item for item in view["findings"] if item["id"] == "WR-HTTP-08")
        self.assertEqual([item["value"] for item in cookie["evidence"]], ["HttpOnly"])
        raw = real_traffic()
        raw["protocol_counts"]["HTTP"] = 0
        for success in (True, False):
            raw["success"] = success
            view = build_assessment(None, raw, None, as_of=AS_OF)
            check = next(c for c in view["checks"] if c["id"] == "WR-TRF-01")
            self.assertEqual(check["status"], "inconclusive")
            raw.update(packets=[{"protocol": "TCP"}], http_requests=[], http_responses=[], packet_count=1)
        raw.update(success=True, packet_count=1, packets=[{"protocol": "HTTP"}], protocol_counts={"HTTP": 1})
        del raw["http_requests"], raw["http_responses"]
        view = build_assessment(None, raw, None, as_of=AS_OF)
        self.assertIsNone(view["analysis"]["traffic"]["http"]["request_count"])
        item = next(o for o in view["observations"] if o["id"] == "WR-TRF-01")
        self.assertEqual(item["evidence"], [{"label": "HTTP packets", "value": "1"}])

    def test_pdf_records_timeout_as_a_reason_and_known_missing_samesite(self):
        tls = real_tls()
        tls["protocol_tests"] = [{"version": "TLS 1.3", "supported": False, "reason": "timeout"}]
        raw = {"success": True, "status_code": 200, "cookies": [
            {"name": "seen", "secure": True, "httponly": True, "samesite": None},
            {"name": "sparse", "secure": True, "httponly": True},
        ]}
        view = build_assessment(None, None, tls, as_of=AS_OF, http=raw)
        report = extract(render(view, tls_result=tls, http_result=raw))
        self.assertRegex(report, r"TLS 1.3\s+Inconclusive\s+Not available\s+Not available\s+timeout")
        self.assertRegex(report, r"seen\s+Yes\s+Yes\s+Missing")
        self.assertRegex(report, r"sparse\s+Yes\s+Yes\s+Not available")

    def test_missing_saved_id_cannot_produce_a_report(self):
        key = "WRA-" + "0" * 32
        with patch("modules.storage.AssessmentRepository", return_value=self.repo), self.assertRaises(ValueError):
            generate_report(assessment_id=key)

    def test_duplicate_server_field_and_digits_without_version(self):
        response = FakeResponse(200)
        response.headers = Message()
        response.headers["Server"] = "edge42"
        response.headers["server"] = "Example/1.2"
        with patch("modules.http_analyzer.urllib.request.build_opener") as opener:
            opener.return_value.open.side_effect = [response, FakeResponse(204)]
            receipt = post(self.client, "http", IPV4)
        self.assertEqual(receipt["server"], "edge42, Example/1.2")
        view = self.client.get(CURRENT).get_json()
        self.assertEqual(view["analysis"]["http"]["server"], receipt["server"])
        self.assertEqual(status(view, "09"), "confirmed")
        key = receipt["assessment_id"]
        record = self.repo.get_record(key)
        record["view_model"]["analysis"]["http"]["server"] = "edge42"
        self.repo.save(record)
        projected = self.client.get(f"/api/assessments/{key}?details=1").get_json()
        self.assertEqual(projected["analysis"]["http"]["server"], "edge42, Example/1.2")
        self.assertEqual(self.repo.get_record(key)["view_model"]["analysis"]["http"]["server"], "edge42")
        self.assertEqual(status(assessment(server="edge42", powered_by="IPv6 gateway"), "09"), "observed")

    def test_pdf_identifies_both_same_id_revisions_offline(self):
        key = "WRA-" + "a" * 32
        record = make_record(key)
        revisions = []
        for endpoint in ("/api/report", "/api/report?assessment_id=" + key):
            record["modules"]["scan"]["result"]["audit_marker"] = endpoint
            self.repo.save(record)
            stored = self.repo.get_record(key)
            revision = hashlib.sha256(json.dumps(stored, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            revisions.append(revision)
            self.assertEqual(self.client.get("/api/assessment").headers.get(REVISION), revision)
            pdf = self.client.get(endpoint)
            self.assertEqual(pdf.headers.get(REVISION), revision)
            cover = "".join(extract(pdf.data).split("\f")[0].split())
            self.assertIn(key, cover)
            self.assertIn("Assessmentrevision" + revision, cover)
        self.assertNotEqual(*revisions)
        self.assertEqual(self.client.get("/api/report?assessment_id=" + key,
                                         headers={REVISION: revisions[0]}).status_code, 412)

    def test_stored_judgment_survives_a_changed_engine_and_fails_closed_if_lost(self):
        key = "WRA-" + "b" * 32
        record = make_record(key)
        view = record["view_model"]
        view["findings"][0]["title"] = "Judgment from the previous engine"
        view["engine_version"] = record["engine_version"] = "1.2.2"
        with patch("modules.findings.ENGINE_VERSION", "1.2.2"):
            view["findings_id"] = record["findings_id"] = compute_findings_id(view)
        self.repo.save(record)
        with patch("modules.report.evaluate", side_effect=AssertionError("Re-evaluated a stored judgment")), patch(
            "modules.assessment.evaluate", side_effect=AssertionError("Regenerated a committed view")
        ):
            for path in (CURRENT, f"/api/assessments/{key}?details=1"):
                data = self.client.get(path).get_json()
                self.assertEqual(data["findings"], view["findings"])
                self.assertEqual(data["summary"], view["summary"])
            for url in ("/api/report", "/api/report?assessment_id=" + key):
                self.assertIn(view["findings"][0]["title"], extract(self.client.get(url).data))
        with closing(self.repo._connect()) as db:
            del view["findings"]
            db.execute("UPDATE assessments SET assessment_json=? WHERE id=?", (json.dumps(view), key))
            db.commit()
        for url in (CURRENT, f"/api/assessments/{key}?details=1", "/api/report?assessment_id=" + key):
            self.assertEqual(self.client.get(url).status_code, 503, url)
