"""Regression checks for evidence provenance and PDF truth."""
from io import BytesIO
import os
from pathlib import Path
import re
import socket
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from modules.assessment import build_assessment
from modules.report import generate_report
from modules.storage import AssessmentRepository
from tests.fixtures import AS_OF
from tests.phase8_lab import CURRENT, IPV4, REVISION, LabHandler, http_analyzer, lab, pdf_text, post, web_app
from tests.test_phase8_integration import http_section
from tests.test_storage import make_record


def render(view, **raw):
    output = BytesIO()
    generate_report(view, output_stream=output, **raw)
    return output.getvalue()


def extract(pdf, mode="-layout"):
    return subprocess.run(["pdftotext", mode, "-", "-"], input=pdf,
                          check=True, capture_output=True, timeout=10).stdout.decode()


class TruthIntegrityTests(unittest.TestCase):
    def test_pdf_keeps_attempted_url_separate_from_the_last_response(self):
        source = "http://127.0.0.1:8000/redirect"
        destination = "http://127.0.0.1:8000/destination"
        raw = {"success": False, "error": "HTTP redirect limit reached.",
               "initial_url": source, "final_url": destination, "response_url": source,
               "status_code": 302, "response_bytes_read": 65537, "truncated": True,
               "server": "Redirect fixture", "options_attempted": False,
               "redirects": [{"source_url": source, "status_code": 302, "url": destination,
                              "location": "/destination"}]}
        view = build_assessment(None, None, None, as_of=AS_OF, http=raw)
        section = http_section(extract(render(view, http_result=raw)))
        self.assertRegex(section, r"Last recorded URL\s+" + re.escape(destination))
        self.assertRegex(section, r"Response URL\s+" + re.escape(source))
        self.assertRegex(section, r"Status code\s+302")
        self.assertRegex(section, r"Response bytes\s+65537 \(truncated\)")
        self.assertIn(raw["error"], section)

    def test_pdf_preserves_long_literal_headers_within_the_page(self):
        value = 'Fixture <tag> & "quotes" ' + "z" * 1600 + " END-MARKER"
        url = "http://127.0.0.1:8000/" + "x" * 420 + "?a=1&b=2"
        raw = {"success": True, "initial_url": url, "final_url": url, "response_url": url,
               "status_code": 200, "security_headers": {"Server": value}}
        view = build_assessment(None, None, None, as_of=AS_OF, http=raw)
        pdf = render(view, http_result=raw)
        section = http_section(extract(pdf))
        self.assertIn('Fixture <tag> & "quotes"', section)
        self.assertIn("END-MARKER", section)
        self.assertIn("?a=1&b=2", re.sub(r"\s+", "", section))
        boxes = ElementTree.fromstring(extract(pdf, "-bbox"))
        for page in boxes.findall(".//{*}page"):
            limit = float(page.attrib["width"]) - 18 * 72 / 25.4 + 1
            for word in page.findall("{*}word"):
                if word.text and (word.text.startswith(("zzz", "xxx", "http://")) or "END-MARKER" in word.text):
                    self.assertLessEqual(float(word.attrib["xMax"]), limit, word.text)

    def test_unavailable_traffic_does_not_create_a_capture_or_zero_counts(self):
        for traffic, label in ((None, "not_run"), ({"success": False, "error": "Capture unavailable."}, "failed")):
            with self.subTest(state=label):
                view = build_assessment(None, traffic, None, as_of=AS_OF)
                self.assertIsNone(view["analysis"]["traffic"]["packet_count"])
                self.assertIsNone(view["analysis"]["traffic"]["protocol_counts"]["HTTP"])
                pdf = extract(render(view, traffic_result=traffic))
                section = pdf.split("4. Network Traffic Analysis", 1)[1].split("5. TLS Security Assessment", 1)[0]
                self.assertRegex(section, r"Packet count\s+Not available")
                self.assertRegex(section, r"HTTP\s+Not available")
                self.assertNotIn("capture was analysed", section)

    def test_pdf_distinguishes_checked_absence_from_missing_header_and_cookie_fields(self):
        raw = {"success": True, "status_code": 200, "security_headers": {"Server": None},
               "cookies": [{"name": "fixture", "httponly": False}]}
        view = build_assessment(None, None, None, as_of=AS_OF, http=raw)
        section = http_section(extract(render(view, http_result=raw)))
        self.assertRegex(section, r"(?m)^\s*Server\s+Absent from response\s*$")
        self.assertRegex(section, r"X-Powered-By\s+Not available")
        self.assertRegex(section, r"fixture\s+Not available\s+No\s+Not available")

    def test_missing_http_protocol_count_cannot_pass_traffic_check(self):
        packet = {"source": "127.0.0.1", "destination": "127.0.0.1", "protocol": "TCP"}
        traffic = {"success": True, "packet_count": 1, "packets": [packet]}
        view = build_assessment(None, traffic, None, as_of=AS_OF)
        check = next(item for item in view["checks"] if item["id"] == "WR-TRF-01")
        self.assertEqual(check["status"], "inconclusive")
        self.assertFalse(any(item["id"] == check["id"] for item in view["findings"]))

    def test_redirect_check_cannot_pass_when_https_ends_on_http(self):
        initial = "https://127.0.0.1:8443/"
        final = "http://127.0.0.1:8000/"
        raw = {"success": True, "initial_url": initial, "final_url": final, "response_url": final,
               "status_code": 200, "redirects": [{"source_url": initial, "url": final, "status_code": 302}]}
        view = build_assessment(None, None, None, as_of=AS_OF, http=raw)
        check = next(item for item in view["checks"] if item["id"] == "WR-HTTP-01")
        self.assertEqual(check["status"], "confirmed")
        finding = next(item for item in view["findings"] if item["id"] == check["id"])
        self.assertEqual((finding["title"], finding["severity"]), ("HTTPS redirects to HTTP", "medium"))
        self.assertEqual({item["value"] for item in finding["evidence"]}, {initial, final})

    def test_legacy_zero_counters_are_withheld_without_changing_the_revision(self):
        with TemporaryDirectory() as folder:
            repo = AssessmentRepository(Path(folder) / "history.sqlite3")
            key = "WRA-" + "c" * 32
            record = make_record(key, partial=True)
            old = record["view_model"]["analysis"]["traffic"]
            old["protocol_counts"] = dict.fromkeys(("DNS", "TCP", "HTTP", "HTTPS"), 0)
            old["conversation_count"] = 0
            repo.save(record)
            stored = repo.get_record(key)
            expected_revision = web_app._record_revision(stored)
            with patch.object(web_app, "assessment_repository", repo), web_app.app.test_client() as client:
                self.addCleanup(web_app._clear_current_locked)
                for url in (CURRENT, f"/api/assessments/{key}?details=1"):
                    response = client.get(url)
                    self.assertEqual(response.headers[REVISION], expected_revision)
                    projected = response.get_json()["analysis"]["traffic"]
                    self.assertIsNone(projected["protocol_counts"]["HTTP"])
                    self.assertIsNone(projected["conversation_count"])
                text = pdf_text(client, key, expected_revision)
                section = text.split("4. Network Traffic Analysis", 1)[1].split("5. TLS Security Assessment", 1)[0]
                self.assertRegex(section, r"TCP\s+Not available")
            self.assertEqual(repo.get_record(key), stored)

    def test_live_http_hops_keep_their_own_body_and_refusal_evidence(self):
        class RedirectHandler(LabHandler):
            def do_GET(self):
                if self.path == "/short":
                    code, reason, body = 200, "OK", b"ok"
                else:
                    code, reason, body = 302, "Found", b"x" * (http_analyzer.MAX_RESPONSE_BYTES + 1)
                self.send_response_only(code, reason)
                self.send_header("Server", "Short fixture" if code == 200 else "Earlier fixture")
                if code == 302:
                    destination = self.server.closed_url if self.path == "/refuse" else "/short"
                    self.send_header("Location", destination)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response_only(204)
                self.send_header("Allow", "GET")
                self.send_header("Allow", "PUT, put")
                self.end_headers()

        with TemporaryDirectory() as folder, lab(Path(folder)) as (repo, http, _, _), socket.socket() as closed:
            closed.bind((IPV4, 0))
            refused_port = closed.getsockname()[1]
            ports = (http.server_port, refused_port)
            http.RequestHandlerClass = RedirectHandler
            http.closed_url = f"http://{IPV4}:{refused_port}/refused"
            analyzer = http_analyzer.analyze_http
            client = web_app.app.test_client()
            with patch.multiple(web_app, TLS_PORT=refused_port, WEB_PROBE_PORTS=ports), patch.object(
                http_analyzer, "TLS_PORT", refused_port
            ), patch.dict(os.environ, WEBRECON_ALLOWED_PORTS=",".join(map(str, ports))):
                good = post(client, "http", IPV4)
                self.assertTrue(good["success"], good.get("error"))
                key = good["assessment_id"]
                before = client.get(CURRENT)
                self.assertEqual(good["allowed_methods"], ["GET", "PUT", "put"])
                self.assertEqual(good["options_allow"], "GET, PUT, put")
                self.assertEqual((good["status_code"], good["response_bytes_read"], good["truncated"]), (200, 2, False))
                self.assertTrue(any(f["id"] == "WR-HTTP-10" for f in before.get_json()["findings"]))
                with patch.object(web_app, "analyze_http", side_effect=lambda *a, **kw: analyzer(*a, path="/refuse", **kw)):
                    refused = post(client, "http", IPV4, key)

            self.assertFalse(refused["success"])
            self.assertIn("refused the connection", refused["error"])
            stored = repo.get_record(key)["modules"]["http"]["result"]
            current = client.get(CURRENT)
            self.assertNotEqual(current.headers[REVISION], before.headers[REVISION])
            for evidence in (refused, stored, current.get_json()["analysis"]["http"]):
                self.assertEqual(evidence["final_url"], http.closed_url)
                self.assertEqual(evidence["redirects"][0]["status_code"], 302)
                for field in ("status_code", "server", "headers", "response_url", "response_bytes_read", "truncated"):
                    self.assertIsNone(evidence.get(field), field)
            section = http_section(pdf_text(client, key, current.headers[REVISION]))
            self.assertRegex(section, r"Status code\s+Not available")
            self.assertIn("refused the connection", section)
            self.assertNotIn("Earlier fixture", section)
