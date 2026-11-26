"""Real loopback evidence through the Flask, SQLite, and PDF paths."""

import hashlib
from datetime import datetime, timezone
from functools import partial
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from modules.assessment import build_assessment
from modules.report import generate_report
from tests.phase8_live_capture import execution_status, verify_capture
from tests.phase8_lab import (
    CURRENT, EMPTY, IPV4, IPV6, IPV6_MARKER, MARKER, REVISION,
    LabHandler, LabServer, _prepare, http_analyzer, lab, pdf_text, post, serving, web_app,
)


def ipv6_available():
    try:
        with socket.socket(socket.AF_INET6) as listener:
            listener.bind((IPV6, 0))
    except OSError:
        return False
    return True


def http_section(text):
    return text.split("6. HTTP Security Analysis", 1)[1].split("7. Security Findings", 1)[0]


@unittest.skipUnless(shutil.which("pdftotext"), "pdftotext is required")
class ReportPresentationTests(unittest.TestCase):
    def test_plain_http_tables_preserve_literal_evidence(self):
        http = {"success": True, "final_url": "http://127.0.0.1:8000/?a=1&b=2",
                "status_code": 200, "server": MARKER, "security_headers": {"Server": MARKER}}
        view = build_assessment(None, None, None, as_of=datetime.now(timezone.utc), http=http)
        report = generate_report(view, http_result=http, output_stream=BytesIO())
        text = subprocess.run(["pdftotext", "-layout", "-", "-"], input=report.getvalue(),
                              capture_output=True, check=True, timeout=10).stdout.decode()
        section = http_section(text)
        self.assertIn(MARKER, section)
        self.assertIn("?a=1&b=2", section)


class CaptureScopeCheckTests(unittest.TestCase):
    def test_scope_check_catches_wrong_capture_address_and_port(self):
        packet = {"number": "1", "source": IPV4, "destination": IPV4}
        raw = {"packets": [packet], "packet_count": 1, "success": True, "error": None}
        view = {"target": IPV4, "assessment_id": "fixture", "evidence": {"traffic": {"packets": [packet]}},
                "modules": {"traffic": {"state": "completed", "error": None, "started_at": "first",
                                         "completed_at": "second", "duration_seconds": 1}},
                "analysis": {"traffic": {"packet_count": 1}}}
        record = {"modules": {"traffic": {"state": "completed", "result": raw}}}
        columns = ["1", IPV4, "", IPV4, "", "12345", "8000", "", "", "TCP", "SYN"]
        raw["output"] = "\t".join(columns)
        self.assertEqual(verify_capture(view, record, IPV4, "fixture", {"8000", "8443"}, "8080"), 1)
        for index, value, diagnostic in ((1, EMPTY, "address"), (6, "8080", "port"), (5, "8080", "port")):
            altered = columns.copy()
            altered[index] = value
            raw["output"] = "\t".join(altered)
            with self.subTest(column=index), self.assertRaisesRegex(AssertionError, diagnostic):
                verify_capture(view, record, IPV4, "fixture", {"8000", "8443"}, "8080")


@unittest.skipUnless(all(shutil.which(binary) for binary in ("nmap", "openssl", "pdftotext")),
                     "Nmap, OpenSSL, and pdftotext are required")
class LiveEvidenceTests(unittest.TestCase):
    def test_open_services_provenance_history_and_fresh_process(self):
        with tempfile.TemporaryDirectory() as directory, lab(Path(directory), ipv6=ipv6_available()) as services:
            repo, http_server, https_server, cert = services
            client = web_app.app.test_client()
            scan = post(client, "scan", IPV4)
            self.assertTrue(scan["success"], scan.get("error"))
            first_id = scan["assessment_id"]
            http = post(client, "http", IPV4, first_id)
            self.assertTrue(http["success"], http.get("error"))
            tls = post(client, "tls", IPV4, first_id)
            self.assertTrue(tls["success"], tls.get("error"))
            capture = None
            if execution_status().get("NoNewPrivs") != "1":
                capture = post(client, "traffic", IPV4, first_id)
            snapshot = client.get(CURRENT)
            view = snapshot.get_json()
            revision = snapshot.headers[REVISION]

            self.assertEqual(view["assessment_id"], first_id)
            self.assertEqual(view["target"], IPV4)
            for result in (scan, http, tls) + ((capture,) if capture is not None else ()):
                self.assertEqual((result["assessment_id"], result["target"]), (first_id, IPV4))
            self.assertEqual(repo.get_record(first_id)["view_model"]["findings"], view["findings"])
            self.assertEqual(view["modules"]["scan"]["state"], "completed")
            open_ports = view["analysis"]["scan"]["open_ports"]
            self.assertEqual({item["port"] for item in open_ports}, {http_server.server_port, https_server.server_port})
            self.assertTrue(all(item["host_address"] == IPV4 and item["protocol"] == "tcp" for item in open_ports))
            raw = ElementTree.fromstring(scan["output"])
            self.assertEqual(raw.find("./host/address").get("addr"), IPV4)
            raw_ports = raw.findall("./host/ports/port")
            for item in open_ports:
                raw_port = next(port for port in raw_ports if int(port.get("portid")) == item["port"])
                self.assertEqual(raw_port.find("state").get("state"), item["state"])
                for field, attribute in (("service", "name"), ("product", "product"), ("version", "version"),
                                         ("extra_info", "extrainfo"), ("tunnel", "tunnel")):
                    service = raw_port.find("service")
                    if service is not None and service.get(attribute):
                        self.assertEqual(item[field], service.get(attribute))

            self.assertEqual(view["analysis"]["http"]["server"], MARKER)
            authority = f"{IPV4}:{http_server.server_port}"
            self.assertEqual(http_server.observed[-3:], [("GET", "/", authority), ("GET", "/final", authority),
                                                        ("OPTIONS", "/final", authority)])
            self.assertEqual(view["analysis"]["http"]["status_code"], 200)
            self.assertEqual(view["analysis"]["http"]["redirects"][0]["status_code"], 302)
            self.assertEqual(view["analysis"]["http"]["allowed_methods"], ["GET", "OPTIONS"])
            fingerprints = view["analysis"]["tls"]["certificate"]["sha256_fingerprint"]
            peer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            self.assertEqual(fingerprints.replace(":", "").lower(), peer)
            self.assertEqual(view["analysis"]["tls"]["certificate"]["identity"], "match")
            self.assertEqual(view["analysis"]["tls"]["connection"]["protocol"], "TLSv1.2")
            self.assertTrue(view["analysis"]["tls"]["connection"]["cipher"])
            self.assertEqual(view["analysis"]["tls"]["connection"]["destination_ip"], IPV4)

            if capture is None:
                self.assertEqual(view["modules"]["traffic"]["state"], "not_run")
                self.assertFalse(view["complete"])
                print("Live TShark skipped in this NoNewPrivs: 1 session", flush=True)
            elif capture["success"]:
                self.assertGreater(capture["packet_count"], 0)
                self.assertTrue(all(packet["source"] == IPV4 == packet["destination"] for packet in capture["packets"]))
                self.assertTrue(view["complete"])
                print("Live TShark captured fixture traffic", flush=True)
            else:
                self.assertEqual(view["modules"]["traffic"]["state"], "failed")
                self.assertFalse(view["complete"])
                self.assertEqual(capture.get("packet_count", 0), 0)
                self.assertTrue(capture["error"])
                diagnostic = capture["error"].splitlines()
                print("TShark startup diagnostic:", next((line for line in diagnostic if "packet socket" in line),
                                                         diagnostic[0]), flush=True)

            findings = {finding["id"]: finding for finding in view["findings"]}
            self.assertIn("WR-HTTP-03", findings)
            self.assertNotIn("WR-HTTP-04", findings)
            csp = findings["WR-HTTP-03"]
            self.assertTrue(any("Content-Security-Policy" in entry["value"] for entry in csp["evidence"]))

            second_target = IPV6 if ipv6_available() else EMPTY
            second = post(client, "scan", second_target)
            self.assertTrue(second["success"], second.get("error"))
            second_id = second["assessment_id"]
            second_http = post(client, "http", second_target, second_id)
            second_tls = post(client, "tls", second_target, second_id)
            self.assertFalse(second_tls["success"])
            self.assertIsNone(second_tls.get("certificate"))
            if second_target == IPV6:
                self.assertTrue(second_http["success"], second_http.get("error"))
                self.assertIn("http://[::1]:", second_http["final_url"])
                self.assertEqual(second_http["server"], IPV6_MARKER)
                self.assertEqual(second["scan_data"]["execution_groups"][0]["family"], "IPv6")

            before_report = len(http_server.observed)
            old = client.get(f"/api/assessments/{first_id}?details=1")
            self.assertEqual(old.get_json(), view)
            self.assertEqual(old.headers[REVISION], revision)
            text = pdf_text(client, first_id, revision)
            self.assertIn(first_id, text)
            self.assertIn(str(http_server.server_port), text)
            self.assertIn("Phase8 Peer", text)
            self.assertIn(csp["title"], text)
            self.assertIn(csp["severity"].upper(), text)
            self.assertNotIn(second_id, text)
            self.assertNotIn(IPV6_MARKER, text)
            self.assertEqual(len(http_server.observed), before_report)
            self.assertRegex(http_section(text), rf"(?m)^\s*Server\s+{re.escape(MARKER)}\s*$")

            script = """
import json, sys
from app import app
from unittest.mock import patch
id = sys.argv[1]
with patch.multiple('app', scan_target=lambda *_: sys.exit('unexpected scan'),
                    analyze_http=lambda *_: sys.exit('unexpected HTTP'),
                    analyze_tls=lambda *_: sys.exit('unexpected TLS'),
                    capture_traffic=lambda *_: sys.exit('unexpected traffic')), app.test_client() as client:
    history = client.get('/api/assessments/' + id + '?details=1')
    current = client.get('/api/assessment?details=1')
    print(json.dumps([history.get_json(), history.headers['X-Assessment-Revision'], current.get_json()]))
"""
            child = subprocess.run([sys.executable, "-c", script, first_id],
                                   env={**os.environ, "WEBRECON_DB_PATH": str(repo.path)},
                                   check=True, capture_output=True, text=True, timeout=20)
            restored, restored_revision, current = json.loads(child.stdout)
            self.assertEqual(restored, view)
            self.assertEqual(restored_revision, revision)
            self.assertEqual(current["assessment_id"], second_id)
            self.assertEqual(current["modules"]["tls"]["state"], "failed")
            self.assertEqual(len(http_server.observed), before_report)

    def test_empty_scan_and_closed_web_services_remain_distinct(self):
        with tempfile.TemporaryDirectory() as directory, lab(Path(directory)) as (repo, _, _, _):
            client = web_app.app.test_client()
            scan = post(client, "scan", EMPTY)
            self.assertTrue(scan["success"], scan.get("error"))
            failed_id = scan["assessment_id"]
            for module in ("http", "tls"):
                self.assertFalse(post(client, module, EMPTY, failed_id)["success"])
            snapshot = client.get(CURRENT)
            view = snapshot.get_json()
            self.assertEqual(view["assessment_id"], failed_id)
            self.assertEqual(view["analysis"]["scan"]["open_port_count"], 0)
            self.assertEqual(view["modules"]["scan"]["state"], "completed")
            self.assertEqual(repo.get_record(failed_id)["modules"]["http"]["state"], "failed")
            self.assertEqual(view["modules"]["tls"]["state"], "failed")
            self.assertFalse(view["complete"])
            self.assertFalse(view["findings"])
            text = pdf_text(client, failed_id, snapshot.headers[REVISION])
            self.assertIn(failed_id, text)
            self.assertIn("Scan completed with no open TCP ports reported", text)

            cidr = EMPTY + "/32"
            scan = post(client, "scan", cidr)
            self.assertTrue(scan["success"], scan.get("error"))
            self.assertEqual(scan["target"], cidr)
            for module in ("http", "tls", "traffic"):
                with client.post(f"/api/{module}", json={"target": cidr, "assessment_id": scan["assessment_id"]}) as response:
                    self.assertEqual(response.status_code, 400)

    def test_real_http_bounds_oversized_body_and_elapsed_time(self):
        with tempfile.TemporaryDirectory() as directory, lab(Path(directory)):
            client = web_app.app.test_client()
            analyzer = http_analyzer.analyze_http
            with patch.object(web_app, "analyze_http", partial(analyzer, path="/large")):
                large = post(client, "http", IPV4)
            self.assertTrue(large["success"], large.get("error"))
            self.assertTrue(large["truncated"])
            self.assertEqual(large["response_bytes_read"], http_analyzer.MAX_RESPONSE_BYTES + 1)
            with patch.object(web_app, "analyze_http", partial(analyzer, path="/deadline", timeout=0.15)):
                delayed = post(client, "http", IPV4, large["assessment_id"])
            self.assertFalse(delayed["success"])
            self.assertEqual(delayed["error"], "HTTP collection timed out.")
            self.assertEqual(client.get(CURRENT).get_json()["modules"]["http"]["state"], "failed")

    def test_redirect_outside_pin_does_not_contact_second_fixture(self):
        with tempfile.TemporaryDirectory() as directory, lab(Path(directory)) as (_, origin, _, _):
            outside = _prepare(LabServer((EMPTY, 0), LabHandler), "Separate fixture")
            with serving(outside):
                origin.outside_url = f"http://{EMPTY}:{outside.server_port}/final"
                with patch.object(web_app, "analyze_http", partial(http_analyzer.analyze_http, path="/outside")):
                    result = post(web_app.app.test_client(), "http", IPV4)
                self.assertFalse(result["success"])
                self.assertIn("outside the authorized target", result["error"])
                self.assertEqual(outside.observed, [])
                self.assertEqual(result["last_request_url"], result["initial_url"])
                self.assertEqual(result["redirects"][0]["url"], origin.outside_url)
                self.assertNotEqual(result["last_request_url"], origin.outside_url)

    def test_live_redirect_loop_and_budget_stop_at_fixture_boundary(self):
        with tempfile.TemporaryDirectory() as directory, lab(Path(directory)) as (_, origin, _, _):
            client = web_app.app.test_client()
            analyzer = http_analyzer.analyze_http
            with patch.object(web_app, "analyze_http", partial(analyzer, path="/loop")):
                loop = post(client, "http", IPV4)
            self.assertTrue(loop["redirect_loop"])
            self.assertEqual([path for _, path, _ in origin.observed], ["/loop"])
            with patch.object(web_app, "analyze_http", partial(analyzer, path="/hop1", max_redirects=1)):
                bounded = post(client, "http", IPV4, loop["assessment_id"])
            self.assertFalse(bounded["success"])
            self.assertEqual(bounded["error"], "HTTP redirect limit reached.")
            self.assertEqual([path for _, path, _ in origin.observed], ["/loop", "/hop1", "/hop2"])
