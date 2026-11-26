"""Contract tests using committed assessment views served by Flask."""

from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import app as web_app
from modules import report
from modules.storage import AssessmentRepository
from tests.fixtures import real_tls

ROOT = Path(__file__).resolve().parents[1]
CURRENT = "/api/assessment?details=1"
REVISION = "X-Assessment-Revision"


def history_url(assessment_id):
    return f"/api/assessments/{assessment_id}?details=1"


def fixture_scan(decision, _policy):
    target = decision.pinned.requested.normalized
    if target == "::1":
        return {
            "success": True,
            "scan_format": "nmap_xml",
            "scan_data": {
                "parsed": True,
                "hosts": [{"address": "::1", "name": None, "up": True}],
                "ports": [],
                "execution_groups": [],
                "scanned_ports": [8443],
            },
            "output": "<nmaprun>phase6-ipv6</nmaprun>",
        }
    return {
        "success": True,
        "output": (
            f"Nmap scan report for {target}\nHost is up.\n"
            "PORT     STATE SERVICE VERSION\n"
            "8000/tcp open  http Fixture-B\n"
        ),
    }


def fixture_traffic(*_args, **_kwargs):
    return {
        "success": False,
        "error": "Fixture capture interrupted",
        "packet_count": 1,
        "protocol_counts": {"TCP": 1},
        "packets": [{"number": 1, "source": "::1", "destination": "::1", "protocol": "TCP", "info": "phase6-packet"}],
        "output": "phase6 fixture data",
    }


def fixture_tls(*_args, **_kwargs):
    result = real_tls()
    result["connection"].update(host="::1", destination_ip="::1")
    return result


def fixture_http(decision, *_args, **_kwargs):
    if decision.pinned.requested.normalized != "::1":
        return {"success": False, "error": "Fixture B HTTP refused"}
    return {
        "success": True,
        "status_code": 200,
        "initial_url": "http://[::1]:8000/phase6-a",
        "final_url": "https://[::1]:8443/phase6-a",
        "redirects": [{"status_code": 302, "url": "https://[::1]:8443/phase6-a"}],
        "security_headers": {"Strict-Transport-Security": "max-age=3600", "Content-Security-Policy": None},
    }


def install_fixture_collectors():
    return patch.multiple(web_app, scan_target=fixture_scan, capture_traffic=fixture_traffic,
                          analyze_tls=fixture_tls, analyze_http=fixture_http)


def send_collector(client, key, target, assessment_id=None):
    body = {"target": target}
    if assessment_id:
        body["assessment_id"] = assessment_id
    with client.post(f"/api/{key}", json=body) as response:
        if response.status_code != 200:
            raise AssertionError(response.get_data(as_text=True))
        return response.get_json()


def sample_assessment(client):
    first = send_collector(client, "scan", "::1")["assessment_id"]
    send_collector(client, "traffic", "::1", first)
    send_collector(client, "tls", "::1", first)
    send_collector(client, "http", "::1", first)
    return first


def response_data(response):
    return {"body": response.get_json(), "revision": response.headers.get(REVISION),
            "status": response.status_code}


class DashboardContractTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repository = AssessmentRepository(self.root / "dashboard.sqlite3")
        self.enterContext(patch.object(web_app, "assessment_repository", self.repository))
        self.enterContext(patch.object(report, "REPORT_DIR", self.root))
        self.enterContext(install_fixture_collectors())
        self.addCleanup(web_app._clear_current_locked)
        self.client = web_app.app.test_client()

    def test_current_and_historical_reads_share_one_revision_and_preserve_legacy_responses(self):
        initial = self.client.get(CURRENT)
        self.assertEqual(initial.status_code, 200)
        self.assertNotIn(REVISION, initial.headers)
        self.assertNotIn("assessment_id", initial.get_json())
        first = sample_assessment(self.client)
        current = self.client.get(CURRENT)
        historical = self.client.get(history_url(first))
        self.assertEqual(response_data(current), response_data(historical))
        self.assertEqual(current.headers.get("Cache-Control"), "no-store")
        self.assertTrue(current.headers[REVISION])
        view = current.get_json()
        self.assertEqual((view["assessment_id"], view["target"], view["target_kind"]), (first, "::1", "ipv6"))
        self.assertFalse(view["complete"])
        self.assertEqual(view["modules"]["traffic"]["state"], "partial")
        self.assertEqual(view["modules"]["traffic"]["error"], "Fixture capture interrupted")
        self.assertEqual(view["analysis"]["traffic"]["packet_count"], 1)
        self.assertEqual(view["analysis"]["scan"]["open_port_count"], 0)
        self.assertEqual(view["evidence"]["traffic"]["packets"][0]["info"], "phase6-packet")
        self.assertEqual(view["analysis"]["tls"]["certificate_source"], "live")
        self.assertEqual(view["analysis"]["http"]["final_url"], "https://[::1]:8443/phase6-a")
        self.assertEqual(view["summary"]["finding_count"], len(view["findings"]))
        self.assertTrue(view["findings"])
        base = self.client.get("/api/assessment").get_json()
        self.assertEqual(base, self.repository.get_record(first)["view_model"])
        self.assertNotIn("evidence", self.client.get(f"/api/assessments/{first}").get_json())

    def test_restart_history_and_production_javascript_have_matching_identity_and_evidence(self):
        first = sample_assessment(self.client)
        original = response_data(self.client.get(CURRENT))
        second = send_collector(self.client, "scan", "127.0.0.2")["assessment_id"]
        send_collector(self.client, "http", "127.0.0.2", second)
        command = """
import json
import sys
from app import app
from tests.test_phase6_dashboard import CURRENT, history_url, response_data
with app.test_client() as client:
    print(json.dumps({
        'current': response_data(client.get(CURRENT)),
        'historical': response_data(client.get(history_url(sys.argv[1]))),
        'history': client.get('/api/assessments').get_json(),
    }))
"""
        fresh = subprocess.run(
            [sys.executable, "-c", command, first],
            cwd=ROOT, env={**os.environ, "WEBRECON_DB_PATH": str(self.repository.path)},
            check=True, capture_output=True, text=True, timeout=20,
        )
        payload = json.loads(fresh.stdout)
        self.assertEqual(payload["historical"], original)
        self.assertEqual(payload["current"]["body"]["assessment_id"], second)
        self.assertEqual(payload["current"]["body"]["modules"]["http"]["error"], "Fixture B HTTP refused")
        self.assertNotIn("Fixture-B", json.dumps(payload["historical"]))
        self.assertEqual(payload["history"]["assessments"][1]["summary"], original["body"]["summary"])
        if not shutil.which("node"):
            self.skipTest("Node is required to feed the exact Flask payload into the dashboard controller")
        rendered = subprocess.run(["node", "tests/js/dashboard_api_contract.js"], cwd=ROOT,
                                  input=fresh.stdout, text=True, capture_output=True, timeout=20)
        self.assertEqual(rendered.returncode, 0, rendered.stdout + rendered.stderr)

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext is required")
    def test_pdf_can_finish_for_displayed_id_after_replacement_and_rejects_stale_revision(self):
        first = sample_assessment(self.client)
        original = response_data(self.client.get(CURRENT))
        original_render = report.generate_report
        second = None

        def render_after_replacement(*args, **kwargs):
            nonlocal second
            second = send_collector(self.client, "scan", "127.0.0.2")["assessment_id"]
            return original_render(*args, **kwargs)

        with patch.object(report, "generate_report", side_effect=render_after_replacement):
            with self.client.get(f"/api/report?assessment_id={first}", headers={REVISION: original["revision"]}) as pdf:
                self.assertEqual(pdf.status_code, 200)
                self.assertEqual(pdf.headers[REVISION], original["revision"])
                self.assertEqual(pdf.headers["X-Assessment-Id"], first)
                self.assertEqual(pdf.headers["X-Assessment-Target"], "::1")
                extracted = subprocess.run(["pdftotext", "-", "-"], input=pdf.data, capture_output=True, check=True)
        text = " ".join(extracted.stdout.decode().split()).lower()
        self.assertIn(first.lower(), text)
        self.assertNotIn(second.lower(), text)
        self.assertIn("fixture capture interrupted", text)
        self.assertIn("partial", text)
        for finding in original["body"]["findings"]:
            self.assertIn(" ".join(finding["title"].split()).lower(), text)
            self.assertIn(finding["severity"].lower(), text)
        self.assertEqual(self.client.get(CURRENT).get_json()["assessment_id"], second)

        previous = response_data(self.client.get(CURRENT))
        send_collector(self.client, "http", "127.0.0.2", second)
        changed = response_data(self.client.get(CURRENT))
        self.assertNotEqual(previous["revision"], changed["revision"])
        response = self.client.get(f"/api/report?assessment_id={second}", headers={REVISION: previous["revision"]})
        self.assertEqual(response.status_code, 412)

    def test_corrupt_current_fails_closed_in_dashboard_read(self):
        first = sample_assessment(self.client)
        second = send_collector(self.client, "scan", "127.0.0.2")["assessment_id"]
        with closing(sqlite3.connect(self.repository.path)) as connection, connection:
            connection.execute("UPDATE assessment_modules SET result_json = 'corrupt' WHERE assessment_id = ?", (second,))
        self.assertEqual(self.client.get(CURRENT).status_code, 503)
        self.assertEqual(self.client.get(history_url(second)).status_code, 503)
        self.assertEqual(self.client.get(history_url(first)).status_code, 200)
