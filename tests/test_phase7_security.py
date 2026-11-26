"""Defensive WebRecon contract checks using benign data and temporary state."""

from contextlib import ExitStack
import base64
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import app as web_app
from config import HTTP_PORT, TLS_PORT, REQUEST_BODY_LIMIT, REQUEST_QUERY_LIMIT, load_workspace_access
from core.authorization import authorize_target
from core.execution import ExecutionAuthorizationError, _bounded_communicate
from core.net_deadline import SocketDeadline
from core.policy_manager import get_policy_manager
from core.targets import parse_target
from models import ScopePolicy
from modules.http_analyzer import MAX_HEADER_BYTES, _validate_destination, analyze_http
from modules.storage import AssessmentRepository
from tests.test_http import FakeResponse
from tests.test_phase6_dashboard import CURRENT, REVISION, fixture_scan, send_collector


TARGET = "127.0.0.1"
TEXT_MARKER = '<b data-webrecon-fixture="evidence">fixture header text</b>'
COOKIE_VALUE = "sample-cookie-value-for-check"


def fixture_http(decision, *_args, **_kwargs):
    target = decision.pinned.requested.normalized
    return {
        "success": True,
        "final_url": f"http://{target}:8000/",
        "status_code": 200,
        "headers": {"Server": TEXT_MARKER, "Set-Cookie": f"sid={COOKIE_VALUE}; HttpOnly"},
        "security_headers": {"Server": TEXT_MARKER, "Set-Cookie": f"sid={COOKIE_VALUE}; HttpOnly"},
        "server": TEXT_MARKER,
        "cookies": [{"name": "sid", "secure": False, "httponly": True, "samesite": None,
                     "raw": f"sid={COOKIE_VALUE}; HttpOnly"}],
    }


class WorkspaceSecurityTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repository = AssessmentRepository(self.directory / "workspace.sqlite3")
        self.enterContext(patch.object(web_app, "assessment_repository", self.repository))
        self.enterContext(patch.dict(web_app.app.config,
                                     WEBRECON_WORKSPACE_ORIGIN=None, WEBRECON_WORKSPACE_KEY=None))
        self.enterContext(patch.object(web_app, "scan_target", fixture_scan))
        self.enterContext(patch.object(web_app, "analyze_http", fixture_http))
        self.addCleanup(web_app._clear_current_locked)
        self.client = web_app.app.test_client()

    def test_loopback_boundary_protects_all_sensitive_routes(self):
        routes = ["/", CURRENT, "/api/assessments", "/api/report"]
        for path in routes:
            with self.subTest(path=path):
                response = self.client.get(path, environ_overrides={"REMOTE_ADDR": "192.0.2.10"},
                                           headers={"X-Forwarded-For": "127.0.0.1"})
                self.assertEqual(response.status_code, 403)
                self.assertEqual(self.client.get(path, base_url="http://workspace.example.test").status_code, 403)
        self.assertEqual(self.client.get(CURRENT, base_url="http://[::1]:5000",
                                         environ_overrides={"REMOTE_ADDR": "::1"}).status_code, 200)
        self.assertEqual(self.client.get(CURRENT).status_code, 200)

    def test_cross_origin_and_missing_browser_marker_fail_before_dispatch(self):
        same_origin = {"Origin": "http://localhost", "Sec-Fetch-Site": "same-origin"}
        cases = [
            same_origin,
            {**same_origin, "Origin": "http://localhost:5001", "X-WebRecon-Request": "1"},
            {"Origin": "null", "X-WebRecon-Request": "1"},
            {"Sec-Fetch-Site": "same-site", "X-WebRecon-Request": "1"},
        ]
        with patch("app.authorize_target") as authorize:
            for headers in cases:
                with self.subTest(headers=headers):
                    response = self.client.post("/api/scan", json={"target": TARGET}, headers=headers)
                    self.assertEqual(response.status_code, 403)
                    self.assertNotIn("Access-Control-Allow-Origin", response.headers)
            preflight = self.client.options("/api/scan", headers={
                "Origin": "http://localhost:5001", "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-webrecon-request",
            })
            self.assertEqual(preflight.status_code, 403)
            self.assertNotIn("Access-Control-Allow-Origin", preflight.headers)
            authorize.assert_not_called()
        self.assertEqual(self.repository.list_page(10, 0)[1], 0)

        response = self.client.post("/api/scan", json={"target": TARGET},
                                    headers={**same_origin, "X-WebRecon-Request": "1"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get(CURRENT).get_json()["assessment_id"], response.get_json()["assessment_id"])

    def test_explicit_https_workspace_checks_origin_and_operator_credential(self):
        secret = "fixture-key-" + "a" * 32
        auth_value = "Basic " + base64.b64encode(f"operator:{secret}".encode()).decode()
        with patch.dict(web_app.app.config, WEBRECON_WORKSPACE_ORIGIN=("https", "workspace.example.test", 443),
                        WEBRECON_WORKSPACE_KEY=secret):
            options = {"base_url": "https://workspace.example.test", "environ_overrides": {"REMOTE_ADDR": "192.0.2.10"}}
            challenge = self.client.get(CURRENT, **options)
            self.assertEqual(challenge.status_code, 401)
            self.assertIn("Basic ", challenge.headers["WWW-Authenticate"])
            self.assertNotIn(secret, challenge.get_data(as_text=True))
            self.assertNotIn("Set-Cookie", challenge.headers)
            self.assertEqual(self.client.get(CURRENT, headers={"Authorization": "Basic Zml4dHVyZTpiYWQ="}, **options).status_code, 401)
            self.assertEqual(self.client.get(CURRENT, headers={"Authorization": auth_value}, **options).status_code, 200)
            self.assertEqual(self.client.get(CURRENT, base_url="http://workspace.example.test",
                                             headers={"Authorization": auth_value}).status_code, 403)

    def test_workspace_configuration_requires_a_key_and_https_for_remote_access(self):
        with patch.dict(os.environ, {"WEBRECON_WORKSPACE_ORIGIN": "https://workspace.example.test"}, clear=True):
            with self.assertRaises(ValueError):
                load_workspace_access()
        with patch.dict(os.environ, {"WEBRECON_WORKSPACE_ORIGIN": "http://workspace.example.test",
                                     "WEBRECON_WORKSPACE_KEY": "a" * 32}, clear=True):
            with self.assertRaises(ValueError):
                load_workspace_access()
        with patch.dict(os.environ, {"WEBRECON_WORKSPACE_KEY": "short"}, clear=True):
            with self.assertRaises(ValueError):
                load_workspace_access()

    def test_direct_input_size_and_method_checks_precede_authorization(self):
        with patch("app.authorize_target") as authorize:
            for target in ("-fixture", "https://example.test/", "127.0.0.1\n", "a" * 300):
                self.assertEqual(self.client.post("/api/scan", json={"target": target}).status_code, 400)
            self.assertEqual(self.client.post("/api/scan", json={"target": TARGET, "port": 123}).status_code, 400)
            for data in (b"[]", b"{", b'{"target":"127.0.0.1","target":"127.0.0.1"}'):
                self.assertEqual(self.client.post("/api/scan", data=data, content_type="application/json").status_code, 400)
            self.assertEqual(self.client.post("/api/scan", data="fixture", content_type="text/plain").status_code, 415)
            too_large = self.client.post("/api/scan", json={"target": "a" * REQUEST_BODY_LIMIT})
            self.assertEqual(too_large.status_code, 413)
            self.assertEqual(self.client.get("/api/assessments?offset=" + "1" * REQUEST_QUERY_LIMIT).status_code, 414)
            self.assertEqual(self.client.get("/api/scan").status_code, 405)
            authorize.assert_not_called()

    def test_report_arguments_cannot_select_a_file_or_fall_back_to_current(self):
        assessment_id = send_collector(self.client, "scan", TARGET)["assessment_id"]
        with patch("modules.report.generate_report") as render:
            paths = [
                ("/api/report?assessment_id=..%2Ffixture", 404),
                ("/api/report?assessment_id=", 404),
                ("/api/report?filename=fixture.pdf", 400),
                (f"/api/report?id={assessment_id}&assessment_id={assessment_id}", 400),
            ]
            for path, status in paths:
                self.assertEqual(self.client.get(path).status_code, status)
            path = f"/api/report?id={assessment_id}"
            self.assertEqual(self.client.get(path, headers={REVISION: "0" * 64}).status_code, 412)
            self.assertEqual(self.client.get(path, headers={REVISION: "invalid"}).status_code, 400)
            self.assertEqual(self.client.head(path).status_code, 405)
            self.assertEqual(self.client.post("/api/report", json=[]).status_code, 400)
            render.assert_not_called()

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext is required")
    def test_report_is_transient_and_exports_text_without_target_cookie_values(self):
        assessment_id = send_collector(self.client, "http", TARGET)["assessment_id"]
        record = self.repository.get_record(assessment_id)
        self.assertNotIn(COOKIE_VALUE, json.dumps(record))
        snapshot = self.client.get(CURRENT)
        self.assertIn(TEXT_MARKER, snapshot.get_json()["analysis"]["http"]["headers"]["server"])
        self.assertNotIn(COOKIE_VALUE, snapshot.get_data(as_text=True))

        # Simulate an older stored revision that contains the unredacted header.
        record["view_model"]["analysis"]["http"]["headers"]["set-cookie"] = f"sid={COOKIE_VALUE}; HttpOnly"
        self.repository.save(record)
        historical = self.client.get(f"/api/assessments/{assessment_id}?details=1")
        self.assertNotIn(COOKIE_VALUE, historical.get_data(as_text=True))

        path = f"/api/report?assessment_id={assessment_id}"
        with self.client.get(path, headers={REVISION: historical.headers[REVISION]}) as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(response.headers["X-Assessment-Id"], assessment_id)
            text = subprocess.run(["pdftotext", "-", "-"], input=response.data, check=True, capture_output=True).stdout.decode()
        self.assertIn("fixture header text", text)
        self.assertNotIn(COOKIE_VALUE, text)
        self.assertEqual(list(self.directory.glob("*.pdf")), [])

    def test_per_worker_admission_limits_preserve_committed_state(self):
        assessment_id = send_collector(self.client, "scan", TARGET)["assessment_id"]
        revision = self.client.get(CURRENT).headers[REVISION]
        with ExitStack() as stack:
            for _ in range(8):
                stack.enter_context(web_app._collector_admission)
            stack.enter_context(web_app._report_lock)
            self.assertEqual(self.client.post("/api/scan", json={"target": TARGET}).status_code, 429)
            self.assertEqual(self.client.get(f"/api/report?id={assessment_id}").status_code, 429)
        self.assertEqual(self.client.get(CURRENT).headers[REVISION], revision)

    def test_safe_headers_and_errors(self):
        self.assertFalse(web_app.app.debug)
        self.assertIsNone(web_app.app.secret_key)
        for path in ("/", CURRENT, "/api/unknown", "/static/js/app.js"):
            with self.subTest(path=path), self.client.get(path) as response:
                csp = response.headers["Content-Security-Policy"]
                self.assertIn("script-src 'self';", csp)
                self.assertIn("script-src-attr 'none'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
                self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
                self.assertNotIn("Set-Cookie", response.headers)
                self.assertNotIn("Strict-Transport-Security", response.headers)
        private_marker = "/private/fixture-path"
        with patch("app._refresh_current_locked", side_effect=RuntimeError(private_marker)):
            with self.assertLogs(web_app.app.logger, "ERROR"):
                response = self.client.get(CURRENT)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(private_marker, response.get_data(as_text=True))

    def test_trusted_clients_share_the_committed_workspace(self):
        first = send_collector(self.client, "scan", TARGET)["assessment_id"]
        another_client = web_app.app.test_client()
        self.assertEqual(another_client.get(CURRENT).get_json()["assessment_id"], first)
        second = send_collector(another_client, "scan", "127.0.0.2")["assessment_id"]
        self.assertEqual(self.client.get(CURRENT).get_json()["assessment_id"], second)


class BoundedCollectorTests(unittest.TestCase):
    def collect_fixture(self, *responses, **options):
        policy = ScopePolicy(allowed_networks=(ipaddress.ip_network("127.0.0.0/8"),),
                             allowed_ports=(HTTP_PORT, TLS_PORT), allowed_modules=frozenset({"http"}))
        manager = get_policy_manager()
        try:
            previous = manager.current().policy
        except Exception:
            previous = None
        manager.replace(policy)
        decision = authorize_target(parse_target(TARGET), policy, authorized=True,
                                    requested_ports=(HTTP_PORT, TLS_PORT), requested_modules=("http",))
        opener = Mock()
        opener.open.side_effect = responses
        try:
            with patch("modules.http_analyzer.urllib.request.build_opener", return_value=opener):
                result = analyze_http(decision, policy, **options)
        finally:
            if previous is not None:
                manager.replace(previous)
        return result, opener.open.call_count

    def test_redirect_destinations_require_authorized_host_scheme_and_port(self):
        args = ("fixture.test", "127.0.0.1", (8000, 8443), (8000, 8443))
        self.assertIsNone(_validate_destination("https://fixture.test:8443/", *args))
        self.assertIsNone(_validate_destination("http://127.0.0.1:8000/", *args))
        for url in ("https://different.test:8443/", "http://127.0.0.2:8000/", "http://fixture.test:9000/",
                    "ftp://fixture.test:8000/", "http://guest@fixture.test:8000/"):
            with self.subTest(url=url):
                self.assertIsNotNone(_validate_destination(url, *args))

    def test_http_collector_handles_redirect_scope_loop_and_budget(self):
        refused = FakeResponse(302, {"Location": "http://127.0.0.2:8000/"})
        result, opens = self.collect_fixture(refused)
        self.assertFalse(result["success"])
        self.assertIn("outside the authorized target", result["error"])
        self.assertEqual(opens, 1)
        loop = FakeResponse(302, {"Location": "/"})
        result, opens = self.collect_fixture(loop)
        self.assertTrue(result["redirect_loop"])
        self.assertEqual(opens, 1)
        first = FakeResponse(302, {"Location": "/second"})
        second = FakeResponse(302, {"Location": "/third"})
        result, opens = self.collect_fixture(first, second, max_redirects=1)
        self.assertEqual(result["error"], "HTTP redirect limit reached.")
        self.assertEqual(opens, 2)
        self.assertTrue(all(response.closed for response in (refused, loop, first, second)))

    def test_http_collection_limits_response_bytes_and_headers(self):
        large_header = FakeResponse(headers={"X-Fixture": "x" * MAX_HEADER_BYTES})
        result, opens = self.collect_fixture(large_header)
        self.assertFalse(result["success"])
        self.assertIn("headers exceeded", result["error"])
        self.assertEqual(opens, 1)
        self.assertTrue(large_header.closed)
        body = FakeResponse(body=b"fixture response body")
        options = FakeResponse()
        result, opens = self.collect_fixture(body, options, max_bytes=3)
        self.assertTrue(result["success"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["response_bytes_read"], 4)
        self.assertEqual(opens, 2)

    def test_deadline_interrupts_an_open_response_socket(self):
        import socket
        first, second = socket.socketpair()
        with first, second, SocketDeadline(0.10) as deadline:
            first.settimeout(2)
            deadline.track(first)
            self.assertEqual(first.recv(1), b"")
            with self.assertRaises(TimeoutError):
                deadline.remaining()

    @unittest.skipUnless(os.name == "posix", "incremental pipe handling is POSIX")
    def test_output_limit_is_checked_while_child_is_still_running(self):
        command = [sys.executable, "-c", "import sys,time; sys.stdout.write('x'*20000); sys.stdout.flush(); time.sleep(10)"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
            try:
                with patch("core.execution._MAX_SUBPROCESS_OUTPUT_BYTES", 1024):
                    with self.assertRaisesRegex(ExecutionAuthorizationError, "exceeded"):
                        _bounded_communicate(child, timeout=2)
                self.assertIsNone(child.poll())
            finally:
                child.terminate()

    @unittest.skipUnless(os.name == "posix", "incremental pipe handling is POSIX")
    def test_pipe_retries_preserve_stdin_and_output(self):
        command = [sys.executable, "-c", "import sys,time; data=sys.stdin.read(); print(data,flush=True); time.sleep(.15)"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as child:
            with self.assertRaises(subprocess.TimeoutExpired):
                _bounded_communicate(child, input="fixture input", timeout=.05)
            self.assertEqual(_bounded_communicate(child, timeout=2), ("fixture input\n", ""))
