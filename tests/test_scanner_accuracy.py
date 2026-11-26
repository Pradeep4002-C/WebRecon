"""Phase 4 unit and loopback integration regressions."""

import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from xml.etree import ElementTree as ET
from contextlib import ExitStack
from unittest.mock import patch

from tests.fixtures import AS_OF, empty_nmap_xml

import app as web_app
from config import SCAN_PORTS
from core.authorization import authorize_target
from core.policy_manager import get_policy_manager
from core.targets import parse_target
from models import ScopePolicy
from modules.analysis import analyze, summarize_scan
from modules.assessment import AssessmentStore
from modules.findings import evaluate
from modules.scanner import resolve_executable, scan_target
from modules.storage import AssessmentRepository


class ResolverFixture:
    def __init__(self, addresses):
        self.addresses = addresses

    def resolve(self, hostname):
        return self.addresses


class ScannerAccuracyTests(unittest.TestCase):
    def setUp(self):
        manager = get_policy_manager()
        try:
            previous = manager.current().policy
        except RuntimeError:
            self.addCleanup(manager.mark_unavailable)
        else:
            self.addCleanup(manager.replace, previous)

    def capture(self, target, addresses=(), ports=SCAN_PORTS):
        policy = ScopePolicy(
            allowed_networks=tuple(map(ipaddress.ip_network, ("127.0.0.0/8", "::1/128"))),
            allowed_ports=ports, allowed_modules=frozenset({"scan"}),
        )
        manager = get_policy_manager()
        manager.replace(policy)
        decision = authorize_target(
            parse_target(target), policy, authorized=True, requested_ports=ports,
            requested_modules=("scan",), resolver=ResolverFixture(addresses), policy_manager=manager,
        )
        self.assertTrue(decision.allowed, decision.reason)
        return scan_target(decision.capability, policy, ports=ports)

    @patch("modules.scanner.resolve_executable", return_value="/usr/bin/nmap")
    def test_each_family_gets_only_its_pinned_addresses(self, _resolve):
        for target, resolved, groups in (
            ("127.0.0.2", (), [("127.0.0.2", False)]),
            ("::1", (), [("::1", True)]),
            ("example.test", ("127.0.0.2",), [("127.0.0.2", False)]),
            ("example.test", ("::1",), [("::1", True)]),
            ("EXAMPLE.TEST.", ("::1", "127.0.0.2"), [("127.0.0.2", False), ("::1", True)]),
            ("127.0.0.0/30", (), [("127.0.0.0/30", False)]),
            ("::1/128", (), [("::1/128", True)]),
        ):
            with self.subTest(target=target, resolved=resolved), patch(
                "modules.scanner.run_authorized_subprocess",
                return_value=subprocess.CompletedProcess([], 0, empty_nmap_xml(4 if "/30" in target else 1), ""),
            ) as runner:
                result = self.capture(target, resolved)
                self.assertTrue(result["success"], result)
                self.assertEqual(len(groups), runner.call_count)
                for call, (address, ipv6) in zip(runner.call_args_list, groups):
                    args = call.kwargs["args"]
                    self.assertEqual(args[-1], address)
                    self.assertEqual("-6" in args, ipv6)
                    self.assertIn("-n", args)
                    self.assertEqual(args[args.index("-p") + 1], ",".join(map(str, call.kwargs["ports"])))

    @patch("modules.scanner.resolve_executable", return_value="/usr/bin/nmap")
    def test_fails_on_bad_evidence_nonzero_timeout_or_execution_error(self, _resolve):
        for effect in (
            subprocess.CompletedProcess([], 1, empty_nmap_xml(), "failed"),
            subprocess.CompletedProcess([], 0, "<nmaprun>", ""),
            subprocess.CompletedProcess([], 0, empty_nmap_xml(total=2), ""),
            subprocess.CompletedProcess([], 0, empty_nmap_xml(ports="8000"), ""),
            subprocess.TimeoutExpired("nmap", 1),
            PermissionError(),
        ):
            with self.subTest(effect=effect), patch(
                "modules.scanner.run_authorized_subprocess", side_effect=[effect]
            ):
                result = self.capture("127.0.0.1")
                self.assertFalse(result["success"])
                self.assertFalse(summarize_scan(result)["open_ports"])
                self.assertFalse(evaluate(analyze(result, None, None, AS_OF))["findings"])

    @patch("modules.scanner.resolve_executable", return_value="/usr/bin/nmap")
    def test_v6_failure_does_not_publish_v4_as_complete(self, _resolve):
        with patch("modules.scanner.run_authorized_subprocess", side_effect=[
            subprocess.CompletedProcess([], 0, empty_nmap_xml(), ""),
            subprocess.CompletedProcess([], 1, "", "failed"),
        ]):
            result = self.capture("example.test", ("127.0.0.1", "::1"))
        self.assertFalse(result["success"])
        self.assertNotIn("scan_data", result)

    @patch("modules.scanner.resolve_executable", return_value="/usr/bin/nmap")
    def test_evidence_preserves_products_versions_and_tls_tunnel(self, _resolve):
        document = empty_nmap_xml().replace(
            '<runstats>', '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
            '<ports><extraports state="closed" count="1"/>'
            '<port protocol="tcp" portid="8000"><state state="open"/>'
            '<service name="http" method="probed" product="Product 2" tunnel="ssl" extrainfo="lab"/></port>'
            '<port protocol="tcp" portid="8443"><state state="open"/>'
            '<service name="unknown" method="probed"/></port></ports></host><runstats>',
        ).replace('up="0" down="1"', 'up="1" down="0"')
        with patch("modules.scanner.run_authorized_subprocess", return_value=subprocess.CompletedProcess(
            [], 0, document, ""
        )):
            result = self.capture("127.0.0.1")
        self.assertTrue(result["success"], result)
        first, second = summarize_scan(result)["open_ports"]
        self.assertEqual(first["product"], "Product 2")
        self.assertEqual(first["extra_info"], "lab")
        self.assertIsNone(first["version"])
        self.assertEqual(second["service"], "unknown")
        evaluation = evaluate(analyze(result, None, None, AS_OF))
        self.assertEqual(evaluation["findings"], [])
        self.assertEqual(evaluation["observations"], [])

        for altered in (
            document.replace('addr="127.0.0.1"', 'addr="127.0.0.2"'),
            document.replace('portid="8443"', 'portid="443"'),
            document.replace('extraports state="closed"', 'extraports state="open"'),
        ):
            with patch("modules.scanner.run_authorized_subprocess", return_value=subprocess.CompletedProcess(
                [], 0, altered, ""
            )):
                self.assertFalse(self.capture("127.0.0.1")["success"])

    @unittest.skipUnless(resolve_executable("nmap"), "Nmap is required")
    def test_live_ipv4_ipv6_and_range_with_open_and_closed_loopback_ports(self):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.sendall(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")
                except OSError:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

        class IPv6Server(Server):
            address_family = socket.AF_INET6

        for server_type, host in ((Server, "127.0.0.1"), (IPv6Server, "::1")):
            with self.subTest(host=host), server_type((host, 0), Handler) as opened, socket.socket(
                server_type.address_family
            ) as closed:
                closed.bind((host, 0))
                thread = threading.Thread(target=opened.serve_forever)
                thread.start()
                try:
                    open_port = opened.server_address[1]
                    ports = tuple(sorted((open_port, closed.getsockname()[1])))
                    for target in (host, f"{host}/{32 if server_type is Server else 128}"):
                        scan = self.capture(target, ports=ports)
                        self.assertTrue(scan["success"], scan.get("error"))
                        observations = summarize_scan(scan)["open_ports"]
                        self.assertEqual([item["port"] for item in observations], [open_port])
                        self.assertEqual(observations[0]["service"], "ssh")
                        self.assertEqual(observations[0]["product"], "OpenSSH")
                        version = ET.fromstring(scan["output"]).find(".//service").get("version")
                        self.assertTrue(version.startswith("9.2p1"))
                        self.assertEqual(observations[0]["version"], version)
                    empty = self.capture(host, ports=(closed.getsockname()[1],))
                    self.assertTrue(empty["success"], empty.get("error"))
                    self.assertEqual(summarize_scan(empty)["open_ports"], [])
                finally:
                    opened.shutdown()
                    thread.join()

    def test_cidr_web_collectors_reject_before_dispatch(self):
        client = web_app.app.test_client()
        for module, name in (("http", "analyze_http"), ("tls", "analyze_tls"), ("traffic", "capture_traffic")):
            with self.subTest(module=module), patch.object(web_app, name) as collector:
                response = client.post(f"/api/{module}", json={"target": "127.0.0.0/30"})
                self.assertEqual(response.status_code, 400)
                self.assertIn("Only network discovery", response.get_json()["error"])
                collector.assert_not_called()

    @unittest.skipUnless(resolve_executable("nmap") and shutil.which("pdftotext"), "Nmap and pdftotext are required")
    def test_live_scan_is_persisted_restored_and_used_without_rescanning(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket() as closed, ExitStack() as stack:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
            repo = AssessmentRepository(Path(directory) / "history.sqlite3")
            for name, value in {
                "assessment_repository": repo,
                "current_assessment": dict.fromkeys(web_app.current_assessment),
                "assessment_data": dict.fromkeys(web_app.assessment_data),
                "assessment_meta": {},
                "assessment_store": AssessmentStore(),
                "SCAN_PORTS": (port,),
            }.items():
                stack.enter_context(patch.object(web_app, name, value))
            # Substitute the fixture port only. The real collector and pin still run.
            original = scan_target
            stack.enter_context(patch.object(web_app, "scan_target", lambda d, p: original(d, p, ports=(port,))))
            stack.enter_context(patch.dict(os.environ, {"WEBRECON_ALLOWED_PORTS": str(port)}))
            client = web_app.app.test_client()
            payload = client.post("/api/scan", json={"target": "127.0.0.1"}).get_json()
            self.assertTrue(payload["success"], payload)
            assessment_id = payload["assessment_id"]
            original_view = client.get("/api/assessment").get_json()
            self.assertEqual(original_view["analysis"]["scan"]["open_port_count"], 0)
            result = client.post("/api/scan", json={"target": "127.0.0.2"}).get_json()
            self.assertTrue(result["success"])
            script = """
import json, sys
from pathlib import Path
from unittest.mock import patch
with patch("modules.scanner.scan_target", side_effect=AssertionError("no recollection")) as scan:
    import app
    client = app.app.test_client()
    assessment_id, pdf = sys.argv[1:]
    detail = client.get("/api/assessments/" + assessment_id).get_json()
    current = client.get("/api/assessment").get_json()
    with client.get("/api/report?assessment_id=" + assessment_id) as report:
        assert report.status_code == 200, report.status_code
        Path(pdf).write_bytes(report.data)
    scan.assert_not_called()
    print(json.dumps([detail, current]))
"""
            pdf = Path(directory) / "history.pdf"
            proc = subprocess.run(
                [sys.executable, "-c", script, assessment_id, str(pdf)], capture_output=True,
                env={**os.environ, "WEBRECON_DB_PATH": str(repo.path)}, text=True, check=True, timeout=30,
            )
            detail, current = json.loads(proc.stdout)
            self.assertEqual(detail, original_view)
            self.assertEqual(current["assessment_id"], result["assessment_id"])
            text = subprocess.check_output(["pdftotext", "-layout", str(pdf), "-"], text=True)
            self.assertIn(assessment_id, text)
            self.assertIn("Scan completed with no open TCP ports reported", text)
            self.assertNotIn(result["assessment_id"], text)
