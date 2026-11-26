"""TLS evidence regressions against generated loopback endpoints."""

import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import tests  # Isolate the application's default database before import.
import app as web_app
from core.authorization import authorize_target
from core.policy_manager import get_policy_manager
from core.targets import parse_target
from models import ScopePolicy
from modules.analysis import analyze, summarize_tls
from modules.assessment import AssessmentStore
from modules.findings import evaluate
from modules.storage import AssessmentRepository
from modules.tls_analyzer import analyze_tls, resolve_executable, run_authorized_subprocess


OPENSSL = resolve_executable("openssl")
PDFTOTEXT = shutil.which("pdftotext")
NOW = datetime.now(timezone.utc)


class LoopbackResolver:
    def resolve(self, hostname):
        return ("127.0.0.1",)


class Endpoint(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Protocol probes may deliberately fail the server's handshake.
        error = sys.exc_info()[1]
        if not isinstance(error, (ssl.SSLError, OSError)):
            super().handle_error(request, client_address)


class TLSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as peer:
            self.server.negotiated.append((peer.version(), peer.cipher()[0]))
            peer.recv(1)


class SilentHandler(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(4096):
            pass


class PlainHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(256)
        self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")


@unittest.skipUnless(OPENSSL, "OpenSSL is required")
class LiveTLSEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.certificates = {}
        cls.make_certificate("matching", "DNS:localhost,IP:127.0.0.1", "rsa:2048")
        cls.make_certificate("wildcard", "DNS:*.fixture.test", "ec", curve="prime256v1")
        cls.make_certificate("cn-only", None, "rsa:2048", common_name="localhost")
        cls.make_certificate("san-precedence", "DNS:elsewhere.fixture.test", "rsa:2048", common_name="localhost")
        cls.make_certificate("expired", "DNS:localhost", "rsa:2048", dates=("200101000000Z", "210101000000Z"))
        cls.make_certificate("future", "DNS:localhost", "rsa:2048", dates=("400101000000Z", "410101000000Z"))

    @classmethod
    def make_certificate(cls, name, san, key_type, *, curve=None, dates=None, common_name=None):
        key = cls.directory / f"{name}.key"
        cert = cls.directory / f"{name}.pem"
        csr = cls.directory / f"{name}.csr"
        options = ["-pkeyopt", f"ec_paramgen_curve:{curve}"] if curve else []
        subprocess.run([
            OPENSSL, "req", "-new", "-newkey", key_type, *options, "-nodes",
            "-subj", f"/CN={common_name or name}", "-keyout", str(key), "-out", str(csr),
        ], capture_output=True, check=True)
        config = cls.directory / f"{name}.cnf"
        config.write_text(
            "[ca]\ndefault_ca=fixture\n[fixture]\n"
            f"database={cls.directory / (name + '.index')}\nnew_certs_dir={cls.directory}\n"
            f"certificate={cert}\nprivate_key={key}\nserial={cls.directory / (name + '.serial')}\n"
            "default_days=365\ndefault_md=sha256\npolicy=names\nx509_extensions=leaf\n"
            "[names]\ncommonName=supplied\n[leaf]\nbasicConstraints=CA:FALSE\n"
            + (f"subjectAltName={san}\n" if san else "")
        )
        (cls.directory / f"{name}.index").touch()
        validity = ["-startdate", dates[0], "-enddate", dates[1]] if dates else []
        result = subprocess.run([
            OPENSSL, "ca", "-config", str(config), "-batch", "-selfsign", "-create_serial",
            "-notext", *validity, "-in", str(csr), "-out", str(cert),
        ], capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr)
        cls.certificates[name] = (cert, key)

    @contextlib.contextmanager
    def endpoint(self, name=None, version=None, handler=TLSHandler):
        with Endpoint(("127.0.0.1", 0), handler) as server:
            server.negotiated = []
            server.sni = []
            if name:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(*self.certificates[name])
                if version:
                    context.minimum_version = context.maximum_version = version
                context.sni_callback = lambda _socket, hostname, _context: server.sni.append(hostname)
                server.context = context
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                yield server
            finally:
                server.shutdown()
                thread.join()

    def setUp(self):
        manager = get_policy_manager()
        try:
            previous = manager.current().policy
        except RuntimeError:
            self.addCleanup(manager.mark_unavailable)
        else:
            self.addCleanup(manager.replace, previous)

    def collect(self, port, target="localhost"):
        policy = ScopePolicy(
            allowed_networks=(ipaddress.ip_network("127.0.0.0/8"),),
            allowed_ports=(port,), allowed_modules=frozenset({"tls"}),
        )
        manager = get_policy_manager()
        manager.replace(policy)
        decision = authorize_target(
            parse_target(target), policy, authorized=True, requested_ports=(port,),
            requested_modules=("tls",), resolver=LoopbackResolver(), policy_manager=manager,
        )
        self.assertTrue(decision.allowed, decision.reason)
        return analyze_tls(decision.capability, policy, port=port)

    def test_peer_leaf_and_cipher_are_from_same_tls12_connection(self):
        cert_file, _ = self.certificates["matching"]
        expected = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_file.read_text())).hexdigest()
        bundled = Path(__file__).resolve().parents[1] / "certs" / "server.crt"
        old_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(bundled.read_text())).hexdigest()
        with self.endpoint("matching", ssl.TLSVersion.TLSv1_2) as server:
            result = self.collect(server.server_address[1])
        self.assertTrue(result["success"], result)
        self.assertEqual(result["certificate_source"], "live")
        fingerprint = result["certificate"]["sha256_fingerprint"].replace(":", "").lower()
        self.assertEqual(fingerprint, expected)
        self.assertNotEqual(fingerprint, old_fingerprint)
        self.assertEqual(result["certificate"]["identity"], "match")
        self.assertEqual(result["certificate"]["public_key_algorithm"], "rsaEncryption")
        self.assertEqual(result["certificate"]["public_key_bits"], "2048")
        self.assertEqual(result["connection"]["peer_verification"], "failed")
        self.assertEqual(result["connection"]["connected_ip"], "127.0.0.1")
        self.assertEqual((result["connection"]["protocol"], result["connection"]["cipher"]), server.negotiated[0])
        self.assertTrue(all(host == "localhost" for host in server.sni))
        self.assertNotIn("raw_connection", result)
        self.assertTrue(result["protocol_tests"][0]["supported"])
        self.assertEqual(result["protocol_tests"][1]["reason"], "protocol_rejected")
        summary = summarize_tls(result, NOW)
        self.assertEqual(summary["certificate"]["validity_state"], "valid")
        self.assertEqual(summary["supported_versions"], ["TLS 1.2"])

    def test_tls13_ec_wildcard_match_and_mismatch(self):
        with self.endpoint("wildcard", ssl.TLSVersion.TLSv1_3) as server:
            port = server.server_address[1]
            match = self.collect(port, "app.fixture.test")
            mismatch = self.collect(port, "a.b.fixture.test")
        self.assertTrue(match["success"], match)
        self.assertTrue(mismatch["success"], mismatch)
        self.assertEqual(match["certificate"]["identity"], "match")
        self.assertEqual(mismatch["certificate"]["identity"], "mismatch")
        self.assertEqual(match["certificate"]["public_key_algorithm"], "id-ecPublicKey")
        self.assertIn("ecdsa", match["certificate"]["signature_algorithm"].lower())
        self.assertEqual(match["connection"]["protocol"], "TLSv1.3")
        self.assertEqual(match["connection"]["cipher"], server.negotiated[0][1])
        self.assertEqual(summarize_tls(match, NOW)["supported_versions"], ["TLS 1.3"])
        finding = evaluate(analyze(None, None, mismatch, NOW))["findings"]
        self.assertIn("WR-TLS-10", [item["id"] for item in finding])

    def test_ip_san_and_dns_cn_fallback(self):
        for name, ip_state in (("matching", "match"), ("cn-only", "mismatch")):
            with self.subTest(name=name), self.endpoint(name) as server:
                port = server.server_address[1]
                dns_result = self.collect(port)
                self.assertEqual(dns_result["certificate"]["identity"], "match")
                server.sni.clear()
                ip_result = self.collect(port, "127.0.0.1")
                self.assertEqual(ip_result["certificate"]["identity"], ip_state)
                self.assertEqual(server.sni, [None, None, None])

    def test_dns_san_takes_precedence_over_matching_cn(self):
        with self.endpoint("san-precedence") as server:
            result = self.collect(server.server_address[1])
        self.assertTrue(result["success"], result)
        self.assertEqual(result["certificate"]["identity"], "mismatch")

    def test_expired_and_future_certificates_still_have_handshake_evidence(self):
        for name, validity in (("expired", "expired"), ("future", "not_yet_valid")):
            with self.subTest(name=name), self.endpoint(name) as server:
                result = self.collect(server.server_address[1])
                self.assertTrue(result["success"], result)
                self.assertEqual(result["connection"]["peer_verification"], "failed")
                self.assertEqual(summarize_tls(result, NOW)["certificate"]["validity_state"], validity)
                findings = evaluate(analyze(None, None, result, NOW))["findings"]
                self.assertIn("WR-TLS-04", [item["id"] for item in findings])

    def test_trusted_fixture_leaf_can_verify(self):
        ca, _ = self.certificates["matching"]

        def fixture_trust(*args, **kwargs):
            command = kwargs["args"]
            if command[1] == "s_client":
                kwargs["args"] = [*command, "-CAfile", str(ca)]
            return run_authorized_subprocess(*args, **kwargs)

        with self.endpoint("matching") as server, patch(
            "modules.tls_analyzer.run_authorized_subprocess", side_effect=fixture_trust
        ):
            result = self.collect(server.server_address[1])
        self.assertTrue(result["success"], result)
        self.assertEqual(result["connection"]["peer_verification"], "verified")
        self.assertEqual(result["connection"]["verification_code"], 0)
        self.assertEqual(result["certificate"]["subject"], result["certificate"]["issuer"])
        self.assertIsNone(result["certificate"]["self_signed"])

    def assert_failed(self, result, reason):
        self.assertFalse(result["success"], result)
        self.assertEqual(result["failure_reason"], reason)
        self.assertFalse(result["connection"]["connected"])
        self.assertIsNone(result["connection"]["protocol"])
        self.assertIsNone(result["connection"]["cipher"])
        self.assertNotIn("certificate", result)
        self.assertFalse(evaluate(analyze(None, None, result, NOW))["findings"])

    def test_non_tls_refusal_and_timeout_do_not_invent_evidence(self):
        with self.endpoint(handler=PlainHandler) as server:
            self.assert_failed(self.collect(server.server_address[1]), "non_tls")
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            self.assert_failed(self.collect(closed.getsockname()[1]), "refused")

        def short_attempt(*args, **kwargs):
            kwargs["timeout"] = 0.25
            return run_authorized_subprocess(*args, **kwargs)

        with self.endpoint(handler=SilentHandler) as server, patch(
            "modules.tls_analyzer.run_authorized_subprocess", side_effect=short_attempt
        ):
            self.assert_failed(self.collect(server.server_address[1]), "timeout")

    @contextlib.contextmanager
    def route_client(self, repo, ports):
        # Substitute the fixture port at the route boundary. The production
        # collector, authorization, state handling and storage still run.
        dispatch = web_app._run_assessment_collector

        def fixture_dispatch(module, label, requested_ports, collector):
            if module != "tls":
                return dispatch(module, label, requested_ports, collector)
            port = ports[web_app.request.get_json()["target"]]
            return dispatch(
                module, label, (port,),
                lambda decision, policy: analyze_tls(decision.capability, policy, port=port),
            )

        allowed_ports = ",".join(map(str, (5000, 8000, 8443, *ports.values())))
        with contextlib.ExitStack() as stack:
            for name, value in {
                "assessment_repository": repo,
                "current_assessment": dict.fromkeys(web_app.current_assessment),
                "assessment_data": dict.fromkeys(web_app.assessment_data),
                "assessment_meta": {},
                "assessment_store": AssessmentStore(),
            }.items():
                stack.enter_context(patch.object(web_app, name, value))
            stack.enter_context(patch.object(web_app, "_run_assessment_collector", side_effect=fixture_dispatch))
            stack.enter_context(patch.dict(os.environ, {"WEBRECON_ALLOWED_PORTS": allowed_ports}))
            stack.enter_context(patch("core.resolver.SystemResolver.resolve", return_value=("127.0.0.1",)))
            yield web_app.app.test_client()

    def restart(self, repo, assessment_id, pdf=None):
        script = """
import json
import sys
from unittest.mock import patch

with patch("modules.tls_analyzer.analyze_tls", side_effect=AssertionError("must not collect")) as tls:
    import app
    with app.app.test_client() as client:
        current = client.get("/api/assessment").get_json()
        detail = client.get("/api/assessments/" + sys.argv[1]).get_json()
        report = {}
        if len(sys.argv) > 2:
            with client.get("/api/report?assessment_id=" + sys.argv[1]) as response:
                with open(sys.argv[2], "wb") as output:
                    output.write(response.data)
                report = dict(response.headers)
                report["status"] = response.status_code
    tls.assert_not_called()
print(json.dumps([current, detail, report]))
"""
        args = [assessment_id, str(pdf)] if pdf else [assessment_id]
        proc = subprocess.run(
            [sys.executable, "-c", script, *args],
            env={**os.environ, "WEBRECON_DB_PATH": str(repo.path)},
            capture_output=True, text=True, check=True, timeout=30,
        )
        return json.loads(proc.stdout)

    @unittest.skipUnless(PDFTOTEXT, "pdftotext is required")
    def test_collected_tls_survives_restart_and_historical_download(self):
        repo = AssessmentRepository(self.directory / "tls-history.sqlite3")
        # Give A a hostname mismatch and TLS 1.2. B matches and uses TLS 1.3.
        with self.endpoint("matching", ssl.TLSVersion.TLSv1_2) as endpoint_a, self.endpoint(
            "wildcard", ssl.TLSVersion.TLSv1_3
        ) as endpoint_b:
            ports = {"other.fixture.test": endpoint_a.server_address[1],
                     "app.fixture.test": endpoint_b.server_address[1]}
            with self.route_client(repo, ports) as client:
                a = client.post("/api/tls", json={"target": "other.fixture.test"}).get_json()
                self.assertTrue(a["success"], a)
                with patch.object(web_app, "scan_target", return_value={"success": True, "output": ""}):
                    scan = client.post("/api/scan", json={"target": "app.fixture.test"}).get_json()
                b = client.post("/api/tls", json={
                    "target": "app.fixture.test", "assessment_id": scan["assessment_id"],
                }).get_json()
                self.assertTrue(b["success"], b)
        saved_a = repo.get_record(a["assessment_id"])
        saved_b = repo.get_record(b["assessment_id"])
        for response, saved in ((a, saved_a), (b, saved_b)):
            self.assertEqual(saved["modules"]["tls"]["result"],
                             {k: v for k, v in response.items() if k not in {"assessment_id", "target"}})

        pdf = self.directory / "historical-tls.pdf"
        current, detail, headers = self.restart(repo, a["assessment_id"], pdf)
        self.assertEqual(current, saved_b["view_model"])
        self.assertEqual(detail, saved_a["view_model"])
        self.assertEqual(headers["status"], 200)
        self.assertEqual(headers["X-Assessment-Id"], a["assessment_id"])
        self.assertEqual(headers["X-Assessment-Target"], a["target"])
        self.assertEqual(headers["X-Report-Filename"], f"WebRecon_Report_{a['assessment_id']}.pdf")
        mismatch = next(item for item in detail["findings"] if item["id"] == "WR-TLS-10")
        self.assertNotIn("WR-TLS-10", {item["id"] for item in current["findings"]})
        text = subprocess.check_output([PDFTOTEXT, "-layout", str(pdf), "-"], text=True)
        for value in (
            "Live target, primary handshake", a["assessment_id"], a["target"],
            a["connection"]["protocol"], a["connection"]["cipher"], a["certificate"]["subject"],
            a["certificate"]["sha256_fingerprint"], detail["findings_id"], mismatch["title"],
        ):
            self.assertIn("".join(value.split()), "".join(text.split()))
        for value in (b["assessment_id"], b["target"], b["certificate"]["subject"], b["connection"]["cipher"]):
            self.assertNotIn(value, text)

    def test_failed_real_handshake_remains_failed_after_restart(self):
        repo = AssessmentRepository(self.directory / "tls-failed.sqlite3")
        with self.endpoint(handler=PlainHandler) as server, self.route_client(
            repo, {"localhost": server.server_address[1]}
        ) as client:
            failed = client.post("/api/tls", json={"target": "localhost"}).get_json()
        self.assert_failed(failed, "non_tls")
        stored = repo.get_record(failed["assessment_id"])
        current, detail, _ = self.restart(repo, failed["assessment_id"])
        self.assertEqual(current, detail)
        self.assertEqual(current, stored["view_model"])
        self.assertEqual(current["modules"]["tls"]["state"], "failed")
        self.assertIsNone(current["analysis"]["tls"]["certificate"])

    def test_nonzero_exit_cannot_promote_handshake_text(self):
        transcript = "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nVerify return code: 0 (ok)\n"
        with patch("modules.tls_analyzer.run_authorized_subprocess", return_value=subprocess.CompletedProcess(
            [], 1, transcript, "unexpected eof"
        )) as runner:
            self.assert_failed(self.collect(8443), "handshake_failed")
            runner.assert_called_once()

    def test_probe_requires_expected_version_and_uses_failure_reason(self):
        from modules.tls_analyzer import _probe

        for code, protocol, diagnostic, supported, reason in (
            (0, "TLSv1.2", "", True, None),
            (0, "TLSv1.3", "", False, "handshake_failed"),
            (1, "TLSv1.2", "unexpected eof", False, "handshake_failed"),
            (1, "TLSv1.2", "alert protocol version", False, "protocol_rejected"),
        ):
            with self.subTest(code=code, protocol=protocol, diagnostic=diagnostic):
                output = f"CONNECTION ESTABLISHED\nProtocol version: {protocol}\nCiphersuite: OBSERVED_CIPHER\n{diagnostic}"
                result = _probe(
                    lambda *_: subprocess.CompletedProcess([], code, "", output),
                    [], "TLS 1.2",
                )
                self.assertEqual(result["supported"], supported)
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["cipher"], "OBSERVED_CIPHER" if supported else None)
