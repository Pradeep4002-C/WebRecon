"""Owned loopback services for the Phase 8 evidence tests."""

from contextlib import ExitStack, contextmanager
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import ssl
import subprocess
from threading import Event, Thread
from time import sleep
from unittest.mock import patch

import app as web_app
from modules import http_analyzer, scanner, traffic
from modules.assessment import AssessmentStore
from modules.storage import AssessmentRepository

IPV4 = "127.0.0.1"
IPV6 = "::1"
EMPTY = "127.0.0.2"
MARKER = "Fixture8 <b>IPv4</b>"
IPV6_MARKER = "Fixture8 IPv6 only"
CURRENT = "/api/assessment?details=1"
REVISION = "X-Assessment-Revision"


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def version_string(self):
        return self.server.banner

    def do_GET(self):
        self.server.request_received.set()
        if self.headers.get("User-Agent") == "WebRecon/1.0":
            self.server.observed.append(("GET", self.path, self.headers["Host"]))
            if self.path == "/" and self.server.pause:
                self.server.entered.set()
                self.server.release.wait(5)
        if self.path == "/deadline":
            sleep(0.4)
        redirects = {"/": "/final", "/loop": "/loop", "/hop1": "/hop2", "/hop2": "/final"}
        location = self.server.outside_url if self.path == "/outside" else redirects.get(self.path)
        if location is not None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = (b"x" * (http_analyzer.MAX_RESPONSE_BYTES + 1024)
                if self.path == "/large" else b"WebRecon local integration fixture")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.server.observed.append(("OPTIONS", self.path, self.headers["Host"]))
        self.send_response(204)
        self.send_header("Allow", "GET, OPTIONS")
        self.end_headers()


class LabServer(ThreadingHTTPServer):
    def finish_request(self, connection, address):
        try:
            super().finish_request(connection, address)
        except (ConnectionError, TimeoutError):
            pass


class IPv6Server(LabServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class TLSServer(LabServer):
    def finish_request(self, connection, address):
        try:
            connection.settimeout(2)
            with self.context.wrap_socket(connection, server_side=True) as peer:
                super().finish_request(peer, address)
        except OSError:
            pass


@contextmanager
def serving(server):
    with server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def _prepare(server, banner):
    server.banner = banner
    server.observed = []
    server.pause = False
    server.entered = Event()
    server.release = Event()
    server.request_received = Event()
    return server


@contextmanager
def lab(directory: Path, *, ipv6=False):
    with ExitStack() as stack:
        # Pair IPv4 and IPv6 for the same fixture port only once the test owns it.
        http = _prepare(LabServer((IPV4, 0), LabHandler), MARKER)
        stack.callback(http.server_close)
        http_port = http.server_port
        https = _prepare(TLSServer((IPV4, 0), LabHandler), "Fixture8 TLS")
        stack.callback(https.server_close)
        tls_port = https.server_port

        key, cert = directory / "fixture.key", directory / "fixture.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=Phase8 Peer", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=10,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        https.context = context

        if ipv6:
            v6 = _prepare(IPv6Server((IPV6, http_port), LabHandler), IPV6_MARKER)
            stack.enter_context(serving(v6))
            closed_v6 = stack.enter_context(socket.socket(socket.AF_INET6))
            closed_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            closed_v6.bind((IPV6, tls_port))

        for port in (http_port, tls_port):
            # A bound socket without listen() reserves a reliably closed port.
            closed = stack.enter_context(socket.socket())
            closed.bind((EMPTY, port))

        stack.enter_context(serving(http))
        stack.enter_context(serving(https))
        stack.callback(http.release.set)
        ports = (http_port, tls_port)
        repository = AssessmentRepository(directory / "fixture.sqlite3")
        manager = web_app.policy_manager
        try:
            previous_policy = manager.current().policy
        except RuntimeError:
            stack.callback(manager.mark_unavailable)
        else:
            stack.callback(manager.replace, previous_policy)
        stack.enter_context(patch.multiple(
            web_app, assessment_repository=repository, assessment_data=dict.fromkeys(web_app.assessment_data),
            assessment_meta={}, current_assessment=dict.fromkeys(web_app.current_assessment),
            assessment_store=AssessmentStore(), SCAN_PORTS=ports,
            scan_target=partial(scanner.scan_target, ports=ports),
            HTTP_PORT=http_port, TLS_PORT=tls_port, WEB_PROBE_PORTS=ports,
        ))
        stack.enter_context(patch.object(http_analyzer, "TLS_PORT", tls_port))
        stack.enter_context(patch.multiple(traffic, HTTP_PORT=http_port, TLS_PORT=tls_port, WEB_PROBE_PORTS=ports))
        stack.enter_context(patch.dict(web_app.app.config, WEBRECON_WORKSPACE_ORIGIN=None, WEBRECON_WORKSPACE_KEY=None))
        stack.enter_context(patch.dict(os.environ, {
            "WEBRECON_DB_PATH": str(repository.path),
            "WEBRECON_ALLOWED_NETWORKS": f"{IPV4}/32,{EMPTY}/32,{IPV6}/128",
            "WEBRECON_ALLOWED_PORTS": f"{http_port},{tls_port}",
            "WEBRECON_ALLOWED_HOSTS": "", "WEBRECON_ALLOWED_MODULES": "scan,http,tls,traffic",
            "WEBRECON_ALLOW_PUBLIC_TARGETS": "false",
        }))
        yield repository, http, https, cert


def post(client, module, target, assessment_id=None):
    assert target in {IPV4, IPV6, EMPTY, EMPTY + "/32", IPV6 + "/128"}
    body = {"target": target}
    if assessment_id is not None:
        body["assessment_id"] = assessment_id
    with client.post(f"/api/{module}", json=body) as response:
        assert response.status_code == 200, response.get_json()
        return response.get_json()


def pdf_text(client, assessment_id, revision):
    with client.get(f"/api/report?assessment_id={assessment_id}", headers={REVISION: revision}) as response:
        assert response.status_code == 200, response.get_json()
        assert response.headers["X-Assessment-Id"] == assessment_id
        result = subprocess.run(["pdftotext", "-layout", "-", "-"], input=response.data,
                                check=True, capture_output=True, timeout=10)
        return result.stdout.decode()
