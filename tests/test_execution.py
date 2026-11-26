import ipaddress
import signal
import subprocess
import threading
import time
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch
from tests.fixtures import empty_nmap_xml

# Importing the tests package first configures the isolated database path.
# ``unittest discover -s tests`` imports test modules as top-level modules, so
# package initialisation is not guaranteed to run before the Flask app import.
import tests  # noqa: F401  (configures WEBRECON_DB_PATH)

import app as web_app
from core.authorization import authorize_target, policy_fingerprint
from core.execution import (
    ExecutionAuthorizationError,
    _terminate_and_reap_process,
    pinned_execution_targets,
    run_authorized_subprocess,
)
from core.targets import parse_target
from core.policy_manager import (
    PolicyManager,
    PolicyUnavailableError,
    get_policy_manager,
)
from models import AuthorizationDecision, ScopePolicy
from modules.scanner import scan_target
from modules.tls_analyzer import analyze_tls
from modules.traffic import (
    _open_pinned_socket,
    _send_http_request,
    _wait_with_authorization,
    capture_traffic,
)


def policy():
    return ScopePolicy(
        allowed_networks=(
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("10.0.0.0/8"),
        ),
        allowed_ports=(80, 443, 5000, 8000, 8443),
        allowed_modules=frozenset({"scan", "tls", "traffic"}),
    )


class StaticResolver:
    def __init__(self, addresses):
        self.addresses = addresses
        self.calls = []

    def resolve(self, hostname):
        self.calls.append(hostname)
        return self.addresses


def authorized_decision(
    module,
    ports,
    *,
    target="10.0.0.5",
    resolver=None,
    scope=None,
):
    active_policy = scope or policy()
    # Publish the authoritative policy before issuance so capability generation
    # is bound to the same snapshot execution will validate.
    get_policy_manager().replace(active_policy)
    decision = authorize_target(
        parse_target(target),
        active_policy,
        authorized=True,
        requested_ports=ports,
        requested_modules=(module,),
        resolver=resolver,
        policy_manager=get_policy_manager(),
    )
    assert decision.allowed
    # Production execution reads the process-wide authoritative manager rather
    # than trusting its legacy policy argument.
    return decision, active_policy


class ModuleAuthorizationTests(unittest.TestCase):
    def test_missing_decision_never_starts_network_tools(self):
        active_policy = policy()
        with patch("modules.scanner.run_authorized_subprocess") as scanner, patch(
            "modules.tls_analyzer.run_authorized_subprocess"
        ) as tls, patch("modules.traffic.subprocess.Popen") as traffic:
            self.assertFalse(scan_target(None, active_policy)["success"])
            self.assertFalse(analyze_tls(None, active_policy)["success"])
            self.assertFalse(capture_traffic(None, active_policy)["success"])

        scanner.assert_not_called()
        tls.assert_not_called()
        traffic.assert_not_called()

    def test_scanner_uses_pinned_address_not_hostname(self):
        decision, active_policy = authorized_decision(
            "scan",
            (5000, 8000, 8443),
            target="lab.example.test",
            resolver=StaticResolver(("10.0.0.5",)),
        )
        completed = subprocess.CompletedProcess([], 0, empty_nmap_xml(), "")
        with patch(
            "modules.scanner.run_authorized_subprocess", return_value=completed
        ) as runner:
            result = scan_target(decision, active_policy)

        self.assertTrue(result["success"])
        command = runner.call_args.kwargs["args"]
        self.assertIn("10.0.0.5", command)
        self.assertNotIn("lab.example.test", command)

    def test_scanner_accepts_only_the_authorized_cidr(self):
        decision, active_policy = authorized_decision(
            "scan",
            (5000, 8000, 8443),
            target="10.0.0.0/24",
        )
        completed = subprocess.CompletedProcess([], 0, "", "")
        with patch(
            "modules.scanner.run_authorized_subprocess", return_value=completed
        ) as runner:
            scan_target(decision, active_policy)

        self.assertIn("10.0.0.0/24", runner.call_args.kwargs["args"])

    def test_expired_and_policy_mismatched_pins_do_not_run_scanner(self):
        decision, active_policy = authorized_decision(
            "scan", (5000, 8000, 8443)
        )
        expired_pin = replace(
            decision.pinned,
            expires_at=time.monotonic() - 1,
        )
        expired_capability = replace(
            decision.capability,
            pinned=expired_pin,
            expires_at=expired_pin.expires_at,
        )
        changed_policy = ScopePolicy(
            allowed_networks=active_policy.allowed_networks,
            allowed_ports=(80, 5000, 8000, 8443),
            allowed_modules=active_policy.allowed_modules,
        )

        get_policy_manager().replace(changed_policy)

        with patch("modules.scanner.run_authorized_subprocess") as runner:
            self.assertFalse(scan_target(expired_capability, active_policy)["success"])
            self.assertFalse(scan_target(decision, changed_policy)["success"])
        runner.assert_not_called()

    def test_forged_effective_scope_cannot_widen_operation(self):
        decision, active_policy = authorized_decision("tls", (8443,))
        with self.assertRaises(ValueError):
            replace(decision, effective_ports=(80, 8443))

        with patch("modules.tls_analyzer.run_authorized_subprocess") as runner:
            result = analyze_tls(decision.capability, active_policy, port=80)

        self.assertFalse(result["success"])
        runner.assert_not_called()

    def test_replaced_capability_and_pin_are_not_accepted(self):
        decision, active_policy = authorized_decision("scan", (5000, 8000, 8443))
        forged = replace(decision.capability, ports=(5000,))

        with self.assertRaises(ExecutionAuthorizationError):
            pinned_execution_targets(
                forged,
                active_policy,
                module="scan",
                ports=(5000,),
                allow_cidr=True,
            )

    def test_tls_uses_pinned_ip_and_preserves_hostname_tls_options(self):
        decision, active_policy = authorized_decision(
            "tls",
            (8443,),
            target="lab.example.test",
            resolver=StaticResolver(("10.0.0.5",)),
        )

        def openssl_result(*args, **kwargs):
            command = kwargs["args"]
            if "-checkhost" in command:
                return subprocess.CompletedProcess(command, 0, "Hostname lab.example.test does match certificate", "")
            if "x509" in command:
                self.assertNotIn("-in", command)
                self.assertIn("-----BEGIN CERTIFICATE-----", kwargs["input"])
                return subprocess.CompletedProcess(command, 0, "sha256 Fingerprint=00:11", "")
            if "-showcerts" in command:
                return subprocess.CompletedProcess(
                    command, 0,
                    "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"
                    "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nVerify return code: 0 (ok)\n", "",
                )
            version = "TLSv1.2" if "-tls1_2" in command else "TLSv1.3"
            return subprocess.CompletedProcess(
                command, 0, "", f"CONNECTION ESTABLISHED\nProtocol version: {version}\nCiphersuite: TEST_CIPHER\n",
            )

        with patch(
            "modules.tls_analyzer.run_authorized_subprocess", side_effect=openssl_result
        ) as runner:
            result = analyze_tls(decision, active_policy)

        self.assertTrue(result["success"])
        self.assertEqual(result["connection"]["connected_ip"], "10.0.0.5")
        connection_commands = [
            call.kwargs["args"]
            for call in runner.call_args_list
            if "s_client" in call.kwargs["args"]
        ]
        self.assertEqual(len(connection_commands), 3)
        for command in connection_commands:
            self.assertIn("10.0.0.5:8443", command)
            self.assertIn("-servername", command)
            self.assertIn("lab.example.test", command)
            self.assertIn("-verify_hostname", command)
            self.assertNotIn("lab.example.test:8443", command)

    def test_traffic_uses_pin_without_a_dns_lookup(self):
        decision, active_policy = authorized_decision(
            "traffic",
            (8000, 8443),
            target="lab.example.test",
            resolver=StaticResolver(("10.0.0.5",)),
        )
        process = Mock(returncode=0)
        process.communicate.return_value = ("", "")
        with patch("modules.traffic.subprocess.Popen", return_value=process) as popen, patch(
            "modules.traffic._send_http_request"
        ) as request_sender, patch(
            "modules.traffic.socket.getaddrinfo",
            side_effect=AssertionError("traffic must not resolve DNS"),
        ) as resolver:
            result = capture_traffic(decision, active_policy, duration=1)

        self.assertTrue(result["success"])
        self.assertIn("host 10.0.0.5", " ".join(popen.call_args.args[0]))
        self.assertEqual(request_sender.call_count, 4)
        resolver.assert_not_called()

    def test_traffic_filter_keeps_both_pinned_families_and_web_ports(self):
        decision, active_policy = authorized_decision(
            "traffic", (8000, 8443), target="example.test",
            resolver=StaticResolver(("127.0.0.1", "::1")),
            scope=replace(policy(), allowed_networks=(ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))),
        )
        process = Mock(returncode=0)
        process.communicate.return_value = ("", "")
        with patch("modules.traffic.subprocess.Popen", return_value=process) as popen, patch(
            "modules.traffic._send_http_request"
        ) as send:
            self.assertTrue(capture_traffic(decision, active_policy, duration=1)["success"])
        args = popen.call_args.args[0]
        self.assertEqual(args[args.index("-f") + 1],
                         "(host 127.0.0.1 or host ::1) and tcp and (port 8000 or port 8443)")
        self.assertEqual({call.args[2] for call in send.call_args_list}, {"127.0.0.1", "::1"})

    def test_traffic_exit_status_preserves_partial_diagnostics_and_empty_success(self):
        from modules.analysis import module_error, module_state

        decision, active_policy = authorized_decision("traffic", (8000, 8443), target="127.0.0.1")
        packet = "\t".join(("1", "127.0.0.1", "", "127.0.0.1", "", "12345", "8000", "", "", "TCP", "SYN"))
        for code, output, stderr, state, diagnostic in (
            (0, packet, "Capturing on 'any'", "completed", None),
            (0, "", "Capturing on 'any'", "completed", None),
            (1, packet, "Capture stopped early.", "partial", "Capture stopped early."),
            (2, "", "", "failed", "TShark exited with status 2."),
        ):
            with self.subTest(state=state, has_packets=bool(output)):
                process = Mock(returncode=code)
                process.communicate.return_value = (output, stderr)
                with patch("modules.traffic.subprocess.Popen", return_value=process), patch(
                    "modules.traffic._send_http_request"
                ):
                    result = capture_traffic(decision, active_policy, duration=1)
                self.assertEqual(result["packet_count"], int(bool(output)))
                self.assertEqual(result["error"], diagnostic)
                self.assertEqual(module_state("traffic", result), state)
                self.assertEqual(module_error(state, result), diagnostic)

    def test_traffic_socket_boundary_rejects_before_connect(self):
        with patch("modules.traffic._open_pinned_socket") as connector:
            with self.assertRaises(ExecutionAuthorizationError):
                _send_http_request(
                    None,
                    policy(),
                    "10.0.0.5",
                    "lab.example.test",
                    8000,
                    secure=False,
                )

        connector.assert_not_called()

    def test_raw_socket_helper_rejects_without_capability_before_socket(self):
        with patch("modules.traffic.socket.socket") as socket_factory:
            with self.assertRaises(ExecutionAuthorizationError):
                _open_pinned_socket(
                    None,
                    policy(),
                    "10.0.0.5",
                    "lab.example.test",
                    8000,
                    1.0,
                )

        socket_factory.assert_not_called()

    def test_traffic_capture_process_is_not_spawned_after_pin_expiry(self):
        decision, active_policy = authorized_decision("traffic", (8000, 8443))
        expired_pin = replace(
            decision.pinned,
            expires_at=time.monotonic() - 1,
        )
        expired_capability = replace(
            decision.capability,
            pinned=expired_pin,
            expires_at=expired_pin.expires_at,
        )
        with patch("modules.traffic.subprocess.Popen") as popen:
            result = capture_traffic(expired_capability, active_policy)

        self.assertFalse(result["success"])
        popen.assert_not_called()


class TrafficCaptureSupervisionTests(unittest.TestCase):
    class FakeProcess:
        def __init__(self, *, communicate_result=("", ""), communicate_error=None):
            self.returncode = 0
            self.communicate_result = communicate_result
            self.communicate_error = communicate_error
            self.calls = []
            self._running = True

        def poll(self):
            self.calls.append(("poll", None))
            return None if self._running else self.returncode

        def wait(self, timeout=None):
            self.calls.append(("wait", timeout))
            if self._running:
                raise subprocess.TimeoutExpired("tshark", timeout)
            return self.returncode

        def terminate(self):
            self.calls.append(("terminate", None))
            self._running = False
            self.returncode = -15

        def kill(self):
            self.calls.append(("kill", None))
            self._running = False
            self.returncode = -9

        def communicate(self, timeout=None):
            self.calls.append(("communicate", timeout))
            if self.communicate_error is not None:
                raise self.communicate_error
            return self.communicate_result

    def _capability(self):
        decision, active_policy = authorized_decision("traffic", (8000, 8443))
        return decision.capability, active_policy

    def test_authorization_expiry_terminates_and_reaps_capture(self):
        capability, active_policy = self._capability()
        process = self.FakeProcess()

        with patch(
            "modules.traffic.capability_remaining_seconds",
            side_effect=ExecutionAuthorizationError("expired"),
        ):
            result = _wait_with_authorization(
                process,
                capability,
                active_policy,
                5.0,
            )

        self.assertEqual(
            result,
            "Target authorization expired during traffic capture.",
        )
        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2), process.calls)
        self.assertIn(("communicate", 0.1), process.calls)

    def test_policy_change_during_capture_fails_closed(self):
        capability, active_policy = self._capability()
        process = self.FakeProcess()
        changed_policy = ScopePolicy(
            allowed_networks=active_policy.allowed_networks,
            allowed_ports=(80, 443, 5000, 8000),
            allowed_modules=active_policy.allowed_modules,
        )

        result = _wait_with_authorization(
            process,
            capability,
            changed_policy,
            5.0,
        )

        self.assertEqual(
            result,
            "Target authorization expired during traffic capture.",
        )
        self.assertIn(("terminate", None), process.calls)

    def test_unexpected_exception_after_startup_still_cleans_child(self):
        capability, active_policy = self._capability()
        process = self.FakeProcess()

        with patch("modules.traffic.subprocess.Popen", return_value=process), patch(
            "modules.traffic._wait_with_authorization",
            side_effect=RuntimeError("unexpected"),
        ), patch("modules.traffic._send_http_request"):
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                capture_traffic(capability, active_policy, duration=1)

        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2), process.calls)

    def test_timeout_during_capture_still_cleans_child(self):
        capability, active_policy = self._capability()
        process = self.FakeProcess(
            communicate_error=subprocess.TimeoutExpired("tshark", 1)
        )

        with patch("modules.traffic.subprocess.Popen", return_value=process), patch(
            "modules.traffic._wait_with_authorization", return_value=None
        ), patch("modules.traffic._send_http_request"):
            result = capture_traffic(capability, active_policy, duration=1)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Traffic capture timed out.")
        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2), process.calls)

    def test_missing_tshark_fails_without_orphan_process(self):
        capability, active_policy = self._capability()

        with patch(
            "modules.traffic.subprocess.Popen",
            side_effect=FileNotFoundError,
        ) as popen:
            result = capture_traffic(capability, active_policy, duration=1)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "TShark is not installed.")
        popen.assert_called_once()

    def test_capture_command_is_bounded_by_remaining_capability_lifetime(self):
        capability, active_policy = self._capability()
        process = Mock(returncode=0)
        process.communicate.return_value = ("", "")

        with patch(
            "modules.traffic.capability_remaining_seconds", return_value=0.25
        ), patch(
            "modules.traffic.subprocess.Popen", return_value=process
        ) as popen, patch(
            "modules.traffic._wait_with_authorization", return_value=None
        ), patch("modules.traffic._send_http_request"):
            result = capture_traffic(capability, active_policy, duration=10)

        self.assertTrue(result["success"])
        command = popen.call_args.args[0]
        self.assertIn("duration:0.250", command)


class AuthorizedSubprocessSupervisionTests(unittest.TestCase):
    class FakeProcess:
        def __init__(self, mode="running", on_communicate=None):
            self.mode = mode
            self.on_communicate = on_communicate
            self._communicated = False
            self.pid = 4242
            self.returncode = None
            self.calls = []

        def poll(self):
            self.calls.append(("poll", None))
            return self.returncode

        def communicate(self, input=None, timeout=None):
            self.calls.append(("communicate", timeout))
            if not self._communicated and self.on_communicate is not None:
                self._communicated = True
                self.on_communicate()
            if self.mode == "normal":
                self.returncode = 0
                return "stdout", "stderr"
            if self.mode == "exception":
                raise RuntimeError("child communication failed")
            if self.mode == "cancel":
                raise KeyboardInterrupt()
            raise subprocess.TimeoutExpired("command", timeout)

        def terminate(self):
            self.calls.append(("terminate", None))
            self.returncode = -15

        def kill(self):
            self.calls.append(("kill", None))
            self.returncode = -9

        def wait(self, timeout=None):
            self.calls.append(("wait", timeout))
            if self.returncode is None:
                raise subprocess.TimeoutExpired("command", timeout)
            return self.returncode

    def _authorized(self, module):
        ports = (5000, 8000, 8443) if module == "scan" else (8443,)
        return authorized_decision(module, ports)

    def _managed_authorized(self, module):
        active_policy = policy()
        ports = (
            (5000, 8000, 8443)
            if module == "scan"
            else (8443,)
        )
        manager = PolicyManager(active_policy)
        decision = authorize_target(
            parse_target("10.0.0.5"),
            active_policy,
            authorized=True,
            requested_ports=ports,
            requested_modules=(module,),
            policy_manager=manager,
        )
        assert decision.allowed
        return decision, active_policy, manager

    @staticmethod
    def _replacement_policy(active_policy):
        return replace(active_policy, max_hosts=active_policy.max_hosts + 1)

    def test_nmap_terminates_after_authoritative_policy_replacement(self):
        decision, active_policy, manager = self._managed_authorized("scan")
        process = self.FakeProcess(
            on_communicate=lambda: manager.replace(
                self._replacement_policy(active_policy)
            )
        )

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen", return_value=process
        ):
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertIn(("terminate", None), process.calls)

    def test_openssl_terminates_after_authoritative_policy_replacement(self):
        decision, active_policy, manager = self._managed_authorized("tls")
        process = self.FakeProcess(
            on_communicate=lambda: manager.replace(
                self._replacement_policy(active_policy)
            )
        )

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen", return_value=process
        ):
            result = analyze_tls(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertIn(("terminate", None), process.calls)

    def test_unchanged_authoritative_policy_permits_normal_completion(self):
        decision, active_policy, manager = self._managed_authorized("scan")
        process = self.FakeProcess(mode="normal")
        complete = process.communicate

        def communicate(*args, **kwargs):
            _, stderr = complete(*args, **kwargs)
            return empty_nmap_xml(), stderr

        process.communicate = communicate

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen", return_value=process
        ):
            result = scan_target(decision, active_policy)

        self.assertTrue(result["success"])
        self.assertNotIn(("terminate", None), process.calls)

    def test_unavailable_manager_blocks_new_subprocess_launch(self):
        decision, active_policy, manager = self._managed_authorized("scan")
        manager.mark_unavailable("test")

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen"
        ) as popen:
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        popen.assert_not_called()

    def test_unavailable_manager_terminates_active_process(self):
        decision, active_policy, manager = self._managed_authorized("scan")
        process = self.FakeProcess(
            on_communicate=lambda: manager.mark_unavailable("test")
        )

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen", return_value=process
        ):
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertIn(("terminate", None), process.calls)

    def test_stale_capability_cannot_execute_after_policy_replacement(self):
        decision, active_policy, manager = self._managed_authorized("scan")
        manager.replace(self._replacement_policy(active_policy))

        with patch("core.execution.get_policy_manager", return_value=manager), patch(
            "core.execution.subprocess.Popen"
        ) as popen:
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        popen.assert_not_called()

    def test_nmap_is_terminated_when_capability_expires(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess()

        with patch(
            "core.execution.subprocess.Popen", return_value=process
        ) as popen, patch(
            "core.execution.capability_remaining_seconds",
            side_effect=[300.0, ExecutionAuthorizationError("expired")],
        ):
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "A valid target authorization is required.")
        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2.0), process.calls)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])

    def test_openssl_is_terminated_when_capability_expires(self):
        decision, active_policy = self._authorized("tls")
        process = self.FakeProcess()

        with patch(
            "core.execution.subprocess.Popen", return_value=process
        ) as popen, patch(
            "core.execution.capability_remaining_seconds",
            side_effect=[300.0, ExecutionAuthorizationError("expired")],
        ):
            result = analyze_tls(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "A valid target authorization is required.")
        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2.0), process.calls)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])

    def test_nmap_is_terminated_when_policy_fingerprint_changes(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess()

        calls = []

        def changing_fingerprint(_policy):
            calls.append(None)
            return (
                decision.capability.policy_fingerprint
                if len(calls) < 4
                else "changed"
            )

        with patch(
            "core.execution.subprocess.Popen", return_value=process
        ), patch(
            "core.execution.policy_fingerprint",
            side_effect=changing_fingerprint,
        ):
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertIn(("terminate", None), process.calls)

    def test_openssl_is_terminated_when_policy_fingerprint_changes(self):
        decision, active_policy = self._authorized("tls")
        process = self.FakeProcess()
        calls = []

        def changing_fingerprint(_policy):
            calls.append(None)
            return (
                decision.capability.policy_fingerprint
                if len(calls) < 4
                else "changed"
            )

        with patch(
            "core.execution.subprocess.Popen", return_value=process
        ), patch(
            "core.execution.policy_fingerprint",
            side_effect=changing_fingerprint,
        ):
            result = analyze_tls(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertIn(("terminate", None), process.calls)

    def test_timeout_terminates_and_reaps_process(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess()

        with patch("core.execution.subprocess.Popen", return_value=process):
            with self.assertRaises(subprocess.TimeoutExpired):
                run_authorized_subprocess(
                    decision,
                    active_policy,
                    module="scan",
                    ports=(5000, 8000, 8443),
                    allow_cidr=True,
                    args=("nmap", "-n", "10.0.0.5"),
                    timeout=0.01,
                )

        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2.0), process.calls)

    def test_unexpected_exception_cleans_up_process(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess(mode="exception")

        with patch("core.execution.subprocess.Popen", return_value=process):
            with self.assertRaisesRegex(RuntimeError, "child communication failed"):
                run_authorized_subprocess(
                    decision,
                    active_policy,
                    module="scan",
                    ports=(5000, 8000, 8443),
                    allow_cidr=True,
                    args=("nmap", "-n", "10.0.0.5"),
                    timeout=1,
                )

        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2.0), process.calls)

    def test_cancellation_cleans_up_process(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess(mode="cancel")

        with patch("core.execution.subprocess.Popen", return_value=process):
            with self.assertRaises(KeyboardInterrupt):
                run_authorized_subprocess(
                    decision,
                    active_policy,
                    module="scan",
                    ports=(5000, 8000, 8443),
                    allow_cidr=True,
                    args=("nmap", "-n", "10.0.0.5"),
                    timeout=1,
                )

        self.assertIn(("terminate", None), process.calls)
        self.assertIn(("wait", 2.0), process.calls)

    def test_normal_exit_returns_subprocess_result(self):
        decision, active_policy = self._authorized("scan")
        process = self.FakeProcess(mode="normal")

        with patch("core.execution.subprocess.Popen", return_value=process):
            result = run_authorized_subprocess(
                decision,
                active_policy,
                module="scan",
                ports=(5000, 8000, 8443),
                allow_cidr=True,
                args=("nmap", "-n", "10.0.0.5"),
                timeout=1,
            )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "stdout")
        self.assertEqual(result.stderr, "stderr")
        self.assertNotIn(("terminate", None), process.calls)

    def test_invalid_capability_is_rejected_before_spawn(self):
        active_policy = policy()

        with patch("core.execution.subprocess.Popen") as popen:
            with self.assertRaises(ExecutionAuthorizationError):
                run_authorized_subprocess(
                    None,
                    active_policy,
                    module="scan",
                    ports=(5000, 8000, 8443),
                    allow_cidr=True,
                    args=("nmap", "-n", "10.0.0.5"),
                    timeout=1,
                )

        popen.assert_not_called()

    def test_missing_nmap_preserves_existing_error(self):
        decision, active_policy = self._authorized("scan")

        with patch(
            "core.execution.subprocess.Popen",
            side_effect=FileNotFoundError,
        ):
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Nmap is not installed.")

    def test_missing_openssl_preserves_existing_error(self):
        decision, active_policy = self._authorized("tls")

        with patch(
            "core.execution.subprocess.Popen",
            side_effect=FileNotFoundError,
        ):
            result = analyze_tls(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "OpenSSL is not installed.")

    def test_cleanup_does_not_signal_unrelated_process_group(self):
        process = self.FakeProcess()

        with patch("core.execution.os.getpgid", return_value=9999), patch(
            "core.execution.os.killpg"
        ) as killpg:
            _terminate_and_reap_process(process, isolated_session=True)

        killpg.assert_not_called()
        self.assertIn(("terminate", None), process.calls)

    def test_cleanup_signals_only_verified_private_process_group(self):
        process = self.FakeProcess()

        with patch("core.execution.os.getpgid", return_value=process.pid), patch(
            "core.execution.os.killpg"
        ) as killpg:
            _terminate_and_reap_process(process, isolated_session=True)

        self.assertEqual(
            [call.args for call in killpg.call_args_list],
            [(process.pid, signal.SIGTERM), (process.pid, signal.SIGKILL)],
        )


class PolicyManagerTests(unittest.TestCase):
    def test_concurrent_replacements_and_reads_are_atomic(self):
        first = policy()
        second = replace(first, max_hosts=first.max_hosts + 1)
        manager = PolicyManager(first)
        failures = []
        start = threading.Barrier(3)

        def replace_policy(snapshot):
            try:
                start.wait()
                for _ in range(200):
                    manager.replace(snapshot)
            except BaseException as error:  # pragma: no cover - diagnostic
                failures.append(error)

        def read_policy():
            try:
                start.wait()
                for _ in range(400):
                    snapshot = manager.current()
                    self.assertIn(snapshot.policy, {first, second})
                    self.assertEqual(
                        snapshot.fingerprint,
                        policy_fingerprint(snapshot.policy),
                    )
                    self.assertGreater(snapshot.generation, 0)
            except BaseException as error:  # pragma: no cover - diagnostic
                failures.append(error)

        writers = [
            threading.Thread(target=replace_policy, args=(first,)),
            threading.Thread(target=replace_policy, args=(second,)),
        ]
        reader = threading.Thread(target=read_policy)
        for thread in (*writers, reader):
            thread.start()
        for thread in (*writers, reader):
            thread.join()

        self.assertEqual(failures, [])

    def test_failed_reload_marks_manager_unavailable(self):
        manager = PolicyManager(policy())

        with self.assertRaises(PolicyUnavailableError):
            manager.reload(lambda: (_ for _ in ()).throw(ValueError("bad policy")))

        with self.assertRaises(PolicyUnavailableError):
            manager.current()


class FlaskAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.client = web_app.app.test_client()

    def test_explicitly_unauthorized_scan_never_reaches_scanner(self):
        with patch("app.scan_target") as scanner:
            response = self.client.post(
                "/api/scan",
                json={"target": "127.0.0.1", "authorized": False},
            )

        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.get_json()["success"])
        scanner.assert_not_called()

    def test_local_scan_request_remains_compatible(self):
        with patch(
            "app.scan_target", return_value={"success": True, "output": "", "error": ""}
        ) as scanner:
            response = self.client.post("/api/scan", json={"target": "127.0.0.1"})

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["success"])
        scanner.assert_called_once()

    def test_empty_traffic_and_tls_bodies_are_rejected(self):
        with patch(
            "app.capture_traffic",
            return_value={"success": True},
        ) as traffic, patch(
            "app.analyze_tls",
            return_value={"success": True},
        ) as tls:
            traffic_response = self.client.post("/api/traffic")
            tls_response = self.client.post("/api/tls")

        self.assertEqual(traffic_response.status_code, 400)
        self.assertEqual(tls_response.status_code, 400)
        self.assertEqual(
            traffic_response.get_json()["error"], "A target is required."
        )
        self.assertEqual(
            tls_response.get_json()["error"], "A target is required."
        )
        traffic.assert_not_called()
        tls.assert_not_called()

    def test_out_of_scope_target_never_reaches_network_modules(self):
        with patch("app.scan_target") as scanner, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls:
            for path in ("/api/scan", "/api/traffic", "/api/tls"):
                with self.subTest(path=path):
                    response = self.client.post(
                        path,
                        json={"target": "8.8.8.8", "authorized": True},
                    )
                    self.assertEqual(response.status_code, 403)

        scanner.assert_not_called()
        traffic.assert_not_called()
        tls.assert_not_called()

    def test_unauthorized_requests_never_reach_any_network_module(self):
        with patch("app.scan_target") as scanner, patch(
            "app.capture_traffic"
        ) as traffic, patch("app.analyze_tls") as tls:
            for path in ("/api/scan", "/api/traffic", "/api/tls"):
                response = self.client.post(
                    path,
                    json={"target": "127.0.0.1", "authorized": False},
                )
                self.assertEqual(response.status_code, 403)

        scanner.assert_not_called()
        traffic.assert_not_called()
        tls.assert_not_called()

    def test_malformed_request_never_reaches_network_module(self):
        with patch("app.scan_target") as scanner:
            response = self.client.post(
                "/api/scan",
                data="not-json",
                content_type="application/json",
            )

        self.assertEqual(response.status_code, 400)
        scanner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
