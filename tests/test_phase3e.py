import gc
import subprocess
import threading
import unittest
from unittest.mock import patch
from tests.fixtures import empty_nmap_xml

import ipaddress

from core.authorization import (
    PolicyGenerationChangedError,
    authorize_target,
    pin_is_valid,
    policy_fingerprint,
)
from core.policy_manager import PolicyManager, PolicyUnavailableError
from core.execution import ExecutionAuthorizationError, pinned_execution_targets
from core.policy_manager import PolicyManager
from core.targets import parse_target
from models import (
    AuthorizationCapability,
    AuthorizationDecision,
    ScopePolicy,
    _AUTHORIZATION_CAPABILITY_ISSUER,
    _is_issued_authorization_capability,
    _register_authorization_capability,
)
from tests.test_models import ip_pin
from core.authorization import _make_capability
from modules.traffic import (
    _cleanup_process,
    _open_pinned_socket,
    _send_http_request,
    capture_traffic,
)


def policy():
    return ScopePolicy(
        allowed_networks=(ipaddress.ip_network("10.0.0.0/8"),),
        allowed_ports=(80, 443, 8000, 8443),
        allowed_modules=frozenset({"traffic"}),
    )


class RegistryConcurrencyPhase3ETests(unittest.TestCase):
    def test_concurrent_registration_and_validation(self):
        barrier = threading.Barrier(4)
        capabilities = []
        errors = []

        def worker():
            try:
                cap = AuthorizationCapability(
                    pinned=ip_pin(),
                    modules=("traffic",),
                    ports=(8000,),
                    policy_fingerprint="a" * 64,
                    expires_at=1000.0,
                    _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
                )
                _register_authorization_capability(cap)
                barrier.wait()
                self.assertTrue(_is_issued_authorization_capability(cap))
                capabilities.append(cap)
            except BaseException as error:  # pragma: no cover - diagnostic
                errors.append(error)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(capabilities), 4)

    def test_registry_cleanup_during_concurrent_access(self):
        import weakref

        from tests.test_models import ip_pin

        capability = AuthorizationCapability(
            pinned=ip_pin(),
            modules=("traffic",),
            ports=(8000,),
            policy_fingerprint="a" * 64,
            expires_at=1000.0,
            _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
        )
        _register_authorization_capability(capability)
        self.assertTrue(_is_issued_authorization_capability(capability))

        weak_capability = weakref.ref(capability)
        barrier = threading.Barrier(2)
        results = []

        def reader(cap):
            barrier.wait()
            results.append(_is_issued_authorization_capability(cap))

        thread = threading.Thread(target=reader, args=(capability,))
        thread.start()
        barrier.wait()
        thread.join()
        del capability
        del thread

        for _ in range(100):
            gc.collect()
            if weak_capability() is None:
                break

        self.assertIsNone(weak_capability())
        self.assertEqual(results, [True])

class PolicyGenerationPhase3ETests(unittest.TestCase):
    def test_policy_replacement_during_issuance_fails_closed(self):
        active_policy = policy()
        manager = PolicyManager(active_policy)
        manager.replace(active_policy)  # generation 1

        started = threading.Event()
        release = threading.Event()
        replacement_done = threading.Event()

        class BlockingResolver:
            def resolve(self, hostname):
                started.set()
                release.wait(timeout=5.0)
                return ("10.0.0.5",)

        def replace_policy():
            started.wait(timeout=5.0)
            manager.replace(
                ScopePolicy(
                    allowed_networks=active_policy.allowed_networks,
                    allowed_ports=(80, 443, 8000),
                    allowed_modules=active_policy.allowed_modules,
                )
            )
            replacement_done.set()
            release.set()

        thread = threading.Thread(target=replace_policy)
        thread.start()

        decision = authorize_target(
            parse_target("lab.example.test"),
            active_policy,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            resolver=BlockingResolver(),
            policy_manager=manager,
        )

        thread.join(timeout=5.0)
        self.assertTrue(replacement_done.is_set())
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)

    def test_authorization_without_authoritative_manager_fails_closed(self):
        with patch("core.authorization.get_policy_manager", return_value=None):
            decision = authorize_target(
                parse_target("10.0.0.5"),
                policy(),
                authorized=True,
                requested_ports=(8000,),
                requested_modules=("traffic",),
                policy_manager=None,
            )
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)

    def test_cross_manager_capability_rejection(self):
        active_policy = policy()
        manager_a = PolicyManager(active_policy)
        manager_b = PolicyManager(active_policy)

        decision = authorize_target(
            parse_target("10.0.0.5"),
            active_policy,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager_a,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(
            decision.capability.manager_id,
            manager_a.manager_id,
        )

        with patch(
            "core.execution.get_policy_manager",
            return_value=manager_a,
        ):
            pinned_execution_targets(
                decision.capability,
                active_policy,
                module="traffic",
                ports=(8000,),
            )

        with patch(
            "core.execution.get_policy_manager",
            return_value=manager_b,
        ):
            with self.assertRaises(ExecutionAuthorizationError):
                pinned_execution_targets(
                    decision.capability,
                    active_policy,
                    module="traffic",
                    ports=(8000,),
                )

    def test_direct_capability_creation_with_stale_generation_fails(self):
        from tests.test_models import ip_pin

        manager = PolicyManager(policy())
        old_generation = manager.current().generation
        manager.replace(policy())

        with self.assertRaises(PolicyGenerationChangedError):
            _make_capability(
                ip_pin(),
                policy(),
                modules=("traffic",),
                ports=(8000,),
                policy_generation=old_generation,
                policy_manager=manager,
            )

    def test_missing_manager_identity_is_rejected_during_execution(self):
        from tests.test_models import ip_pin

        manager = PolicyManager(policy())
        generation = manager.current().generation
        capability = AuthorizationCapability(
            pinned=ip_pin(),
            modules=("traffic",),
            ports=(8000,),
            policy_fingerprint="a" * 64,
            expires_at=1000.0,
            policy_generation=generation,
            generation=generation,
            _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
        )
        _register_authorization_capability(capability)

        with patch(
            "core.execution.get_policy_manager",
            return_value=manager,
        ):
            with self.assertRaises(ExecutionAuthorizationError):
                pinned_execution_targets(
                    capability,
                    policy(),
                    module="traffic",
                    ports=(8000,),
                )


class TrafficRevocationPhase3ETests(unittest.TestCase):
    class FakeProcess:
        def __init__(self):
            self.returncode = 0
            self._running = True

        def poll(self):
            return None if self._running else self.returncode

        def wait(self, timeout=None):
            if self._running:
                raise TimeoutError
            return self.returncode

        def terminate(self):
            self._running = False
            self.returncode = -15

        def kill(self):
            self._running = False
            self.returncode = -9

        def communicate(self, timeout=None):
            return ("", "")

    def test_helper_rejection_following_revocation(self):
        capability_decision = authorize_target(
            parse_target("10.0.0.5"),
            policy(),
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=PolicyManager(policy()),
        )
        capability = capability_decision.capability

        with patch(
            "modules.traffic.current_authoritative_policy",
            side_effect=ExecutionAuthorizationError("revoked"),
        ), patch("modules.traffic.socket.socket") as socket_factory:
            with self.assertRaises(ExecutionAuthorizationError):
                _open_pinned_socket(
                    capability,
                    policy(),
                    "10.0.0.5",
                    "example.test",
                    8000,
                    1.0,
                )
            socket_factory.assert_not_called()

    def test_prompt_tshark_termination_after_revocation(self):
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision(
            "traffic",
            (8000, 8443),
        )
        process = self.FakeProcess()

        with patch(
            "modules.traffic.subprocess.Popen",
            return_value=process,
        ), patch(
            "modules.traffic._send_http_request",
            side_effect=ExecutionAuthorizationError("revoked"),
        ), patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ):
            result = capture_traffic(
                capability,
                active_policy,
                duration=1,
            )

        self.assertFalse(result["success"])
        self.assertFalse(process._running)


class TrafficCleanupPhase3FTests(unittest.TestCase):
    class FailingProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None if self._running else -9

        def terminate(self):
            self.terminate_calls += 1
            raise RuntimeError("terminate failed")

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("tshark", timeout)

        def kill(self):
            self.kill_calls += 1
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    def test_cleanup_failure_and_timeout_escalates_to_kill(self):
        import subprocess

        process = self.FailingProcess()
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertEqual(process.kill_calls, 1)


class TrafficCleanupIdempotencyPhase3HTests(unittest.TestCase):
    class SuccessfulProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None if self._running else 0

        def terminate(self):
            self.terminate_calls += 1
            self._running = False

        def wait(self, timeout=None):
            if self._running:
                raise subprocess.TimeoutExpired("tshark", timeout)
            return 0

        def kill(self):
            self.kill_calls += 1
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    class UnkillableProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None

        def terminate(self):
            self.terminate_calls += 1
            raise RuntimeError("terminate failed")

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("tshark", timeout)

        def kill(self):
            self.kill_calls += 1
            raise RuntimeError("kill failed")

        def communicate(self, timeout=None):
            raise RuntimeError("communicate failed")

    def test_cleanup_called_twice_is_idempotent(self):
        process = self.SuccessfulProcess()
        _cleanup_process(process)
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertEqual(process.kill_calls, 0)
        self.assertTrue(getattr(process, "_webrecon_cleaned", False))

    def test_cleanup_after_terminate_and_kill_failure_does_not_claim_success(self):
        process = self.UnkillableProcess()
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertEqual(process.kill_calls, 1)
        self.assertFalse(getattr(process, "_webrecon_cleaned", False))

    def test_cleanup_after_timeout_escalates_to_kill(self):
        process = TrafficCleanupPhase3FTests.FailingProcess()
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertEqual(process.kill_calls, 1)
        self.assertTrue(process._running is False)

    def test_cleanup_after_revocation_clears_process_reference(self):
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision(
            "traffic",
            (8000, 8443),
        )
        process = TrafficCleanupPhase3FTests.FailingProcess()

        with patch(
            "modules.traffic.subprocess.Popen",
            return_value=process,
        ), patch(
            "modules.traffic._send_http_request",
            side_effect=ExecutionAuthorizationError("revoked"),
        ), patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ):
            result = capture_traffic(
                capability,
                active_policy,
                duration=1,
            )

        self.assertFalse(result["success"])
        self.assertTrue(getattr(process, "_webrecon_cleaned", False))


class TrafficCleanupRetryPhase3HTests(unittest.TestCase):
    class PollRaisesProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            raise RuntimeError("poll failed")

        def terminate(self):
            self.terminate_calls += 1
            self._running = False

        def wait(self, timeout=None):
            if self._running:
                raise subprocess.TimeoutExpired("tshark", timeout)
            return 0

        def kill(self):
            self.kill_calls += 1
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    class WaitRaisesProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None if self._running else -9

        def terminate(self):
            self.terminate_calls += 1

        def wait(self, timeout=None):
            raise RuntimeError("wait failed")

        def kill(self):
            self.kill_calls += 1
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    def test_cleanup_retry_after_failure(self):
        process = TrafficCleanupIdempotencyPhase3HTests.UnkillableProcess()
        _cleanup_process(process)
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 2)
        self.assertEqual(process.kill_calls, 2)
        self.assertFalse(getattr(process, "_webrecon_cleaned", False))

    def test_cleanup_exception_during_polling_still_attempts_termination(self):
        process = self.PollRaisesProcess()
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertFalse(getattr(process, "_webrecon_cleaned", False))

    def test_cleanup_exception_during_waiting_escalates_to_kill(self):
        process = self.WaitRaisesProcess()
        _cleanup_process(process)
        self.assertEqual(process.terminate_calls, 1)
        self.assertEqual(process.kill_calls, 1)
        self.assertTrue(getattr(process, "_webrecon_cleaned", False))

    def test_duplicate_cleanup_across_supervision_and_finally(self):
        from tests.test_execution import authorized_decision
        from modules.traffic import capture_traffic

        capability, active_policy = authorized_decision(
            "traffic",
            (8000, 8443),
        )
        process = TrafficCleanupIdempotencyPhase3HTests.UnkillableProcess()

        with patch(
            "modules.traffic.subprocess.Popen",
            return_value=process,
        ), patch(
            "modules.traffic._send_http_request",
            side_effect=ExecutionAuthorizationError("revoked"),
        ), patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ):
            result = capture_traffic(
                capability,
                active_policy,
                duration=1,
            )

        self.assertFalse(result["success"])
        self.assertEqual(process.terminate_calls, 2)
        self.assertEqual(process.kill_calls, 2)


class TrafficCleanupRetryPolishPhase3HTests(unittest.TestCase):
    class RetryableProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None if self._running else 0

        def terminate(self):
            self.terminate_calls += 1
            if self.terminate_calls == 1:
                raise RuntimeError("terminate failed initially")
            self._running = False

        def wait(self, timeout=None):
            if self._running:
                raise subprocess.TimeoutExpired("tshark", timeout)
            return 0

        def kill(self):
            self.kill_calls += 1
            if self.kill_calls == 1:
                raise RuntimeError("kill failed initially")
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    class ExitsBetweenRevocationAndCleanupProcess:
        def __init__(self):
            self._running = True
            self.terminate_calls = 0
            self.kill_calls = 0

        def poll(self):
            return None if self._running else 0

        def terminate(self):
            self.terminate_calls += 1
            self._running = False

        def wait(self, timeout=None):
            if self._running:
                raise subprocess.TimeoutExpired("tshark", timeout)
            return 0

        def kill(self):
            self.kill_calls += 1
            self._running = False

        def communicate(self, timeout=None):
            return ("", "")

    def test_cleanup_retry_after_initial_failure_succeeds(self):
        process = self.RetryableProcess()
        first = _cleanup_process(process)
        second = _cleanup_process(process)

        self.assertFalse(first)
        self.assertTrue(second)
        self.assertEqual(process.terminate_calls, 2)
        self.assertEqual(process.kill_calls, 1)
        self.assertTrue(getattr(process, "_webrecon_cleaned", False))

    def test_process_exits_between_revocation_and_cleanup(self):
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision(
            "traffic",
            (8000, 8443),
        )
        process = self.ExitsBetweenRevocationAndCleanupProcess()

        def revoke_and_exit(*args, **kwargs):
            process._running = False
            raise ExecutionAuthorizationError("revoked")

        with patch(
            "modules.traffic.subprocess.Popen",
            return_value=process,
        ), patch(
            "modules.traffic._send_http_request",
            side_effect=revoke_and_exit,
        ), patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ):
            result = capture_traffic(
                capability,
                active_policy,
                duration=1,
            )

        self.assertFalse(result["success"])
        self.assertEqual(process.terminate_calls, 0)
        self.assertEqual(process.kill_calls, 0)
        self.assertTrue(getattr(process, "_webrecon_cleaned", False))


class PolicyIntegrityPhase3GTests(unittest.TestCase):
    def test_more_permissive_caller_policy_is_rejected(self):
        authoritative = policy()
        manager = PolicyManager(authoritative)
        permissive = ScopePolicy(
            allowed_networks=authoritative.allowed_networks,
            allowed_ports=(1, 80, 443, 8000, 8443),
            allowed_modules=authoritative.allowed_modules,
        )

        decision = authorize_target(
            parse_target("10.0.0.5"),
            permissive,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager,
        )
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)
        self.assertIn("authoritative policy", decision.reason.lower())

    def test_different_restrictive_caller_policy_is_rejected(self):
        authoritative = policy()
        manager = PolicyManager(authoritative)
        restrictive = ScopePolicy(
            allowed_networks=(ipaddress.ip_network("10.0.0.0/24"),),
            allowed_ports=(8000,),
            allowed_modules=frozenset({"traffic"}),
        )

        decision = authorize_target(
            parse_target("10.0.0.5"),
            restrictive,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager,
        )
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)

    def test_exact_authoritative_policy_is_accepted(self):
        authoritative = policy()
        manager = PolicyManager(authoritative)

        decision = authorize_target(
            parse_target("10.0.0.5"),
            authoritative,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager,
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(
            decision.capability.policy_fingerprint,
            policy_fingerprint(authoritative),
        )

    def test_manager_policy_change_during_authorization_fails_closed(self):
        authoritative = policy()
        manager = PolicyManager(authoritative)

        started = threading.Event()
        release = threading.Event()
        replaced = threading.Event()

        class BlockingResolver:
            def resolve(self, hostname):
                started.set()
                release.wait(timeout=5.0)
                return ("10.0.0.5",)

        def replace_policy():
            started.wait(timeout=5.0)
            manager.replace(
                ScopePolicy(
                    allowed_networks=authoritative.allowed_networks,
                    allowed_ports=(8000,),
                    allowed_modules=authoritative.allowed_modules,
                )
            )
            replaced.set()
            release.set()

        thread = threading.Thread(target=replace_policy)
        thread.start()

        decision = authorize_target(
            parse_target("lab.example.test"),
            authoritative,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            resolver=BlockingResolver(),
            policy_manager=manager,
        )

        thread.join(timeout=5.0)
        self.assertTrue(replaced.is_set())
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)

    def test_missing_authoritative_snapshot_fails_closed(self):
        manager = PolicyManager(None)
        manager.mark_unavailable("test")

        decision = authorize_target(
            parse_target("10.0.0.5"),
            policy(),
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager,
        )
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.capability)

    def test_stale_fingerprint_is_rejected_during_execution(self):
        authoritative = policy()
        manager = PolicyManager(authoritative)

        decision = authorize_target(
            parse_target("10.0.0.5"),
            authoritative,
            authorized=True,
            requested_ports=(8000,),
            requested_modules=("traffic",),
            policy_manager=manager,
        )
        self.assertTrue(decision.allowed)

        changed_policy = ScopePolicy(
            allowed_networks=authoritative.allowed_networks,
            allowed_ports=(8000,),
            allowed_modules=authoritative.allowed_modules,
        )

        with patch(
            "core.execution.get_policy_manager",
            return_value=manager,
        ), patch(
            "core.execution.policy_fingerprint",
            return_value="stale-fingerprint",
        ):
            with self.assertRaises(ExecutionAuthorizationError):
                pinned_execution_targets(
                    decision.capability,
                    changed_policy,
                    module="traffic",
                    ports=(8000,),
                )


class SubprocessSecurityPhase3KTests(unittest.TestCase):
    def test_resolve_executable_rejects_missing_and_invalid_names(self):
        from core.subprocess_utils import resolve_executable

        self.assertIsNone(resolve_executable(""))
        self.assertIsNone(resolve_executable("../nmap"))
        self.assertIsNone(resolve_executable("nmap/evil"))

    def test_controlled_environment_does_not_inherit_attacker_path(self):
        import os

        from core.subprocess_utils import build_subprocess_environment

        os.environ["WEBRECON_ATTACKER_PATH_TEST"] = "/attacker"
        try:
            environment = build_subprocess_environment()
        finally:
            os.environ.pop("WEBRECON_ATTACKER_PATH_TEST", None)

        self.assertNotIn("WEBRECON_ATTACKER_PATH_TEST", environment)
        self.assertNotIn("/attacker", environment.get("PATH", ""))

    def test_scanner_uses_resolved_executable(self):
        from modules.scanner import scan_target
        from tests.test_execution import authorized_decision

        decision, active_policy = authorized_decision("scan", (5000, 8000, 8443))

        with patch("modules.scanner.resolve_executable", return_value="/trusted/nmap"), patch(
            "modules.scanner.run_authorized_subprocess",
            return_value=subprocess.CompletedProcess([], 0, empty_nmap_xml(), ""),
        ) as runner:
            result = scan_target(decision, active_policy)

        self.assertTrue(result["success"])
        self.assertEqual(runner.call_args.kwargs["args"][0], "/trusted/nmap")

    def test_scanner_fails_safely_when_executable_missing(self):
        from modules.scanner import scan_target
        from tests.test_execution import authorized_decision

        decision, active_policy = authorized_decision("scan", (5000, 8000, 8443))

        with patch("modules.scanner.resolve_executable", return_value=None), patch(
            "modules.scanner.run_authorized_subprocess",
        ) as runner:
            result = scan_target(decision, active_policy)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "Nmap is not installed.")
        runner.assert_not_called()

    def test_tls_uses_resolved_executable(self):
        from modules.tls_analyzer import analyze_tls
        from tests.test_execution import authorized_decision

        decision, active_policy = authorized_decision("tls", (8443,))

        with patch("modules.tls_analyzer.resolve_executable", return_value="/trusted/openssl"), patch(
            "modules.tls_analyzer.run_authorized_subprocess",
            return_value=subprocess.CompletedProcess([], 0, "Protocol version: TLSv1.3\n", ""),
        ) as runner:
            result = analyze_tls(decision, active_policy, port=8443)

        self.assertFalse(result["success"])
        runner.assert_called_once()
        self.assertEqual(runner.call_args.kwargs["args"][0], "/trusted/openssl")

    def test_traffic_uses_resolved_executable_and_isolated_session(self):
        from modules.traffic import capture_traffic
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision("traffic", (8000, 8443))

        class FakeProcess:
            def __init__(self):
                self.returncode = 0
                self._running = True

            def poll(self):
                return None if self._running else self.returncode

            def wait(self, timeout=None):
                self._running = False
                return self.returncode

            def terminate(self):
                self._running = False
                self.returncode = -15

            def kill(self):
                self._running = False
                self.returncode = -9

            def communicate(self, timeout=None):
                return ("", "")

        process = FakeProcess()

        with patch("modules.traffic.resolve_executable", return_value="/trusted/tshark"), patch(
            "modules.traffic.subprocess.Popen",
            return_value=process,
        ) as popen, patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ), patch(
            "modules.traffic._send_http_request",
        ):
            result = capture_traffic(capability, active_policy, duration=1)

        self.assertTrue(result["success"])
        self.assertEqual(popen.call_args.args[0][0], "/trusted/tshark")
        self.assertTrue(popen.call_args.kwargs.get("start_new_session", False))

    def test_traffic_fails_safely_when_tshark_missing(self):
        from modules.traffic import capture_traffic
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision("traffic", (8000, 8443))

        with patch("modules.traffic.resolve_executable", return_value=None), patch(
            "modules.traffic.subprocess.Popen",
        ) as popen:
            result = capture_traffic(capability, active_policy, duration=1)

        self.assertFalse(result["success"])
        self.assertEqual(result["error"], "TShark is not installed.")
        popen.assert_not_called()

    def test_run_authorized_subprocess_rejects_oversized_output(self):
        from core.execution import run_authorized_subprocess
        from tests.test_execution import authorized_decision

        decision, active_policy = authorized_decision("scan", (5000, 8000, 8443))

        class FakeProcess:
            def __init__(self):
                self.returncode = 0
                self.pid = 123

            def poll(self):
                return self.returncode

            def communicate(self, input=None, timeout=None):
                return ("x" * 1_000_001, "")

            def terminate(self):
                self.returncode = -15

            def kill(self):
                self.returncode = -9

            def wait(self, timeout=None):
                return self.returncode

        with patch("core.execution.subprocess.Popen", return_value=FakeProcess()):
            with self.assertRaises(ExecutionAuthorizationError):
                run_authorized_subprocess(
                    decision,
                    active_policy,
                    module="scan",
                    ports=(5000, 8000, 8443),
                    args=["/bin/true"],
                    timeout=1,
                    allow_cidr=True,
                )

    def test_traffic_rejects_oversized_capture_output(self):
        from modules.traffic import capture_traffic
        from tests.test_execution import authorized_decision

        capability, active_policy = authorized_decision("traffic", (8000, 8443))

        class FakeProcess:
            def __init__(self):
                self.returncode = 0
                self._running = True

            def poll(self):
                return None if self._running else self.returncode

            def wait(self, timeout=None):
                self._running = False
                return self.returncode

            def terminate(self):
                self._running = False
                self.returncode = -15

            def kill(self):
                self._running = False
                self.returncode = -9

            def communicate(self, timeout=None):
                return ("x" * 1_000_001, "")

        process = FakeProcess()

        with patch("modules.traffic.subprocess.Popen", return_value=process), patch(
            "modules.traffic._wait_with_authorization",
            return_value=None,
        ), patch(
            "modules.traffic._send_http_request",
        ):
            result = capture_traffic(capability, active_policy, duration=1)

        self.assertFalse(result["success"])
        self.assertIn("output exceeded", result["error"])


if __name__ == "__main__":
    unittest.main()
if __name__ == "__main__":
    unittest.main()
