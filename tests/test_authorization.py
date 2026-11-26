import ipaddress
import os
import socket
import unittest
from unittest.mock import patch

from config import load_scope_policy
from core.authorization import authorize_target, pin_is_valid, policy_fingerprint
from core.policy_manager import get_policy_manager
from core.resolver import ResolutionError
from core.targets import parse_target
from models import AuthorizationSettings, ScopePolicy, TargetSpec


DEFAULT_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def make_policy(**overrides):
    values = {
        "allowed_networks": DEFAULT_NETWORKS,
        "allowed_hosts": frozenset(),
        "allowed_ports": (80, 443, 5000, 8000, 8443),
        "allowed_modules": frozenset({"scan", "http", "tls", "traffic"}),
        "allow_public_targets": False,
        "max_hosts": 256,
    }
    values.update(overrides)
    return ScopePolicy(**values)


def authorize(
    raw,
    policy=None,
    *,
    authorized=True,
    ports=(),
    modules=(),
    resolver=None,
    settings=None,
    clock=None,
    policy_manager=None,
):
    active_policy = policy or make_policy()
    if policy_manager is None:
        manager = get_policy_manager()
        manager.replace(active_policy)
        policy_manager = manager
    else:
        try:
            policy_manager.replace(active_policy)
        except Exception:
            pass

    options = {}
    if resolver is not None:
        options["resolver"] = resolver
    if settings is not None:
        options["settings"] = settings
    if clock is not None:
        options["clock"] = clock
    return authorize_target(
        parse_target(raw),
        active_policy,
        authorized=authorized,
        requested_ports=ports,
        requested_modules=modules,
        policy_manager=policy_manager,
        **options,
    )


class StaticResolver:
    def __init__(self, addresses=(), error=None):
        self.addresses = addresses
        self.error = error
        self.calls = []

    def resolve(self, hostname):
        self.calls.append(hostname)
        if self.error is not None:
            raise self.error
        return self.addresses


class AuthorizationTests(unittest.TestCase):
    def test_missing_authorization_is_denied(self):
        decision = authorize("127.0.0.1", authorized=False)
        self.assertFalse(decision.allowed)
        self.assertIn("Explicit authorization", decision.reason)

    def test_loopback_is_allowed(self):
        decision = authorize("127.0.0.1")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.effective_ips, ("127.0.0.1",))
        self.assertIsNotNone(decision.pinned)
        self.assertEqual(decision.pinned.addresses, ("127.0.0.1",))

    def test_private_ipv4_is_allowed(self):
        decision = authorize("10.0.0.5")
        self.assertTrue(decision.allowed)

    def test_mapped_ipv6_target_uses_ipv4_scope_and_pin(self):
        decision = authorize("::ffff:10.0.0.5")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.target.kind, "ipv4")
        self.assertEqual(decision.pinned.addresses, ("10.0.0.5",))

    def test_public_ipv4_is_denied(self):
        decision = authorize("8.8.8.8")
        self.assertFalse(decision.allowed)
        self.assertIn("Public targets", decision.reason)

    def test_link_local_is_denied(self):
        decision = authorize("169.254.169.254")
        self.assertFalse(decision.allowed)
        self.assertIn("blocked", decision.reason)

    def test_multicast_is_denied(self):
        decision = authorize("224.0.0.1")
        self.assertFalse(decision.allowed)

    def test_unspecified_is_denied(self):
        decision = authorize("0.0.0.0")
        self.assertFalse(decision.allowed)

    def test_entire_zero_network_is_blocked(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("0.0.0.0/0"),),
            allow_public_targets=True,
        )
        decision = authorize("0.0.0.1", policy)
        self.assertFalse(decision.allowed)
        self.assertIn("blocked", decision.reason)

    def test_cidr_is_allowed(self):
        decision = authorize("10.0.0.0/24")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.effective_ips, ())
        self.assertEqual(
            decision.pinned.network,
            ipaddress.ip_network("10.0.0.0/24"),
        )
        self.assertTrue(decision.warnings)

    def test_cidr_too_large_is_denied(self):
        decision = authorize("10.0.0.0/16")
        self.assertFalse(decision.allowed)
        self.assertIn("maximum", decision.reason)

    def test_cidr_outside_scope_is_denied(self):
        decision = authorize("172.32.0.0/24")
        self.assertFalse(decision.allowed)

    def test_public_cidr_is_denied(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("0.0.0.0/0"),)
        )
        decision = authorize("8.8.8.0/24", policy)
        self.assertFalse(decision.allowed)
        self.assertIn("Public targets", decision.reason)

    def test_blocked_cidr_is_denied_even_if_configured(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("169.254.0.0/16"),)
        )
        decision = authorize("169.254.0.0/24", policy)
        self.assertFalse(decision.allowed)
        self.assertIn("blocked", decision.reason)

    def test_private_hostname_is_allowed(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))
        ]

        with patch("core.targets.socket.getaddrinfo", return_value=records):
            decision = authorize("lab.example.test")

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.effective_ips, ("10.0.0.5",))

    def test_public_hostname_is_denied(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ]

        with patch("core.targets.socket.getaddrinfo", return_value=records):
            decision = authorize("example.test")

        self.assertFalse(decision.allowed)
        self.assertIn("public", decision.reason.lower())

    def test_mixed_hostname_is_denied(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0)),
        ]

        with patch("core.targets.socket.getaddrinfo", return_value=records):
            decision = authorize("mixed.example.test")

        self.assertFalse(decision.allowed)

    def test_hostname_outside_private_scope_is_denied(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("10.0.0.0/8"),)
        )
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.5", 0))
        ]

        with patch("core.targets.socket.getaddrinfo", return_value=records):
            decision = authorize("other.example.test", policy)

        self.assertFalse(decision.allowed)
        self.assertIn("outside", decision.reason)

    def test_unauthorized_hostname_is_not_resolved(self):
        with patch("core.targets.socket.getaddrinfo") as resolver:
            decision = authorize("example.test", authorized=False)
            resolver.assert_not_called()

        self.assertFalse(decision.allowed)

    def test_port_outside_scope_is_denied(self):
        decision = authorize("127.0.0.1", ports=(22,))
        self.assertFalse(decision.allowed)
        self.assertIn("Ports", decision.reason)

    def test_invalid_port_is_denied(self):
        decision = authorize("127.0.0.1", ports=(0,))
        self.assertFalse(decision.allowed)
        self.assertIn("between", decision.reason)

    def test_module_outside_scope_is_denied(self):
        decision = authorize("127.0.0.1", modules=("exploit",))
        self.assertFalse(decision.allowed)
        self.assertIn("Modules", decision.reason)

    def test_default_ports_and_modules_are_applied(self):
        decision = authorize("127.0.0.1")
        self.assertTrue(decision.allowed)
        self.assertEqual(
            decision.effective_ports,
            (80, 443, 5000, 8000, 8443),
        )
        self.assertEqual(
            decision.effective_modules,
            ("http", "scan", "tls", "traffic"),
        )

    def test_public_targets_can_be_enabled(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("0.0.0.0/0"),),
            allow_public_targets=True,
        )
        decision = authorize("8.8.8.8", policy)
        self.assertTrue(decision.allowed)

    def test_blocked_addresses_stay_denied_when_public_enabled(self):
        policy = make_policy(
            allowed_networks=(ipaddress.ip_network("0.0.0.0/0"),),
            allow_public_targets=True,
        )
        decision = authorize("169.254.169.254", policy)
        self.assertFalse(decision.allowed)

    def test_exact_allowed_host(self):
        policy = make_policy(
            allowed_networks=(),
            allowed_hosts=frozenset({"10.1.2.3"}),
        )
        self.assertTrue(authorize("10.1.2.3", policy).allowed)
        self.assertFalse(authorize("10.1.2.4", policy).allowed)


class AuthorizationResolverAndPinTests(unittest.TestCase):
    def test_injected_resolver_is_used_and_legacy_addresses_are_ignored(self):
        legacy_target = TargetSpec(
            raw="lab.example.test",
            kind="hostname",
            normalized="lab.example.test",
            resolved_ips=("8.8.8.8",),
            host_count=1,
        )
        resolver = StaticResolver(("10.0.0.5",))
        decision = authorize_target(
            legacy_target,
            make_policy(),
            authorized=True,
            resolver=resolver,
            clock=lambda: 100.0,
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(resolver.calls, ["lab.example.test"])
        self.assertEqual(decision.effective_ips, ("10.0.0.5",))
        self.assertEqual(decision.pinned.addresses, ("10.0.0.5",))
        self.assertEqual(decision.pinned.expires_at, 400.0)

    def test_resolution_error_fails_closed(self):
        resolver = StaticResolver(
            error=ResolutionError("Hostname resolution timed out.")
        )
        decision = authorize("lab.example.test", resolver=resolver)
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.pinned)
        self.assertIn("timed out", decision.reason)

    def test_injected_resolver_cannot_bypass_address_limit(self):
        resolver = StaticResolver(("10.0.0.5", "10.0.0.6"))
        decision = authorize(
            "lab.example.test",
            resolver=resolver,
            settings=AuthorizationSettings(max_resolved_addresses=1),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("too many", decision.reason)

    def test_default_resolver_receives_settings_limits(self):
        resolver = StaticResolver(("10.0.0.5",))
        settings = AuthorizationSettings(
            dns_timeout_seconds=0.5,
            max_resolved_addresses=3,
        )
        with patch(
            "core.authorization.SystemResolver", return_value=resolver
        ) as factory:
            decision = authorize("lab.example.test", settings=settings)

        self.assertTrue(decision.allowed)
        factory.assert_called_once_with(timeout_seconds=0.5, max_addresses=3)

    def test_production_authorization_does_not_use_legacy_target_resolver(self):
        resolver = StaticResolver(("10.0.0.5",))
        with patch("core.authorization.SystemResolver", return_value=resolver), patch(
            "core.targets.resolve_target",
            side_effect=AssertionError("legacy resolver must not be used"),
        ) as legacy_resolver:
            decision = authorize("lab.example.test")

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.pinned.addresses, ("10.0.0.5",))
        legacy_resolver.assert_not_called()

    def test_all_hostname_addresses_must_be_safe_and_in_scope(self):
        resolver = StaticResolver(("10.0.0.5", "169.254.1.1"))
        decision = authorize("lab.example.test", resolver=resolver)
        self.assertFalse(decision.allowed)
        self.assertIn("blocked", decision.reason)

    def test_hostname_pin_expires_and_fails_validation(self):
        policy = make_policy()
        decision = authorize(
            "lab.example.test",
            policy,
            resolver=StaticResolver(("10.0.0.5",)),
            settings=AuthorizationSettings(ttl_seconds=5),
            clock=lambda: 100.0,
        )
        self.assertTrue(pin_is_valid(decision.pinned, policy, now=104.9))
        self.assertFalse(pin_is_valid(decision.pinned, policy, now=105.0))

    def test_policy_fingerprint_is_deterministic_and_detects_changes(self):
        first = make_policy()
        equivalent = make_policy(allowed_networks=tuple(reversed(DEFAULT_NETWORKS)))
        changed = make_policy(allowed_ports=(80,))
        self.assertEqual(policy_fingerprint(first), policy_fingerprint(equivalent))
        self.assertNotEqual(policy_fingerprint(first), policy_fingerprint(changed))

        decision = authorize("10.0.0.5", first, clock=lambda: 100.0)
        self.assertTrue(pin_is_valid(decision.pinned, first, now=101.0))
        self.assertFalse(pin_is_valid(decision.pinned, changed, now=101.0))

    def test_invalid_requested_values_fail_closed(self):
        target = parse_target("127.0.0.1")
        policy = make_policy()
        for kwargs in (
            {"requested_ports": (True,)},
            {"requested_ports": "80"},
            {"requested_modules": (1,)},
            {"requested_modules": "scan"},
        ):
            with self.subTest(kwargs=kwargs):
                decision = authorize_target(target, policy, authorized=True, **kwargs)
                self.assertFalse(decision.allowed)


class ScopeConfigTests(unittest.TestCase):
    def test_default_policy(self):
        with patch.dict(os.environ, {}, clear=True):
            policy = load_scope_policy()

        self.assertFalse(policy.allow_public_targets)
        self.assertEqual(policy.max_hosts, 256)
        self.assertIn(5000, policy.allowed_ports)
        self.assertTrue(
            any(
                ipaddress.ip_network("127.0.0.0/8").subnet_of(network)
                for network in policy.allowed_networks
            )
        )

    def test_environment_overrides(self):
        environment = {
            "WEBRECON_ALLOWED_NETWORKS": "10.0.0.0/8",
            "WEBRECON_ALLOWED_PORTS": "443,8443",
            "WEBRECON_ALLOWED_MODULES": "scan,tls",
            "WEBRECON_ALLOWED_HOSTS": "10.1.2.3",
            "WEBRECON_MAX_TARGET_HOSTS": "32",
            "WEBRECON_ALLOW_PUBLIC_TARGETS": "true",
        }

        with patch.dict(os.environ, environment, clear=True):
            policy = load_scope_policy()

        self.assertEqual(len(policy.allowed_networks), 1)
        self.assertEqual(policy.allowed_ports, (443, 8443))
        self.assertEqual(policy.allowed_modules, frozenset({"scan", "tls"}))
        self.assertEqual(policy.allowed_hosts, frozenset({"10.1.2.3"}))
        self.assertEqual(policy.max_hosts, 32)
        self.assertTrue(policy.allow_public_targets)

    def test_invalid_public_flag(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOW_PUBLIC_TARGETS": "maybe"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()

    def test_invalid_network(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOWED_NETWORKS": "not-a-network"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()

    def test_network_with_host_bits_is_rejected(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOWED_NETWORKS": "192.168.1.5/24"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()

    def test_mapped_ipv6_network_is_rejected(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOWED_NETWORKS": "::ffff:10.0.0.0/104"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()

    def test_empty_network_entries_are_rejected(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOWED_NETWORKS": "10.0.0.0/8,"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()

    def test_unknown_module(self):
        with patch.dict(
            os.environ,
            {"WEBRECON_ALLOWED_MODULES": "scan,exploit"},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                load_scope_policy()


if __name__ == "__main__":
    unittest.main()
