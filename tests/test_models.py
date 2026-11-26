import ipaddress
import unittest
from dataclasses import FrozenInstanceError

from models import (
    _AUTHORIZATION_CAPABILITY_ISSUER,
    _register_authorization_capability,
    AuthorizationCapability,
    AuthorizationDecision,
    AuthorizationSettings,
    PinnedTarget,
    ScopePolicy,
    TargetSpec,
)


FINGERPRINT = "a" * 64


def ipv4_target(value="10.0.0.5"):
    return TargetSpec(raw=value, kind="ipv4", normalized=value)


def hostname_target(value="lab.example.test"):
    return TargetSpec(raw=value, kind="hostname", normalized=value)


def cidr_target(value="10.0.0.0/24"):
    network = ipaddress.ip_network(value)
    return TargetSpec(
        raw=value,
        kind="cidr",
        normalized=str(network),
        host_count=network.num_addresses,
        network=network,
    )


def ip_pin(value="10.0.0.5"):
    target = ipv4_target(value)
    return PinnedTarget(
        requested=target,
        addresses=(value,),
        policy_fingerprint=FINGERPRINT,
        expires_at=1000.0,
    )


def capability(pin=None, modules=("scan",), ports=(80, 443)):
    pin = pin or ip_pin()
    value = AuthorizationCapability(
        pinned=pin,
        modules=modules,
        ports=ports,
        policy_fingerprint=pin.policy_fingerprint,
        expires_at=pin.expires_at,
        _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
    )
    _register_authorization_capability(value)
    return value


class TargetSpecTests(unittest.TestCase):
    def test_valid_targets(self):
        self.assertEqual(ipv4_target().host_count, 1)
        self.assertEqual(hostname_target().normalized, "lab.example.test")
        self.assertEqual(cidr_target().host_count, 256)

    def test_invalid_kind(self):
        with self.assertRaises(ValueError):
            TargetSpec(raw="x", kind="url", normalized="x")

    def test_cidr_requires_network(self):
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="10.0.0.0/24",
                kind="cidr",
                normalized="10.0.0.0/24",
                host_count=256,
            )

    def test_cidr_host_count_must_match(self):
        network = ipaddress.ip_network("10.0.0.0/24")
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="10.0.0.0/24",
                kind="cidr",
                normalized=str(network),
                host_count=255,
                network=network,
            )

    def test_non_cidr_cannot_carry_network(self):
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="10.0.0.5",
                kind="ipv4",
                normalized="10.0.0.5",
                network=ipaddress.ip_network("10.0.0.0/24"),
            )

    def test_ip_kind_must_match_version(self):
        with self.assertRaises(ValueError):
            TargetSpec(raw="10.0.0.5", kind="ipv6", normalized="10.0.0.5")

    def test_ip_resolved_addresses_must_match(self):
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="10.0.0.5",
                kind="ipv4",
                normalized="10.0.0.5",
                resolved_ips=("10.0.0.6",),
            )

    def test_hostname_must_be_lowercase(self):
        with self.assertRaises(ValueError):
            TargetSpec(raw="LAB", kind="hostname", normalized="LAB")

    def test_hostname_host_count_must_match_resolution(self):
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="lab.example.test",
                kind="hostname",
                normalized="lab.example.test",
                resolved_ips=("10.0.0.5", "10.0.0.6"),
                host_count=1,
            )

    def test_legacy_resolved_addresses_are_copied(self):
        addresses = ["10.0.0.5"]
        target = TargetSpec(
            raw="lab.example.test",
            kind="hostname",
            normalized="lab.example.test",
            resolved_ips=addresses,
            host_count=1,
        )
        addresses.append("10.0.0.6")
        self.assertEqual(target.resolved_ips, ("10.0.0.5",))

    def test_mapped_ipv6_target_is_normalized_to_ipv4(self):
        normalized = str(ipaddress.ip_address("::ffff:10.0.0.5"))
        target = TargetSpec(
            raw="::ffff:10.0.0.5",
            kind="ipv6",
            normalized=normalized,
        )
        self.assertEqual(target.kind, "ipv4")
        self.assertEqual(target.normalized, "10.0.0.5")

    def test_target_is_frozen(self):
        target = ipv4_target()
        with self.assertRaises(FrozenInstanceError):
            target.raw = "changed"

    def test_invalid_resolved_address(self):
        with self.assertRaises(ValueError):
            TargetSpec(
                raw="lab.example.test",
                kind="hostname",
                normalized="lab.example.test",
                resolved_ips=("not-an-ip",),
            )

    def test_resolved_addresses_reject_string_container(self):
        with self.assertRaises(TypeError):
            TargetSpec(
                raw="lab.example.test",
                kind="hostname",
                normalized="lab.example.test",
                resolved_ips="10.0.0.5",
            )


class ScopePolicyTests(unittest.TestCase):
    def test_collections_are_immutable_copies(self):
        networks = [ipaddress.ip_network("10.0.0.0/8")]
        hosts = ["10.1.2.3"]
        ports = [80]
        modules = {"scan"}

        policy = ScopePolicy(
            allowed_networks=networks,
            allowed_hosts=hosts,
            allowed_ports=ports,
            allowed_modules=modules,
        )

        networks.append(ipaddress.ip_network("0.0.0.0/0"))
        hosts.append("8.8.8.8")
        ports.append(22)
        modules.add("tls")

        self.assertEqual(
            policy.allowed_networks,
            (ipaddress.ip_network("10.0.0.0/8"),),
        )
        self.assertEqual(policy.allowed_hosts, frozenset({"10.1.2.3"}))
        self.assertEqual(policy.allowed_ports, (80,))
        self.assertEqual(policy.allowed_modules, frozenset({"scan"}))

    def test_networks_must_be_objects(self):
        with self.assertRaises(TypeError):
            ScopePolicy(allowed_networks="10.0.0.0/8")

    def test_networks_are_deduplicated(self):
        network = ipaddress.ip_network("10.0.0.0/8")
        policy = ScopePolicy(allowed_networks=(network, network))
        self.assertEqual(policy.allowed_networks, (network,))

    def test_mapped_ipv6_network_is_rejected(self):
        with self.assertRaises(ValueError):
            ScopePolicy(
                allowed_networks=(
                    ipaddress.ip_network("::ffff:10.0.0.0/104"),
                )
            )

    def test_hosts_are_canonicalized(self):
        policy = ScopePolicy(
            allowed_networks=(),
            allowed_hosts={"2001:0db8::1", "::ffff:10.0.0.5"},
        )
        self.assertEqual(
            policy.allowed_hosts,
            frozenset({"2001:db8::1", "10.0.0.5"}),
        )

    def test_hostnames_are_not_allowed_as_hosts(self):
        with self.assertRaises(ValueError):
            ScopePolicy(allowed_networks=(), allowed_hosts={"lab.example.test"})

    def test_cidr_strings_are_not_allowed_as_hosts(self):
        with self.assertRaises(ValueError):
            ScopePolicy(allowed_networks=(), allowed_hosts={"10.0.0.0/24"})

    def test_string_hosts_container_is_rejected(self):
        with self.assertRaises(TypeError):
            ScopePolicy(allowed_networks=(), allowed_hosts="10.0.0.5")

    def test_ports_are_sorted_and_deduplicated(self):
        policy = ScopePolicy(
            allowed_networks=(),
            allowed_ports=[443, 80, 443],
        )
        self.assertEqual(policy.allowed_ports, (80, 443))

    def test_invalid_ports(self):
        for value in ([0], [65536], ["80"], [80.5], "80"):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    ScopePolicy(allowed_networks=(), allowed_ports=value)

    def test_too_many_ports(self):
        with self.assertRaises(ValueError):
            ScopePolicy(
                allowed_networks=(),
                allowed_ports=tuple(range(1, 1026)),
            )

    def test_modules_are_normalized(self):
        policy = ScopePolicy(
            allowed_networks=(),
            allowed_modules={"SCAN", " tls "},
        )
        self.assertEqual(policy.allowed_modules, frozenset({"scan", "tls"}))

    def test_invalid_modules(self):
        for value in ("scan", ["scan", ""], ["bad module"], ["x" * 33]):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    ScopePolicy(allowed_networks=(), allowed_modules=value)

    def test_too_many_modules(self):
        with self.assertRaises(ValueError):
            ScopePolicy(
                allowed_networks=(),
                allowed_modules={f"module{i}" for i in range(65)},
            )

    def test_boolean_flags_are_strict(self):
        with self.assertRaises(TypeError):
            ScopePolicy(allowed_networks=(), allow_public_targets=1)

    def test_max_hosts_bounds(self):
        for value in (0, -1, 4097, True):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    ScopePolicy(allowed_networks=(), max_hosts=value)

        self.assertEqual(
            ScopePolicy(allowed_networks=(), max_hosts=4096).max_hosts,
            4096,
        )


class PinnedTargetTests(unittest.TestCase):
    def test_ip_pin(self):
        pin = ip_pin()
        self.assertEqual(pin.addresses, ("10.0.0.5",))
        self.assertFalse(pin.is_expired(999.0))
        self.assertTrue(pin.is_expired(1000.0))

    def test_hostname_pin_sorts_and_deduplicates(self):
        target = hostname_target()
        pin = PinnedTarget(
            requested=target,
            addresses=("10.0.0.6", "10.0.0.5", "10.0.0.5"),
            policy_fingerprint=FINGERPRINT,
            expires_at=1000.0,
        )
        self.assertEqual(pin.addresses, ("10.0.0.5", "10.0.0.6"))

    def test_pin_keeps_hostname_separate_from_connection_addresses(self):
        target = hostname_target()
        pin = PinnedTarget(
            requested=target,
            addresses=("10.0.0.5",),
            policy_fingerprint=FINGERPRINT,
            expires_at=1000.0,
        )
        self.assertEqual(pin.requested.normalized, "lab.example.test")
        self.assertEqual(pin.addresses, ("10.0.0.5",))
        self.assertNotIn(pin.requested.normalized, pin.addresses)

    def test_mapped_pin_address_is_canonicalized(self):
        target = hostname_target()
        pin = PinnedTarget(
            requested=target,
            addresses=("::ffff:10.0.0.5",),
            policy_fingerprint=FINGERPRINT,
            expires_at=1000.0,
        )
        self.assertEqual(pin.addresses, ("10.0.0.5",))

    def test_cidr_pin(self):
        target = cidr_target()
        pin = PinnedTarget(
            requested=target,
            network=target.network,
            policy_fingerprint=FINGERPRINT,
            expires_at=1000.0,
        )
        self.assertEqual(pin.network, target.network)
        self.assertEqual(pin.addresses, ())

    def test_ip_pin_must_match_requested_address(self):
        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=ipv4_target(),
                addresses=("10.0.0.6",),
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )

    def test_hostname_pin_requires_addresses(self):
        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=hostname_target(),
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )

    def test_cidr_pin_requires_matching_network(self):
        target = cidr_target()
        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=target,
                network=ipaddress.ip_network("10.0.1.0/24"),
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )

    def test_pin_requires_fingerprint_and_valid_expiry(self):
        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=ipv4_target(),
                addresses=("10.0.0.5",),
                expires_at=1000.0,
            )

        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=ipv4_target(),
                addresses=("10.0.0.5",),
                policy_fingerprint=FINGERPRINT,
                expires_at=0.0,
            )

    def test_invalid_ttl(self):
        for value in (0, -1, 3601, True):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    PinnedTarget(
                        requested=ipv4_target(),
                        addresses=("10.0.0.5",),
                        policy_fingerprint=FINGERPRINT,
                        ttl_seconds=value,
                        expires_at=1000.0,
                    )

    def test_addresses_reject_string_container(self):
        with self.assertRaises(TypeError):
            PinnedTarget(
                requested=hostname_target(),
                addresses="10.0.0.5",
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )

    def test_addresses_reject_hostnames(self):
        with self.assertRaises(ValueError):
            PinnedTarget(
                requested=hostname_target(),
                addresses=("lab.example.test",),
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )


class AuthorizationSettingsTests(unittest.TestCase):
    def test_defaults(self):
        settings = AuthorizationSettings()
        self.assertEqual(settings.dns_timeout_seconds, 2.0)
        self.assertEqual(settings.max_resolved_addresses, 16)
        self.assertEqual(settings.ttl_seconds, 300)

    def test_integer_timeout_is_converted(self):
        settings = AuthorizationSettings(dns_timeout_seconds=2)
        self.assertIsInstance(settings.dns_timeout_seconds, float)

    def test_timeout_bounds(self):
        for value in (0.09, 10.1, float("nan"), True, "2"):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    AuthorizationSettings(dns_timeout_seconds=value)

    def test_address_bounds(self):
        for value in (0, 257, True):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    AuthorizationSettings(max_resolved_addresses=value)

    def test_ttl_bounds(self):
        for value in (0, 3601, True):
            with self.subTest(value=value):
                with self.assertRaises((TypeError, ValueError)):
                    AuthorizationSettings(ttl_seconds=value)


class AuthorizationDecisionTests(unittest.TestCase):
    def test_denied_decision(self):
        decision = AuthorizationDecision(
            allowed=False,
            reason="Denied.",
            target=ipv4_target(),
        )
        self.assertFalse(decision.allowed)
        self.assertIsNone(decision.pinned)

    def test_allowed_decision_requires_pin(self):
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=True,
                reason="Allowed.",
                target=ipv4_target(),
                effective_ips=("10.0.0.5",),
            )

    def test_pinned_decision_fills_target_and_ips(self):
        pin = ip_pin()
        decision = AuthorizationDecision(
            allowed=True,
            reason="Allowed.",
            pinned=pin,
            capability=capability(pin),
        )
        self.assertEqual(decision.target, pin.requested)
        self.assertEqual(decision.effective_ips, pin.addresses)

    def test_pinned_decision_rejects_mismatched_ips(self):
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=True,
                reason="Allowed.",
                pinned=ip_pin(),
                capability=capability(),
                effective_ips=("10.0.0.6",),
            )

    def test_denied_decision_rejects_pin(self):
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=False,
                reason="Denied.",
                pinned=ip_pin(),
            )

    def test_denied_decision_rejects_effective_values(self):
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=False,
                reason="Denied.",
                effective_ports=(80,),
            )

    def test_decision_collections_are_coerced(self):
        decision = AuthorizationDecision(
            allowed=True,
            reason="Allowed.",
            pinned=ip_pin(),
            capability=capability(ports=(80, 443), modules=("scan",)),
            effective_ports=[443, 80],
            effective_modules=["scan", "scan"],
            warnings=["one"],
        )
        self.assertEqual(decision.effective_ports, (80, 443))
        self.assertEqual(decision.effective_modules, ("scan",))
        self.assertEqual(decision.warnings, ("one",))

    def test_capability_cannot_be_fabricated_without_issuer(self):
        with self.assertRaises(ValueError):
            AuthorizationCapability(
                pinned=ip_pin(),
                modules=("scan",),
                ports=(80,),
                policy_fingerprint=FINGERPRINT,
                expires_at=1000.0,
            )

    def test_unregistered_capability_cannot_be_attached_to_decision(self):
        fabricated = AuthorizationCapability(
            pinned=ip_pin(),
            modules=("scan",),
            ports=(80,),
            policy_fingerprint=FINGERPRINT,
            expires_at=1000.0,
            _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
        )
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=True,
                reason="Allowed.",
                pinned=fabricated.pinned,
                capability=fabricated,
            )

    def test_decision_rejects_effective_values_that_widen_capability(self):
        with self.assertRaises(ValueError):
            AuthorizationDecision(
                allowed=True,
                reason="Allowed.",
                pinned=ip_pin(),
                capability=capability(ports=(80,), modules=("scan",)),
                effective_ports=(80, 443),
            )

    def test_boolean_and_reason_are_strict(self):
        with self.assertRaises(TypeError):
            AuthorizationDecision(allowed=1, reason="Allowed.")

        with self.assertRaises(ValueError):
            AuthorizationDecision(allowed=True, reason="")


if __name__ == "__main__":
    unittest.main()
