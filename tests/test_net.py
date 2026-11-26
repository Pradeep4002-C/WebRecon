import ipaddress
import unittest

from core.net import (
    NetworkPolicyError,
    address_in_scope,
    canonicalize_ip,
    is_blocked_address,
    is_ipv4_mapped_network,
    is_public_address,
    is_public_network,
    is_safe_private_address,
    is_safe_private_network,
    network_in_scope,
    network_overlaps_blocked,
    validate_network,
)


def addr(value):
    return ipaddress.ip_address(value)


def net(value):
    return ipaddress.ip_network(value)


class CanonicalizeTests(unittest.TestCase):
    def test_ipv4_and_ipv6(self):
        self.assertEqual(canonicalize_ip("10.0.0.5"), addr("10.0.0.5"))
        self.assertEqual(canonicalize_ip("2001:0db8::1"), addr("2001:db8::1"))

    def test_mapped_ipv6_becomes_ipv4(self):
        self.assertEqual(
            canonicalize_ip("::ffff:10.0.0.5"),
            addr("10.0.0.5"),
        )

    def test_invalid_values(self):
        for value in ("", "not-an-ip", "fe80::1%eth0"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    canonicalize_ip(value)

    def test_non_string_value(self):
        with self.assertRaises(TypeError):
            canonicalize_ip(123)


class MappedNetworkTests(unittest.TestCase):
    def test_mapped_network(self):
        self.assertTrue(
            is_ipv4_mapped_network(net("::ffff:10.0.0.0/104"))
        )

    def test_broader_or_ipv4_network_is_not_mapped(self):
        self.assertFalse(
            is_ipv4_mapped_network(net("::fffe:0:0/95"))
        )
        self.assertFalse(is_ipv4_mapped_network(net("10.0.0.0/8")))


class BlockedAddressTests(unittest.TestCase):
    def test_loopback_is_not_blocked(self):
        for value in ("127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"):
            with self.subTest(value=value):
                self.assertFalse(is_blocked_address(addr(value)))

    def test_blocked_addresses(self):
        for value in (
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:169.254.169.254",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_blocked_address(addr(value)))

    def test_ordinary_addresses_are_not_blocked(self):
        for value in ("8.8.8.8", "10.0.0.5", "192.0.2.1", "2001:db8::1"):
            with self.subTest(value=value):
                self.assertFalse(is_blocked_address(addr(value)))

    def test_scoped_address_fails_closed(self):
        scoped = addr("fe80::1%eth0")
        self.assertTrue(is_blocked_address(scoped))
        self.assertFalse(is_safe_private_address(scoped))
        self.assertFalse(is_public_address(scoped))
        self.assertFalse(
            address_in_scope(scoped, (net("fe80::/10"),), frozenset())
        )

    def test_wrong_type(self):
        with self.assertRaises(TypeError):
            is_blocked_address("10.0.0.5")


class BlockedNetworkOverlapTests(unittest.TestCase):
    def test_ordinary_networks_do_not_overlap(self):
        for value in (
            "10.0.0.0/8",
            "127.0.0.0/8",
            "::1/128",
            "192.0.2.0/24",
            "8.8.8.0/24",
            "2001:db8::/32",
        ):
            with self.subTest(value=value):
                self.assertFalse(network_overlaps_blocked(net(value)))

    def test_partial_overlap_is_rejected(self):
        for value in (
            "0.0.0.0/0",
            "0.0.0.0/1",
            "169.254.0.0/15",
            "224.0.0.0/3",
            "::/0",
            "::/1",
            "fe80::/9",
            "ff00::/9",
        ):
            with self.subTest(value=value):
                self.assertTrue(network_overlaps_blocked(net(value)))

    def test_loopback_network_is_not_blocked(self):
        self.assertFalse(network_overlaps_blocked(net("127.0.0.0/8")))
        self.assertFalse(network_overlaps_blocked(net("::1/128")))

    def test_wrong_type(self):
        with self.assertRaises(TypeError):
            network_overlaps_blocked("10.0.0.0/8")


class SafePrivateTests(unittest.TestCase):
    def test_safe_private_addresses(self):
        for value in (
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "fc00::1",
            "fd00::1",
            "::ffff:10.0.0.5",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_safe_private_address(addr(value)))

    def test_non_private_addresses(self):
        for value in (
            "8.8.8.8",
            "172.32.0.1",
            "192.0.2.1",
            "100.64.0.1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_safe_private_address(addr(value)))

    def test_safe_private_networks(self):
        for value in (
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.0/24",
            "172.16.0.0/16",
            "192.168.0.0/24",
            "fc00::/7",
            "fd00::/8",
        ):
            with self.subTest(value=value):
                self.assertTrue(is_safe_private_network(net(value)))

    def test_non_private_networks(self):
        for value in (
            "0.0.0.0/0",
            "10.0.0.0/7",
            "192.0.2.0/24",
            "100.64.0.0/10",
            "2001:db8::/32",
            "fc00::/6",
            "::ffff:10.0.0.0/104",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_safe_private_network(net(value)))


class PublicClassificationTests(unittest.TestCase):
    def test_public_addresses(self):
        for value in ("8.8.8.8", "::ffff:8.8.8.8"):
            with self.subTest(value=value):
                self.assertTrue(is_public_address(addr(value)))

    def test_non_public_addresses(self):
        for value in (
            "10.0.0.5",
            "192.0.2.1",
            "100.64.0.1",
            "2001:db8::1",
            "0.0.0.0",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_public_address(addr(value)))

    def test_public_networks(self):
        for value in ("8.8.8.0/24", "0.0.0.0/0"):
            with self.subTest(value=value):
                self.assertTrue(is_public_network(net(value)))

    def test_non_public_networks(self):
        for value in (
            "10.0.0.0/8",
            "192.0.2.0/24",
            "100.64.0.0/10",
            "2001:db8::/32",
        ):
            with self.subTest(value=value):
                self.assertFalse(is_public_network(net(value)))


class NetworkValidationTests(unittest.TestCase):
    def test_private_networks_are_valid(self):
        for value in (
            "127.0.0.0/8",
            "::1/128",
            "10.0.0.0/24",
            "172.16.0.0/16",
            "192.168.0.0/24",
            "fc00::/7",
        ):
            with self.subTest(value=value):
                validate_network(net(value), require_private=True)

    def test_any_blocked_overlap_is_rejected(self):
        for value in (
            "0.0.0.0/0",
            "0.0.0.0/1",
            "169.254.0.0/15",
            "224.0.0.0/3",
            "::/0",
            "fe80::/9",
            "ff00::/9",
        ):
            with self.subTest(value=value):
                with self.assertRaises(NetworkPolicyError):
                    validate_network(net(value))

    def test_public_network_can_be_valid_without_private_requirement(self):
        validate_network(net("8.8.8.0/24"))
        with self.assertRaises(NetworkPolicyError):
            validate_network(net("8.8.8.0/24"), require_private=True)

    def test_mapped_network_is_rejected(self):
        with self.assertRaises(NetworkPolicyError):
            validate_network(net("::ffff:10.0.0.0/104"))

    def test_wrong_types(self):
        with self.assertRaises(TypeError):
            validate_network("10.0.0.0/8")

        with self.assertRaises(TypeError):
            validate_network(net("10.0.0.0/8"), require_private=1)


class ScopeHelperTests(unittest.TestCase):
    def test_address_in_scope_by_network_and_exact_host(self):
        networks = (net("10.0.0.0/8"), net("fc00::/7"))
        hosts = frozenset({"192.168.1.5"})

        self.assertTrue(address_in_scope(addr("10.0.0.1"), networks, hosts))
        self.assertTrue(address_in_scope(addr("192.168.1.5"), networks, hosts))
        self.assertTrue(address_in_scope(addr("fc00::1"), networks, hosts))
        self.assertTrue(
            address_in_scope(addr("::ffff:10.0.0.1"), networks, hosts)
        )
        self.assertFalse(address_in_scope(addr("192.168.1.6"), networks, hosts))
        self.assertFalse(address_in_scope(addr("8.8.8.8"), networks, hosts))

    def test_network_in_scope(self):
        networks = (net("10.0.0.0/8"), net("fc00::/7"))

        self.assertTrue(network_in_scope(net("10.0.0.0/24"), networks))
        self.assertTrue(network_in_scope(net("fc00::/120"), networks))
        self.assertFalse(network_in_scope(net("10.0.0.0/7"), networks))
        self.assertFalse(network_in_scope(net("172.32.0.0/24"), networks))
        self.assertFalse(network_in_scope(net("2001:db8::/32"), networks))

    def test_wrong_types(self):
        with self.assertRaises(TypeError):
            address_in_scope("10.0.0.1", (), frozenset())

        with self.assertRaises(TypeError):
            network_in_scope("10.0.0.0/8", ())


if __name__ == "__main__":
    unittest.main()
