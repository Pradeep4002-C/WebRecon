import socket
import unittest
from unittest.mock import patch

from core.targets import (
    TargetValidationError,
    parse_ports,
    parse_target,
    resolve_target,
)


class TargetParsingTests(unittest.TestCase):
    def test_parse_ipv4(self):
        spec = parse_target("127.0.0.1")
        self.assertEqual(spec.kind, "ipv4")
        self.assertEqual(spec.normalized, "127.0.0.1")
        self.assertEqual(spec.host_count, 1)
        self.assertEqual(spec.resolved_ips, ())

    def test_parse_ipv6(self):
        spec = parse_target("2001:db8::1")
        self.assertEqual(spec.kind, "ipv6")
        self.assertEqual(spec.normalized, "2001:db8::1")

    def test_parse_cidr(self):
        spec = parse_target("10.0.0.0/24")
        self.assertEqual(spec.kind, "cidr")
        self.assertEqual(spec.normalized, "10.0.0.0/24")
        self.assertEqual(spec.host_count, 256)
        self.assertIsNotNone(spec.network)

    def test_parse_hostname(self):
        spec = parse_target("LOCALHOST.")
        self.assertEqual(spec.kind, "hostname")
        self.assertEqual(spec.normalized, "localhost")

    def test_parse_hostname_with_dot(self):
        spec = parse_target("lab.example.test")
        self.assertEqual(spec.kind, "hostname")
        self.assertEqual(spec.normalized, "lab.example.test")

    def test_reject_empty_target(self):
        with self.assertRaises(TargetValidationError):
            parse_target("   ")

    def test_reject_url(self):
        with self.assertRaises(TargetValidationError):
            parse_target("https://127.0.0.1")

    def test_reject_invalid_ip(self):
        with self.assertRaises(TargetValidationError):
            parse_target("999.999.999.999")

    def test_reject_invalid_cidr(self):
        with self.assertRaises(TargetValidationError):
            parse_target("10.0.0.0/99")

    def test_reject_invalid_hostname(self):
        for value in ("bad_host", "-bad.example", "bad-.example", "a..b"):
            with self.subTest(value=value):
                with self.assertRaises(TargetValidationError):
                    parse_target(value)

    def test_parse_ports(self):
        self.assertEqual(
            parse_ports("443,80,8000-8002,80"),
            (80, 443, 8000, 8001, 8002),
        )

    def test_reject_invalid_ports(self):
        for value in ("", "0", "65536", "100-90", "80-", "abc", "80,,443"):
            with self.subTest(value=value):
                with self.assertRaises(TargetValidationError):
                    parse_ports(value)

    def test_reject_too_many_ports(self):
        with self.assertRaises(TargetValidationError):
            parse_ports("1-1025")


class TargetResolutionTests(unittest.TestCase):
    def test_resolve_ip_needs_no_dns(self):
        spec = resolve_target(parse_target("127.0.0.1"))
        self.assertEqual(spec.resolved_ips, ("127.0.0.1",))

    def test_resolve_cidr_needs_no_dns(self):
        with patch("core.targets.socket.getaddrinfo") as resolver:
            spec = resolve_target(parse_target("10.0.0.0/24"))
            resolver.assert_not_called()

        self.assertEqual(spec.kind, "cidr")

    def test_resolve_hostname(self):
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]

        with patch("core.targets.socket.getaddrinfo", return_value=records):
            spec = resolve_target(parse_target("localhost"))

        self.assertEqual(spec.resolved_ips, ("127.0.0.1", "::1"))
        self.assertEqual(spec.host_count, 2)

    def test_resolve_hostname_failure(self):
        with patch(
            "core.targets.socket.getaddrinfo",
            side_effect=socket.gaierror("not found"),
        ):
            with self.assertRaises(TargetValidationError):
                resolve_target(parse_target("missing.example.test"))


if __name__ == "__main__":
    unittest.main()
