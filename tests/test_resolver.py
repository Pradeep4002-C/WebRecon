import socket
import subprocess
import threading
import unittest
from unittest.mock import patch

from core.resolver import ResolutionError, SystemResolver


def record(address):
    if ":" in address:
        return (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            6,
            "",
            (address, 0, 0, 0),
        )

    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))


class ResolverSuccessTests(unittest.TestCase):
    def test_resolves_and_deduplicates(self):
        calls = []

        def fake(host, port, *, type):
            calls.append(host)
            return [
                record("10.0.0.6"),
                record("10.0.0.5"),
                record("10.0.0.5"),
            ]

        resolver = SystemResolver(getaddrinfo=fake)
        self.assertEqual(
            resolver.resolve("lab.example.test"),
            ("10.0.0.5", "10.0.0.6"),
        )
        self.assertEqual(calls, ["lab.example.test"])
        self.assertEqual(resolver.active_resolutions, 0)

    def test_resolves_ipv6(self):
        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: [record("2001:db8::1")]
        )
        self.assertEqual(resolver.resolve("lab.example.test"), ("2001:db8::1",))

    def test_mapped_address_is_canonicalized(self):
        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: [record("::ffff:10.0.0.5")]
        )
        self.assertEqual(resolver.resolve("lab.example.test"), ("10.0.0.5",))

    def test_scope_identifier_is_stripped(self):
        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: [record("fe80::1%eth0")]
        )
        self.assertEqual(resolver.resolve("lab.example.test"), ("fe80::1",))

    def test_no_real_dns_or_subprocess(self):
        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: [record("10.0.0.5")]
        )

        with patch(
            "core.resolver.socket.getaddrinfo",
            side_effect=AssertionError("real DNS must not be used"),
        ), patch("subprocess.run") as runner:
            self.assertEqual(
                resolver.resolve("lab.example.test"),
                ("10.0.0.5",),
            )

        runner.assert_not_called()


class ResolverFailureTests(unittest.TestCase):
    def test_empty_result(self):
        resolver = SystemResolver(getaddrinfo=lambda *args, **kwargs: [])
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_malformed_records(self):
        records = [
            None,
            (),
            (1, 2, 3, 4),
            (1, 2, 3, 4, ("not-an-ip", 0)),
        ]
        resolver = SystemResolver(getaddrinfo=lambda *args, **kwargs: records)
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_gaierror(self):
        def fake(*args, **kwargs):
            raise socket.gaierror("not found")

        resolver = SystemResolver(getaddrinfo=fake)
        with self.assertRaises(ResolutionError) as context:
            resolver.resolve("lab.example.test")

        self.assertIn("Could not resolve", str(context.exception))

    def test_oserror(self):
        def fake(*args, **kwargs):
            raise OSError("resolver failed")

        resolver = SystemResolver(getaddrinfo=fake)
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_unicode_error(self):
        def fake(*args, **kwargs):
            raise UnicodeError("bad encoding")

        resolver = SystemResolver(getaddrinfo=fake)
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_unexpected_error_is_wrapped(self):
        def fake(*args, **kwargs):
            raise RuntimeError("unexpected")

        resolver = SystemResolver(getaddrinfo=fake)
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_iterator_failure_fails_closed(self):
        def broken_records():
            yield record("10.0.0.5")
            raise RuntimeError("broken iterator")

        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: broken_records()
        )
        with self.assertRaises(ResolutionError):
            resolver.resolve("lab.example.test")

    def test_too_many_addresses(self):
        resolver = SystemResolver(
            max_addresses=1,
            getaddrinfo=lambda *args, **kwargs: [
                record("10.0.0.5"),
                record("10.0.0.6"),
            ],
        )
        with self.assertRaises(ResolutionError) as context:
            resolver.resolve("lab.example.test")

        self.assertIn("too many", str(context.exception))
        self.assertEqual(resolver.active_resolutions, 0)

    def test_invalid_hostname_never_starts_worker(self):
        calls = []

        def fake(host, port, *, type):
            calls.append(host)
            return [record("10.0.0.5")]

        resolver = SystemResolver(getaddrinfo=fake)

        for value in ("", " ", "a" * 254, "münich.example", "bad%host", None):
            with self.subTest(value=value):
                with self.assertRaises(ResolutionError):
                    resolver.resolve(value)

        self.assertEqual(calls, [])

    def test_closed_resolver_rejects_new_work(self):
        resolver = SystemResolver(
            getaddrinfo=lambda *args, **kwargs: [record("10.0.0.5")]
        )
        resolver.close()

        with self.assertRaises(ResolutionError) as context:
            resolver.resolve("lab.example.test")

        self.assertIn("closed", str(context.exception))

    def test_constructor_bounds(self):
        for kwargs in (
            {"timeout_seconds": 0.09},
            {"timeout_seconds": 10.1},
            {"timeout_seconds": "2"},
            {"max_addresses": 0},
            {"max_addresses": 257},
            {"max_workers": 0},
            {"max_workers": 33},
            {"max_workers": True},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises((TypeError, ValueError)):
                    SystemResolver(**kwargs)


class ResolverTimeoutTests(unittest.TestCase):
    def test_timeout_fails_closed(self):
        started = threading.Event()
        release = threading.Event()

        def fake(host, port, *, type):
            started.set()
            release.wait(2.0)
            return [record("10.0.0.5")]

        resolver = SystemResolver(
            timeout_seconds=0.1,
            max_workers=1,
            getaddrinfo=fake,
        )

        try:
            with self.assertRaises(ResolutionError) as context:
                resolver.resolve("lab.example.test")

            self.assertIn("timed out", str(context.exception))
            self.assertTrue(started.is_set())
            self.assertEqual(resolver.active_resolutions, 1)
        finally:
            release.set()

        self.assertTrue(resolver.wait_for_idle(2.0))
        self.assertEqual(resolver.active_resolutions, 0)

    def test_repeated_timeouts_exhaust_workers_and_fail_closed(self):
        release = threading.Event()
        calls = []

        def fake(host, port, *, type):
            calls.append(host)
            release.wait(2.0)
            return [record("10.0.0.5")]

        resolver = SystemResolver(
            timeout_seconds=0.1,
            max_workers=2,
            getaddrinfo=fake,
        )

        try:
            for _ in range(2):
                with self.assertRaises(ResolutionError) as context:
                    resolver.resolve("lab.example.test")
                self.assertIn("timed out", str(context.exception))

            self.assertEqual(resolver.active_resolutions, 2)
            self.assertEqual(len(calls), 2)

            with self.assertRaises(ResolutionError) as context:
                resolver.resolve("lab.example.test")

            self.assertIn("busy", str(context.exception))
            self.assertEqual(len(calls), 2)
            self.assertEqual(resolver.active_resolutions, 2)
        finally:
            release.set()

        self.assertTrue(resolver.wait_for_idle(2.0))
        self.assertEqual(resolver.active_resolutions, 0)

        self.assertEqual(
            resolver.resolve("lab.example.test"),
            ("10.0.0.5",),
        )
        self.assertEqual(resolver.active_resolutions, 0)

    def test_worker_accumulation_is_bounded(self):
        release = threading.Event()
        calls = []

        def fake(host, port, *, type):
            calls.append(host)
            release.wait(2.0)
            return [record("10.0.0.5")]

        resolver = SystemResolver(
            timeout_seconds=0.1,
            max_workers=1,
            getaddrinfo=fake,
        )

        try:
            with self.assertRaises(ResolutionError):
                resolver.resolve("lab.example.test")

            for _ in range(9):
                with self.assertRaises(ResolutionError) as context:
                    resolver.resolve("lab.example.test")
                self.assertIn("busy", str(context.exception))

            self.assertEqual(len(calls), 1)
            self.assertEqual(resolver.active_resolutions, 1)
        finally:
            release.set()

        self.assertTrue(resolver.wait_for_idle(2.0))
        self.assertEqual(resolver.active_resolutions, 0)


if __name__ == "__main__":
    unittest.main()
