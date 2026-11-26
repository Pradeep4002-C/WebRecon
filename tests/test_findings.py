"""Tests for modules.findings: the single findings engine.

The tests are grouped around the engine's central promise: only evidence
produces a finding with a severity; context becomes an observation; anything
that could not be evaluated is inconclusive or not run, and capabilities
WebRecon lacks are coverage gaps. None of the last three is ever shown as a
vulnerability or as "secure".
"""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

from modules.analysis import analyze
from modules.findings import (
    COVERAGE_GAPS,
    ENGINE_VERSION,
    SEVERITY_RANK,
    SEVERITY_SCALE,
    STATUS_DEFINITIONS,
    Finding,
    Observation,
    Outcome,
    compute_findings_id,
    evaluate,
)
from tests.fixtures import (
    AS_OF,
    NMAP_OUTPUT,
    RAW_CERTIFICATE,
    clone,
    real_scan,
    real_tls,
    real_traffic,
)


def run(scan="real", traffic="real", tls="real", http=None, as_of=AS_OF):
    """Evaluate fixture data; pass None to model a module that has not run."""

    scan = real_scan() if scan == "real" else scan
    traffic = real_traffic() if traffic == "real" else traffic
    tls = real_tls() if tls == "real" else tls

    return evaluate(analyze(scan, traffic, tls, as_of, http=http))


def check(evaluation, check_id):
    return next(c for c in evaluation["checks"] if c["id"] == check_id)


def finding(evaluation, finding_id):
    return next(
        (f for f in evaluation["findings"] if f["id"] == finding_id), None
    )


def observation(evaluation, observation_id):
    return next(
        (o for o in evaluation["observations"] if o["id"] == observation_id),
        None,
    )


def scan_with_address(address):
    result = real_scan()
    result["output"] = NMAP_OUTPUT.replace("127.0.0.1", address)

    return result


def tls_with(**certificate):
    result = real_tls()
    result["certificate"].update(certificate)

    return result


def tls_with_probe(version, protocol, supported=False, connected=True):
    result = real_tls()
    result["connection"]["connected"] = connected
    index = 0 if version == "TLS 1.2" else 1
    result["protocol_tests"][index] = {
        "version": version,
        "supported": supported,
        "protocol": protocol,
        "cipher": "None",
    }

    return result


def failed_tls_connection():
    result = real_tls()
    result["connection"].update(
        {"connected": False, "protocol": "Unknown", "cipher": "Unknown"}
    )
    for test in result["protocol_tests"]:
        test.update(
            {"supported": False, "protocol": "Not supported", "cipher": "None"}
        )

    return result


# ---------------------------------------------------------------------------
# The real-data baseline
# ---------------------------------------------------------------------------


class RealFixtureBaselineTests(unittest.TestCase):
    """Pins the exact result for the 19 Nov 2026 assessment data."""

    def setUp(self):
        self.evaluation = run()

    def test_exactly_one_finding_and_it_is_informational(self):
        findings = self.evaluation["findings"]

        self.assertEqual([f["id"] for f in findings], ["WR-NET-02"])
        self.assertEqual(findings[0]["severity"], "info")
        self.assertEqual(
            self.evaluation["summary"]["severity_counts"],
            {"high": 0, "medium": 0, "low": 0, "info": 1},
        )

    def test_the_lab_self_signed_certificate_is_not_a_finding(self):
        self.assertIsNone(finding(self.evaluation, "WR-TLS-01"))
        self.assertEqual(
            observation(self.evaluation, "WR-TLS-01")["category"],
            "trust_limitation",
        )

    def test_the_lab_http_servers_are_not_a_finding(self):
        self.assertIsNone(finding(self.evaluation, "WR-NET-01"))
        self.assertIsNotNone(observation(self.evaluation, "WR-NET-01"))

    def test_observations(self):
        self.assertEqual(
            [o["id"] for o in self.evaluation["observations"]],
            ["WR-TLS-01", "WR-NET-01", "WR-TRF-01"],
        )

    def test_check_outcomes(self):
        statuses = {c["id"]: c["status"] for c in self.evaluation["checks"]}

        self.assertEqual(
            statuses,
            {
                "WR-TLS-01": "observed",
                "WR-TLS-02": "passed",
                "WR-TLS-03": "passed",
                "WR-TLS-04": "passed",
                "WR-TLS-05": "passed",
                "WR-TLS-06": "passed",
                "WR-TLS-07": "passed",
                "WR-TLS-08": "passed",
                "WR-TLS-09": "passed",
                "WR-TLS-10": "inconclusive",
                "WR-NET-01": "observed",
                "WR-NET-02": "confirmed",
                "WR-TRF-01": "observed",
                "WR-HTTP-01": "not_run",
                "WR-HTTP-02": "not_run",
                "WR-HTTP-03": "not_run",
                "WR-HTTP-04": "not_run",
                "WR-HTTP-05": "not_run",
                "WR-HTTP-06": "not_run",
                "WR-HTTP-07": "not_run",
                "WR-HTTP-08": "not_run",
                "WR-HTTP-09": "not_run",
                "WR-HTTP-10": "not_run",
            },
        )

    def test_summary_counts(self):
        summary = self.evaluation["summary"]

        self.assertEqual(summary["finding_count"], 1)
        self.assertEqual(summary["observation_count"], 3)
        self.assertEqual(summary["implemented_check_count"], 23)
        self.assertEqual(summary["not_tested_count"], 9)
        self.assertEqual(
            summary["check_counts"],
            {
                "confirmed": 1,
                "observed": 3,
                "passed": 8,
                "inconclusive": 1,
                "not_run": 10,
            },
        )

    def test_the_port_that_serves_tls_is_not_called_cleartext(self):
        evidence = observation(self.evaluation, "WR-NET-01")["evidence"]
        labels = [item["label"] for item in evidence]

        self.assertEqual(labels, ["Port 5000/tcp", "Port 8000/tcp"])


# ---------------------------------------------------------------------------
# Refinement A: cleartext HTTP
# ---------------------------------------------------------------------------


class CleartextHttpScenarioTests(unittest.TestCase):
    def test_loopback_http_is_an_observation_with_no_severity(self):
        evaluation = run()
        item = observation(evaluation, "WR-NET-01")

        self.assertEqual(check(evaluation, "WR-NET-01")["status"], "observed")
        self.assertIsNone(finding(evaluation, "WR-NET-01"))
        self.assertNotIn("severity", item)
        self.assertIn("loopback", item["implication"])
        self.assertIn("no severity is assigned", item["implication"])

    def test_http_on_a_non_loopback_address_is_a_low_finding(self):
        evaluation = run(scan=scan_with_address("10.0.0.5"))
        item = finding(evaluation, "WR-NET-01")

        self.assertEqual(check(evaluation, "WR-NET-01")["status"], "confirmed")
        self.assertEqual(item["severity"], "low")
        self.assertIsNone(observation(evaluation, "WR-NET-01"))
        self.assertIn("5000/tcp", item["description"])
        self.assertIn("8000/tcp", item["description"])
        self.assertIn(
            "not a loopback address",
            [e["value"] for e in item["evidence"]][0],
        )

    def test_only_the_non_loopback_service_is_counted_when_mixed(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host is up (0.0001s latency).\n"
            "5000/tcp open  http     Werkzeug httpd 3.1.9\n"
            "Nmap scan report for 10.0.0.6\n"
            "Host is up (0.0004s latency).\n"
            "8000/tcp open  http     SimpleHTTPServer 0.6\n"
            "Nmap done: 2 IP addresses (2 hosts up) scanned in 1.00 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})
        item = finding(evaluation, "WR-NET-01")

        self.assertEqual(item["severity"], "low")
        self.assertIn("10.0.0.6 8000/tcp", item["description"])
        self.assertNotIn("127.0.0.1 5000/tcp", item["description"])

    def test_an_unknown_address_never_produces_a_severity(self):
        output = NMAP_OUTPUT.replace(
            "Nmap scan report for 127.0.0.1", "Nmap scan report for web01"
        )
        evaluation = run(scan={"success": True, "output": output})

        self.assertIsNone(finding(evaluation, "WR-NET-01"))
        item = observation(evaluation, "WR-NET-01")
        self.assertIn("could not be determined", item["implication"])
        self.assertIn("address unknown", item["evidence"][0]["value"])

    def test_http_alt_counts_as_cleartext_http(self):
        output = NMAP_OUTPUT.replace("8000/tcp open  http ", "8000/tcp open  http-alt ")
        evaluation = run(scan={"success": True, "output": output})

        self.assertEqual(
            len(observation(evaluation, "WR-NET-01")["evidence"]), 2
        )

    def test_tls_wrapped_http_is_not_cleartext(self):
        output = (
            "Nmap scan report for 10.0.0.5\n"
            "Host is up (0.0004s latency).\n"
            "8443/tcp open  ssl/http SimpleHTTPServer 0.6\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})

        self.assertEqual(check(evaluation, "WR-NET-01")["status"], "passed")

    def test_a_tentative_service_guess_is_inconclusive(self):
        output = (
            "Nmap scan report for 10.0.0.5\n"
            "Host is up (0.0004s latency).\n"
            "9000/tcp open  http?\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})
        outcome = check(evaluation, "WR-NET-01")

        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIn("tentative", outcome["detail"])
        self.assertIsNone(finding(evaluation, "WR-NET-01"))

    def test_no_http_service_is_passed(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host is up (0.0001s latency).\n"
            "22/tcp open  ssh  OpenSSH 9.6\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})
        outcome = check(evaluation, "WR-NET-01")

        self.assertEqual(outcome["status"], "passed")
        self.assertIn("No issue detected by this check", outcome["detail"])

    def test_the_traffic_observation_carries_no_severity(self):
        evaluation = run()
        item = observation(evaluation, "WR-TRF-01")

        self.assertNotIn("severity", item)
        self.assertIn("WebRecon", item["description"])
        self.assertIn("generated by WebRecon", item["implication"])


# ---------------------------------------------------------------------------
# Refinement B: TLS 1.3 / TLS 1.2
# ---------------------------------------------------------------------------


class TlsVersionScenarioTests(unittest.TestCase):
    def test_tls12_only_server_has_an_observation_not_a_finding(self):
        tls = tls_with_probe("TLS 1.3", "Not supported")
        evaluation = run(tls=tls)
        item = observation(evaluation, "WR-TLS-07")

        self.assertEqual(check(evaluation, "WR-TLS-07")["status"], "observed")
        self.assertEqual(item["category"], "observation")
        self.assertNotIn("severity", item)
        self.assertIsNone(finding(evaluation, "WR-TLS-07"))
        self.assertIn("not a vulnerability", item["implication"])
        self.assertEqual(evaluation["findings"][0]["id"], "WR-NET-02")
        self.assertEqual(len(evaluation["findings"]), 1)

    def test_tls13_only_server_is_a_valid_modern_setup(self):
        tls = tls_with_probe("TLS 1.2", "Not supported")
        evaluation = run(tls=tls)
        item = observation(evaluation, "WR-TLS-08")

        self.assertEqual(check(evaluation, "WR-TLS-08")["status"], "observed")
        self.assertIsNone(finding(evaluation, "WR-TLS-08"))
        self.assertIn("valid modern setup", item["implication"])

    def test_the_tls13_observation_names_the_versions_that_did_negotiate(self):
        evaluation = run(tls=tls_with_probe("TLS 1.3", "Not supported"))
        item = observation(evaluation, "WR-TLS-07")

        self.assertIn("TLS 1.2", item["description"])
        self.assertIn(
            "TLS 1.2",
            [e["value"] for e in item["evidence"] if e["label"]
             == "Versions that negotiated"][0],
        )

    def test_a_timeout_is_inconclusive_not_unsupported(self):
        evaluation = run(tls=tls_with_probe("TLS 1.3", "Timeout"))
        outcome = check(evaluation, "WR-TLS-07")

        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIn("timed out", outcome["detail"])
        self.assertIsNone(observation(evaluation, "WR-TLS-07"))
        self.assertIsNone(finding(evaluation, "WR-TLS-07"))

    def test_a_failed_handshake_makes_version_probes_inconclusive(self):
        evaluation = run(tls=failed_tls_connection())

        for check_id in ("WR-TLS-07", "WR-TLS-08"):
            with self.subTest(check_id):
                outcome = check(evaluation, check_id)

                self.assertEqual(outcome["status"], "inconclusive")
                self.assertIn("handshake failed", outcome["detail"])

    def test_a_failed_handshake_is_a_limitation_not_a_finding(self):
        evaluation = run(tls=failed_tls_connection())
        outcome = check(evaluation, "WR-TLS-09")

        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIn("not a confirmed vulnerability", outcome["detail"])
        self.assertEqual(
            [f["module"] for f in evaluation["findings"]], ["scan"]
        )

    def test_unauthorised_and_missing_tool_probes_are_inconclusive(self):
        cases = {
            "Not authorized": "not authorized",
            "OpenSSL is not installed.": "OpenSSL is not installed",
            "weird output": "not recognised",
        }

        for protocol, expected in cases.items():
            with self.subTest(protocol):
                evaluation = run(tls=tls_with_probe("TLS 1.3", protocol))
                outcome = check(evaluation, "WR-TLS-07")

                self.assertEqual(outcome["status"], "inconclusive")
                self.assertIn(expected, outcome["detail"])

    def test_both_versions_negotiating_is_passed(self):
        evaluation = run()

        self.assertEqual(check(evaluation, "WR-TLS-07")["status"], "passed")
        self.assertEqual(check(evaluation, "WR-TLS-08")["status"], "passed")

    def test_a_missing_probe_result_is_inconclusive(self):
        tls = real_tls()
        tls["protocol_tests"] = tls["protocol_tests"][:1]
        outcome = check(run(tls=tls), "WR-TLS-07")

        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIn("No TLS 1.3 test result", outcome["detail"])

    def test_deprecated_negotiated_protocol_is_a_medium_finding(self):
        for protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
            with self.subTest(protocol):
                tls = real_tls()
                tls["connection"]["protocol"] = protocol
                evaluation = run(tls=tls)

                self.assertEqual(
                    finding(evaluation, "WR-TLS-06")["severity"], "medium"
                )

    def test_modern_negotiated_protocols_pass_and_odd_ones_are_inconclusive(self):
        for protocol, status in (
            ("TLSv1.2", "passed"),
            ("TLSv1.3", "passed"),
            ("QUICv1", "inconclusive"),
        ):
            with self.subTest(protocol):
                tls = real_tls()
                tls["connection"]["protocol"] = protocol

                self.assertEqual(
                    check(run(tls=tls), "WR-TLS-06")["status"], status
                )


# ---------------------------------------------------------------------------
# Refinement C: self-signed certificates and trust
# ---------------------------------------------------------------------------


class SelfSignedScenarioTests(unittest.TestCase):
    def setUp(self):
        self.evaluation = run()
        self.item = observation(self.evaluation, "WR-TLS-01")

    def test_self_signed_is_a_trust_limitation_not_a_vulnerability(self):
        self.assertEqual(self.item["category"], "trust_limitation")
        self.assertNotIn("severity", self.item)
        self.assertIsNone(finding(self.evaluation, "WR-TLS-01"))
        self.assertEqual(
            check(self.evaluation, "WR-TLS-01")["status"], "observed"
        )
        self.assertIn("not a confirmed", self.item["implication"])

    def test_implications_are_explained(self):
        text = self.item["implication"]

        self.assertIn("Encryption of the connection is not affected", text)
        self.assertIn("third-party assurance", text)
        self.assertIn("explicitly trusted", text)
        self.assertIn("click through warnings", text)
        self.assertTrue(self.item["guidance"])

    def test_loopback_scoped_certificate_is_described_as_lab_use(self):
        self.assertIn("loopback identities", self.item["description"])
        self.assertIn("lab", self.item["description"])

    def test_certificate_naming_other_hosts_gets_different_context(self):
        tls = tls_with(subject_alt_name="DNS:localhost, DNS:app.example.com")
        item = observation(run(tls=tls), "WR-TLS-01")

        self.assertIn("beyond loopback", item["description"])
        self.assertNotIn("loopback identities", item["description"])

    def test_certificate_without_san_says_scope_is_unknown(self):
        tls = tls_with(subject_alt_name="Not found")
        item = observation(run(tls=tls), "WR-TLS-01")

        self.assertIn("could not be used", item["description"])

    def test_evidence_identifies_the_peer_leaf(self):
        values = {e["label"]: e["value"] for e in self.item["evidence"]}

        self.assertEqual(values["Subject"], "CN = localhost")
        self.assertEqual(values["Issuer"], "CN = localhost")
        self.assertIn("Leaf presented by 127.0.0.1", values["Source"])

    def test_a_certificate_with_a_different_issuer_passes_without_a_trust_claim(self):
        tls = tls_with(issuer="CN = Lab CA", self_signed=False)
        outcome = check(run(tls=tls), "WR-TLS-01")

        self.assertEqual(outcome["status"], "passed")
        self.assertIn("did not validate the chain", outcome["detail"])

    def test_unknown_self_signed_state_is_inconclusive(self):
        outcome = check(run(tls=tls_with(self_signed=None)), "WR-TLS-01")

        self.assertEqual(outcome["status"], "inconclusive")

    def test_self_signed_never_changes_the_severity_totals(self):
        counts = self.evaluation["summary"]["severity_counts"]

        self.assertEqual(sum(counts.values()), 1)


# ---------------------------------------------------------------------------
# Remaining TLS rules
# ---------------------------------------------------------------------------


class CaFlagTests(unittest.TestCase):
    def test_ca_true_is_a_medium_finding(self):
        evaluation = run(tls=tls_with(certificate_authority="TRUE"))
        item = finding(evaluation, "WR-TLS-02")

        self.assertEqual(item["severity"], "medium")
        self.assertEqual(check(evaluation, "WR-TLS-02")["status"], "confirmed")

    def test_ca_false_passes(self):
        self.assertEqual(
            check(run(), "WR-TLS-02")["status"], "passed"
        )

    def test_unknown_ca_flag_is_inconclusive(self):
        outcome = check(
            run(tls=tls_with(certificate_authority="Unknown")), "WR-TLS-02"
        )

        self.assertEqual(outcome["status"], "inconclusive")


class KeyStrengthTests(unittest.TestCase):
    def _status(self, bits, algorithm="rsaEncryption"):
        tls = real_tls()
        tls["certificate"]["public_key_bits"] = str(bits)
        tls["raw_certificate"] = RAW_CERTIFICATE.replace(
            "rsaEncryption", algorithm
        )
        evaluation = run(tls=tls)

        return check(evaluation, "WR-TLS-03")["status"], finding(
            evaluation, "WR-TLS-03"
        )

    def test_rsa_boundaries(self):
        self.assertEqual(self._status(2047)[0], "confirmed")
        self.assertEqual(self._status(2048)[0], "passed")
        self.assertEqual(self._status(4096)[0], "passed")
        self.assertEqual(self._status(1024)[1]["severity"], "high")

    def test_ec_boundaries(self):
        self.assertEqual(self._status(223, "id-ecPublicKey")[0], "confirmed")
        self.assertEqual(self._status(224, "id-ecPublicKey")[0], "passed")

    def test_a_256_bit_ec_key_is_not_a_weak_key(self):
        status, item = self._status(256, "id-ecPublicKey")

        self.assertEqual(status, "passed")
        self.assertIsNone(item)

    def test_the_rsa_threshold_is_not_applied_to_ec_keys(self):
        _, item = self._status(223, "id-ecPublicKey")

        self.assertIn("elliptic-curve", item["description"])
        self.assertIn("224 bits", item["description"])

    def test_fixed_strength_curves_pass(self):
        for algorithm in ("ED25519", "ED448"):
            with self.subTest(algorithm):
                self.assertEqual(self._status(256, algorithm)[0], "passed")

    def test_unknown_algorithm_is_inconclusive(self):
        self.assertEqual(self._status(2048, "dsaEncryption")[0], "inconclusive")

    def test_missing_algorithm_or_size_is_inconclusive(self):
        tls = real_tls()
        tls["raw_certificate"] = "no algorithm line"
        self.assertEqual(
            check(run(tls=tls), "WR-TLS-03")["status"], "inconclusive"
        )

        tls = tls_with(public_key_bits="Unknown")
        self.assertEqual(
            check(run(tls=tls), "WR-TLS-03")["status"], "inconclusive"
        )


class ValidityTests(unittest.TestCase):
    UNTIL = datetime(2027, 11, 19, 14, 53, 20, tzinfo=timezone.utc)
    FROM = datetime(2026, 11, 19, 14, 53, 20, tzinfo=timezone.utc)

    def _evaluate(self, moment):
        evaluation = run(as_of=moment)

        return check(evaluation, "WR-TLS-04"), finding(evaluation, "WR-TLS-04")

    def test_a_certificate_with_a_year_left_passes(self):
        outcome, item = self._evaluate(AS_OF)

        self.assertEqual(outcome["status"], "passed")
        self.assertIsNone(item)

    def test_expired_is_high(self):
        outcome, item = self._evaluate(self.UNTIL + timedelta(seconds=1))

        self.assertEqual(item["severity"], "high")
        self.assertEqual(item["title"], "Certificate has expired")

    def test_last_valid_instant_is_inside_the_validity_window(self):
        self.assertEqual(self._evaluate(self.UNTIL)[1]["severity"], "low")
        self.assertEqual(self._evaluate(self.UNTIL + timedelta(microseconds=1))[1]["severity"], "high")

    def test_not_yet_valid_is_medium(self):
        _, item = self._evaluate(self.FROM - timedelta(seconds=1))

        self.assertEqual(item["severity"], "medium")
        self.assertEqual(item["title"], "Certificate is not yet valid")

    def test_thirty_day_boundary(self):
        at_limit = self.UNTIL - timedelta(days=30)
        just_outside = at_limit - timedelta(seconds=1)

        self.assertEqual(self._evaluate(at_limit)[1]["severity"], "low")
        self.assertIsNone(self._evaluate(just_outside)[1])
        self.assertEqual(
            self._evaluate(just_outside)[0]["status"], "passed"
        )

    def test_one_day_before_expiry_is_low(self):
        _, item = self._evaluate(self.UNTIL - timedelta(days=1))

        self.assertEqual(item["severity"], "low")
        self.assertIn("1 day after", item["description"])
        self.assertNotIn("1 days", item["description"])

    def test_unparseable_dates_are_inconclusive(self):
        tls = tls_with(valid_until="next spring")
        evaluation = run(tls=tls)

        self.assertEqual(
            check(evaluation, "WR-TLS-04")["status"], "inconclusive"
        )
        self.assertIsNone(finding(evaluation, "WR-TLS-04"))

    def test_the_assessment_time_decides_the_result(self):
        _, early = self._evaluate(AS_OF)
        _, late = self._evaluate(self.UNTIL + timedelta(days=5))

        self.assertIsNone(early)
        self.assertIsNotNone(late)


class SignatureAlgorithmTests(unittest.TestCase):
    def _status(self, algorithm):
        evaluation = run(tls=tls_with(signature_algorithm=algorithm))

        return check(evaluation, "WR-TLS-05")["status"], finding(
            evaluation, "WR-TLS-05"
        )

    def test_weak_hashes_are_medium(self):
        for algorithm in (
            "sha1WithRSAEncryption", "md5WithRSAEncryption", "ecdsa-with-SHA1",
        ):
            with self.subTest(algorithm):
                status, item = self._status(algorithm)

                self.assertEqual(status, "confirmed")
                self.assertEqual(item["severity"], "medium")

    def test_strong_hashes_pass(self):
        for algorithm in (
            "sha256WithRSAEncryption", "sha384WithRSAEncryption",
            "ecdsa-with-SHA512", "ED25519",
        ):
            with self.subTest(algorithm):
                self.assertEqual(self._status(algorithm)[0], "passed")

    def test_sha256_is_not_mistaken_for_sha1(self):
        self.assertEqual(self._status("sha256WithRSAEncryption")[0], "passed")

    def test_unknown_or_unrecognised_is_inconclusive(self):
        for algorithm in ("Unknown", "mystery-sig"):
            with self.subTest(algorithm):
                self.assertEqual(self._status(algorithm)[0], "inconclusive")


class BannerDisclosureTests(unittest.TestCase):
    def test_versions_are_an_info_finding(self):
        item = finding(run(), "WR-NET-02")

        self.assertEqual(item["severity"], "info")
        self.assertEqual(len(item["evidence"]), 3)
        self.assertIn("not a vulnerability by itself", item["description"])

    def test_banners_without_a_version_number_pass(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host is up (0.0001s latency).\n"
            "5000/tcp open  http     Werkzeug httpd\n"
            "Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})

        self.assertEqual(check(evaluation, "WR-NET-02")["status"], "passed")


# ---------------------------------------------------------------------------
# Gating: modules that did not run or did not complete
# ---------------------------------------------------------------------------


class GatingTests(unittest.TestCase):
    TLS_CHECKS = [f"WR-TLS-0{n}" for n in range(1, 10)]

    def test_nothing_run(self):
        evaluation = run(scan=None, traffic=None, tls=None)

        self.assertEqual(evaluation["findings"], [])
        self.assertEqual(evaluation["observations"], [])
        self.assertTrue(
            all(c["status"] == "not_run" for c in evaluation["checks"])
        )
        self.assertEqual(
            evaluation["summary"]["severity_counts"],
            {"high": 0, "medium": 0, "low": 0, "info": 0},
        )

    def test_each_module_gates_only_its_own_checks(self):
        evaluation = run(tls=None)

        for item in evaluation["checks"]:
            expected = "not_run" if item["module"] in {"tls", "http"} else None
            if expected:
                self.assertEqual(item["status"], "not_run", item["id"])
            else:
                self.assertNotEqual(item["status"], "not_run", item["id"])

    def test_a_failed_tls_module_is_inconclusive_for_every_tls_check(self):
        tls = {"success": False, "error": "OpenSSL is not installed."}
        evaluation = run(tls=tls)

        for check_id in self.TLS_CHECKS:
            with self.subTest(check_id):
                outcome = check(evaluation, check_id)

                self.assertEqual(outcome["status"], "inconclusive")
                self.assertIn("OpenSSL is not installed.", outcome["detail"])

    def test_a_failed_scan_is_inconclusive_not_clean(self):
        scan = {"success": False, "error": "Nmap scan timed out."}
        evaluation = run(scan=scan)

        for check_id in ("WR-NET-01", "WR-NET-02"):
            self.assertEqual(
                check(evaluation, check_id)["status"], "inconclusive"
            )

    def test_unparseable_scan_output_is_inconclusive(self):
        evaluation = run(scan={"success": True, "output": "garbage"})

        self.assertIn(
            "could not be parsed", check(evaluation, "WR-NET-01")["detail"]
        )

    def test_a_host_that_is_down_is_inconclusive(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host seems down.\n"
            "Nmap done: 1 IP address (0 hosts up) scanned in 0.5 seconds\n"
        )
        evaluation = run(scan={"success": True, "output": output})

        self.assertEqual(
            check(evaluation, "WR-NET-01")["status"], "inconclusive"
        )

    def test_a_down_notice_without_a_host_is_inconclusive(self):
        output = (
            "Note: Host seems down. If it is really up, but blocking our "
            "ping probes, try -Pn\n"
            "Nmap done: 1 IP address (0 hosts up) scanned in 0.5 seconds\n"
        )
        outcome = check(
            run(scan={"success": True, "output": output}), "WR-NET-02"
        )

        self.assertEqual(outcome["status"], "inconclusive")
        self.assertIn("no hosts up", outcome["detail"])

    def test_a_scan_with_no_open_ports_passes_without_claiming_security(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host is up (0.0001s latency).\n"
            "All 3 scanned ports on 127.0.0.1 are closed\n"
            "Nmap done: 1 IP address (1 host up) scanned in 0.5 seconds\n"
        )
        outcome = check(
            run(scan={"success": True, "output": output}), "WR-NET-01"
        )

        self.assertEqual(outcome["status"], "passed")
        self.assertIn("No issue detected by this check", outcome["detail"])

    def test_traffic_states(self):
        no_packets = {"success": True, "packet_count": 0, "packets": []}
        failed = {"success": False, "packet_count": 0, "error": "no tshark"}

        self.assertEqual(
            check(run(traffic=no_packets), "WR-TRF-01")["status"],
            "inconclusive",
        )
        self.assertIn(
            "no tshark",
            check(run(traffic=failed), "WR-TRF-01")["detail"],
        )

    def test_a_capture_without_http_passes(self):
        traffic = real_traffic()
        traffic["packets"] = [item for item in traffic["packets"] if item["protocol"] != "HTTP"]
        traffic.update(packet_count=len(traffic["packets"]), http_requests=[], http_responses=[])
        traffic["protocol_counts"]["HTTP"] = 0
        outcome = check(run(traffic=traffic), "WR-TRF-01")

        self.assertEqual(outcome["status"], "passed")

    def test_http_evidence_is_capped_at_five_requests(self):
        traffic = real_traffic()
        traffic["http_requests"] = [f"GET /p{n} HTTP/1.1" for n in range(9)]
        item = observation(run(traffic=traffic), "WR-TRF-01")
        requests = [e for e in item["evidence"] if e["label"] == "Request"]

        self.assertEqual(len(requests), 5)


# ---------------------------------------------------------------------------
# Honesty invariants, checked across many different inputs
# ---------------------------------------------------------------------------


def _scenarios():
    yield "real", run()
    yield "nothing run", run(scan=None, traffic=None, tls=None)
    yield "tls failed", run(tls={"success": False, "error": "x"})
    yield "tls handshake failed", run(tls=failed_tls_connection())
    yield "tls1.3 timeout", run(tls=tls_with_probe("TLS 1.3", "Timeout"))
    yield "tls1.3 absent", run(tls=tls_with_probe("TLS 1.3", "Not supported"))
    yield "scan non-loopback", run(scan=scan_with_address("10.0.0.5"))
    yield "scan failed", run(scan={"success": False, "error": "x"})
    yield "worst case certificate", run(tls=tls_with(
        certificate_authority="TRUE",
        signature_algorithm="sha1WithRSAEncryption",
        public_key_bits="1024",
        valid_until="Jan  1 00:00:00 2020 GMT",
    ))
    yield "unknowns", run(tls=tls_with(
        self_signed=None,
        certificate_authority="Unknown",
        signature_algorithm="Unknown",
        valid_from="Unknown",
        valid_until="Unknown",
        public_key_bits="Unknown",
    ))


class HonestyInvariantTests(unittest.TestCase):
    def test_only_confirmed_checks_produce_findings(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                confirmed = {
                    c["id"] for c in evaluation["checks"]
                    if c["status"] == "confirmed"
                }

                self.assertEqual(
                    {f["id"] for f in evaluation["findings"]}, confirmed
                )

    def test_only_observed_checks_produce_observations(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                observed = {
                    c["id"] for c in evaluation["checks"]
                    if c["status"] == "observed"
                }

                self.assertEqual(
                    {o["id"] for o in evaluation["observations"]}, observed
                )

    def test_observations_never_carry_a_severity(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                for item in evaluation["observations"]:
                    self.assertNotIn("severity", item)

    def test_severity_totals_count_findings_only(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                summary = evaluation["summary"]

                self.assertEqual(
                    sum(summary["severity_counts"].values()),
                    len(evaluation["findings"]),
                )
                self.assertEqual(
                    summary["finding_count"], len(evaluation["findings"])
                )
                self.assertEqual(
                    summary["observation_count"],
                    len(evaluation["observations"]),
                )

    def test_every_finding_has_a_known_severity(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                for item in evaluation["findings"]:
                    self.assertIn(item["severity"], SEVERITY_RANK)

    def test_check_counts_add_up_to_the_implemented_checks(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                summary = evaluation["summary"]

                self.assertEqual(
                    sum(summary["check_counts"].values()),
                    summary["implemented_check_count"],
                )

    def test_findings_are_sorted_by_severity_then_id(self):
        evaluation = dict(_scenarios())["worst case certificate"]
        keys = [
            (-SEVERITY_RANK[f["severity"]], f["id"])
            for f in evaluation["findings"]
        ]

        self.assertEqual(keys, sorted(keys))
        self.assertGreaterEqual(len(keys), 4)

    def test_nothing_is_ever_called_secure_or_vulnerability_free(self):
        banned = (
            "is secure", "are secure", "not vulnerable", "no vulnerabilities",
            "risk score", "grade",
        )

        for name, evaluation in _scenarios():
            with self.subTest(name):
                text = json.dumps(evaluation).lower()

                for phrase in banned:
                    self.assertNotIn(phrase, text)

    def test_passed_wording_is_limited_to_what_the_check_examined(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                for item in evaluation["checks"]:
                    if item["status"] == "passed":
                        self.assertNotRegex(
                            item["detail"].lower(), r"\bsecure\b"
                        )

    def test_coverage_gaps_are_not_checks_findings_or_counts(self):
        evaluation = run()
        gap_ids = {gap["id"] for gap in evaluation["coverage_gaps"]}

        self.assertEqual(len(gap_ids), 9)
        self.assertTrue(all(i.startswith("WR-GAP-") for i in gap_ids))
        self.assertFalse(gap_ids & {c["id"] for c in evaluation["checks"]})
        self.assertFalse(gap_ids & {f["id"] for f in evaluation["findings"]})
        self.assertNotIn("not_tested", evaluation["summary"]["check_counts"])

    def test_coverage_gaps_state_that_nothing_was_tested(self):
        titles = " ".join(g["title"] for g in COVERAGE_GAPS).lower()

        for topic in (
            "legacy protocol", "cipher suite", "revocation", "live certificate",
            "application", "vulnerability scanning", "port coverage",
            "encrypted traffic",
        ):
            self.assertIn(topic.split()[0], titles)

        for gap in COVERAGE_GAPS:
            self.assertEqual(
                set(gap), {"id", "module", "title", "description"}
            )

    def test_the_status_vocabulary_matches_the_definitions(self):
        for name, evaluation in _scenarios():
            for item in evaluation["checks"]:
                self.assertIn(item["status"], STATUS_DEFINITIONS)

        self.assertIn("not_tested", STATUS_DEFINITIONS)

    def test_passed_is_never_labelled_secure(self):
        label = STATUS_DEFINITIONS["passed"]["label"]

        self.assertEqual(label, "No issue detected")
        self.assertIn("does not mean the target is secure",
                      STATUS_DEFINITIONS["passed"]["definition"])

    def test_findings_and_observations_have_unique_ids(self):
        for name, evaluation in _scenarios():
            with self.subTest(name):
                ids = [c["id"] for c in evaluation["checks"]]

                self.assertEqual(len(ids), len(set(ids)))

    def test_evaluation_is_json_serialisable_and_does_not_mutate_inputs(self):
        scan, traffic, tls = real_scan(), real_traffic(), real_tls()
        before = (clone(scan), clone(traffic), clone(tls))
        evaluation = evaluate(analyze(scan, traffic, tls, AS_OF))

        json.dumps(evaluation)
        self.assertEqual((scan, traffic, tls), before)

    def test_evaluation_is_deterministic(self):
        self.assertEqual(run(), run())


# ---------------------------------------------------------------------------
# Data model guards
# ---------------------------------------------------------------------------


class ModelGuardTests(unittest.TestCase):
    def _finding(self, **overrides):
        values = dict(
            id="WR-X-01", module="tls", severity="low", title="t",
            description="d", evidence=(("a", "b"),), recommendation="r",
            verification="v",
        )
        values.update(overrides)

        return Finding(**values)

    def _observation(self, **overrides):
        values = dict(
            id="WR-X-02", module="tls", category="observation", title="t",
            description="d", implication="i", guidance="g", evidence=(),
        )
        values.update(overrides)

        return Observation(**values)

    def test_a_finding_needs_a_known_severity(self):
        with self.assertRaises(ValueError):
            self._finding(severity="critical")

        self.assertEqual(self._finding().to_dict()["severity"], "low")

    def test_an_observation_needs_a_known_category(self):
        with self.assertRaises(ValueError):
            self._observation(category="vulnerability")

        self.assertNotIn("severity", self._observation().to_dict())

    def test_evidence_serialises_as_label_value_pairs(self):
        self.assertEqual(
            self._finding().to_dict()["evidence"],
            [{"label": "a", "value": "b"}],
        )

    def test_only_a_confirmed_outcome_may_carry_a_finding(self):
        item = self._finding()

        Outcome("confirmed", "x", finding=item)

        for status in ("observed", "passed", "inconclusive", "not_run"):
            with self.subTest(status):
                with self.assertRaises(ValueError):
                    Outcome(status, "x", finding=item)

        with self.assertRaises(ValueError):
            Outcome("confirmed", "x")

    def test_only_an_observed_outcome_may_carry_an_observation(self):
        item = self._observation()

        Outcome("observed", "x", observation=item)

        for status in ("confirmed", "passed", "inconclusive", "not_run"):
            with self.subTest(status):
                with self.assertRaises(ValueError):
                    Outcome(status, "x", observation=item)

        with self.assertRaises(ValueError):
            Outcome("observed", "x")

    def test_an_outcome_needs_a_detail_and_a_known_status(self):
        with self.assertRaises(ValueError):
            Outcome("passed", "")

        with self.assertRaises(ValueError):
            Outcome("not_tested", "x")

    def test_severity_scale_is_ordered_and_complete(self):
        self.assertEqual(
            [s["key"] for s in SEVERITY_SCALE],
            ["high", "medium", "low", "info"],
        )
        self.assertEqual(
            [s["rank"] for s in SEVERITY_SCALE], [4, 3, 2, 1]
        )
        for item in SEVERITY_SCALE:
            self.assertTrue(item["definition"])


# ---------------------------------------------------------------------------
# Finding content parity inputs
# ---------------------------------------------------------------------------


class FindingContentTests(unittest.TestCase):
    """Every finding carries what the PDF and dashboard both render."""

    def test_every_finding_is_complete(self):
        evaluation = dict(_scenarios())["worst case certificate"]

        for item in evaluation["findings"]:
            with self.subTest(item["id"]):
                for key in (
                    "id", "module", "severity", "title", "description",
                    "recommendation", "verification",
                ):
                    self.assertTrue(item[key], key)

                self.assertTrue(item["evidence"])
                for entry in item["evidence"]:
                    self.assertTrue(entry["label"])
                    self.assertTrue(entry["value"])

    def test_every_observation_is_complete(self):
        evaluation = run()

        for item in evaluation["observations"]:
            with self.subTest(item["id"]):
                for key in (
                    "title", "description", "implication", "guidance",
                ):
                    self.assertTrue(item[key], key)

                self.assertTrue(item["evidence"])

    def test_confirmed_findings_identify_the_peer_leaf(self):
        evaluation = run(tls=tls_with(certificate_authority="TRUE"))
        item = finding(evaluation, "WR-TLS-02")
        sources = [e["value"] for e in item["evidence"]
                   if e["label"] == "Source"]

        self.assertIn("Leaf presented by", sources[0])

    def test_the_expired_certificate_finding_uses_the_dates_from_the_data(self):
        evaluation = run(as_of=datetime(2028, 1, 1, tzinfo=timezone.utc))
        item = finding(evaluation, "WR-TLS-04")

        self.assertIn("Nov 19 14:53:20 2027 GMT", item["description"])
        self.assertEqual(
            {e["label"]: e["value"] for e in item["evidence"]}["Valid from"],
            "Nov 19 14:53:20 2026 GMT",
        )


# ---------------------------------------------------------------------------
# Findings fingerprint
# ---------------------------------------------------------------------------


class FindingsIdTests(unittest.TestCase):
    def test_format(self):
        self.assertRegex(compute_findings_id(run()), r"^WRF-[0-9A-F]{12}$")

    def test_is_stable_for_identical_input(self):
        self.assertEqual(
            compute_findings_id(run()), compute_findings_id(run())
        )

    def test_changes_when_a_finding_appears(self):
        self.assertNotEqual(
            compute_findings_id(run()),
            compute_findings_id(run(tls=tls_with(certificate_authority="TRUE"))),
        )

    def test_changes_when_a_severity_changes(self):
        low = run(scan=scan_with_address("10.0.0.5"))
        expired = run(tls=tls_with(certificate_authority="TRUE"))

        self.assertNotEqual(
            compute_findings_id(low), compute_findings_id(expired)
        )

    def test_changes_when_a_check_status_changes(self):
        # Only WR-TLS-05 moves (passed -> inconclusive); no finding or
        # observation is added or removed, so the status alone must change
        # the identity.
        passed = run()
        inconclusive = run(tls=tls_with(signature_algorithm="Unknown"))

        self.assertEqual(passed["findings"], inconclusive["findings"])
        self.assertEqual(passed["observations"], inconclusive["observations"])
        self.assertNotEqual(
            check(passed, "WR-TLS-05")["status"],
            check(inconclusive, "WR-TLS-05")["status"],
        )
        self.assertNotEqual(
            compute_findings_id(passed), compute_findings_id(inconclusive)
        )

    def test_changes_when_an_observation_becomes_a_finding(self):
        self.assertNotEqual(
            compute_findings_id(run()),
            compute_findings_id(run(scan=scan_with_address("10.0.0.5"))),
        )

    def test_ignores_the_wording_of_status_detail_sentences(self):
        evaluation = run()
        altered = clone(evaluation)
        altered["checks"][0]["detail"] = "reworded"

        self.assertEqual(
            compute_findings_id(evaluation), compute_findings_id(altered)
        )

    def test_covers_the_engine_version(self):
        from modules import findings as engine

        before = compute_findings_id(run())
        original = engine.ENGINE_VERSION
        engine.ENGINE_VERSION = original + "-test"

        try:
            after = compute_findings_id(run())
        finally:
            engine.ENGINE_VERSION = original

        self.assertNotEqual(before, after)
        self.assertEqual(ENGINE_VERSION, original)

    def test_a_time_shift_that_changes_no_outcome_keeps_the_id(self):
        later = AS_OF + timedelta(days=30)

        self.assertEqual(
            compute_findings_id(run()), compute_findings_id(run(as_of=later))
        )

    def test_a_time_shift_that_creates_a_finding_changes_the_id(self):
        later = datetime(2027, 11, 1, tzinfo=timezone.utc)

        self.assertNotEqual(
            compute_findings_id(run()), compute_findings_id(run(as_of=later))
        )


if __name__ == "__main__":
    unittest.main()
