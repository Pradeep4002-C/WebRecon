"""Tests for modules.analysis: parsing and aggregation of raw module results."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from modules.analysis import (
    analyze,
    is_loopback_address,
    module_error,
    module_state,
    parse_dns_query,
    parse_dns_response,
    parse_http_request,
    parse_http_response,
    parse_nmap,
    parse_openssl_time,
    parse_subject_alt_names,
    summarize_scan,
    summarize_tls,
    summarize_traffic,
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


TWO_HOST_OUTPUT = """\
Starting Nmap 7.98 ( https://nmap.org ) at 2026-11-19 10:22 -0500
Nmap scan report for 10.0.0.5
Host is up (0.00031s latency).

PORT     STATE SERVICE VERSION
8000/tcp open  http    SimpleHTTPServer 0.6 (Python 3.14.7)
8443/tcp open  ssl/http SimpleHTTPServer 0.6 (Python 3.14.7)

Nmap scan report for 10.0.0.6
Host is up (0.00044s latency).

PORT     STATE  SERVICE VERSION
5000/tcp open   http    Werkzeug httpd 3.1.9 (Python 3.14.7)
8000/tcp closed http-alt

Nmap done: 256 IP addresses (2 hosts up) scanned in 9.31 seconds
"""


class ModuleStateTests(unittest.TestCase):
    def test_none_is_not_run(self):
        for name in ("scan", "traffic", "tls"):
            self.assertEqual(module_state(name, None), "not_run")

    def test_success_is_completed(self):
        self.assertEqual(module_state("scan", {"success": True}), "completed")

    def test_failure_is_failed(self):
        self.assertEqual(module_state("tls", {"success": False}), "failed")
        self.assertEqual(module_state("scan", {}), "failed")

    def test_non_mapping_is_failed(self):
        self.assertEqual(module_state("scan", "oops"), "failed")
        self.assertEqual(module_state("scan", []), "failed")

    def test_traffic_with_packets_but_nonzero_exit_is_partial(self):
        result = {"success": False, "packet_count": 5}

        self.assertEqual(module_state("traffic", result), "partial")

    def test_partial_applies_to_traffic_only(self):
        result = {"success": False, "packet_count": 5}

        self.assertEqual(module_state("scan", result), "failed")

    def test_traffic_failure_without_packets_is_failed(self):
        result = {"success": False, "packet_count": 0}

        self.assertEqual(module_state("traffic", result), "failed")

    def test_boolean_packet_count_is_ignored(self):
        result = {"success": False, "packet_count": True}

        self.assertEqual(module_state("traffic", result), "failed")

    def test_error_only_reported_for_failed_or_partial(self):
        result = {"success": True, "error": "warning text"}

        self.assertIsNone(module_error("completed", result))
        self.assertIsNone(module_error("not_run", None))

    def test_error_text_is_stripped(self):
        result = {"success": False, "error": "  Nmap scan timed out.  "}

        self.assertEqual(
            module_error("failed", result), "Nmap scan timed out."
        )

    def test_blank_error_is_none(self):
        self.assertIsNone(module_error("failed", {"error": "   "}))

    def test_invalid_result_has_a_generic_error(self):
        self.assertIn("invalid", module_error("failed", "oops"))


class LoopbackTests(unittest.TestCase):
    def test_loopback_addresses(self):
        for value in ("127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"):
            with self.subTest(value=value):
                self.assertIs(is_loopback_address(value), True)

    def test_non_loopback_addresses(self):
        for value in ("192.168.1.5", "10.0.0.1", "8.8.8.8", "fe80::1%lo"):
            with self.subTest(value=value):
                self.assertIs(is_loopback_address(value), False)

    def test_unknown_values(self):
        for value in ("example.com", "", "   ", None, 7, "999.1.1.1"):
            with self.subTest(value=value):
                self.assertIsNone(is_loopback_address(value))


class NmapParserTests(unittest.TestCase):
    def test_parses_current_collector_output(self):
        result = parse_nmap(NMAP_OUTPUT)

        self.assertTrue(result["parsed"])
        self.assertEqual(result["nmap_version"], "7.98")
        self.assertEqual(result["started_at_text"], "2026-11-19 10:22 -0500")
        self.assertEqual(result["hosts_up"], 1)
        self.assertEqual(result["scanned_addresses"], 1)
        self.assertAlmostEqual(result["duration_seconds"], 12.47)
        self.assertEqual(result["warnings"], [])

        self.assertEqual(len(result["hosts"]), 1)
        host = result["hosts"][0]
        self.assertEqual(host["address"], "127.0.0.1")
        self.assertIsNone(host["name"])
        self.assertIs(host["up"], True)
        self.assertAlmostEqual(host["latency_seconds"], 0.000041)
        self.assertEqual(host["open_port_count"], 3)

    def test_extracts_ports_with_service_and_version(self):
        ports = parse_nmap(NMAP_OUTPUT)["ports"]

        self.assertEqual([item["port"] for item in ports], [5000, 8000, 8443])
        self.assertEqual(
            ports[0],
            {
                "host_address": "127.0.0.1",
                "host_name": None,
                "port": 5000,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "tentative": False,
                "version": "Werkzeug httpd 3.1.9 (Python 3.14.7)",
            },
        )
        self.assertEqual(ports[2]["service"], "ssl/http")

    def test_hostname_and_address_form(self):
        output = NMAP_OUTPUT.replace(
            "Nmap scan report for 127.0.0.1",
            "Nmap scan report for localhost (127.0.0.1)",
        )
        host = parse_nmap(output)["hosts"][0]

        self.assertEqual(host["name"], "localhost")
        self.assertEqual(host["address"], "127.0.0.1")

    def test_unresolved_hostname_has_no_address(self):
        output = NMAP_OUTPUT.replace(
            "Nmap scan report for 127.0.0.1", "Nmap scan report for web01"
        )
        host = parse_nmap(output)["hosts"][0]

        self.assertEqual(host["name"], "web01")
        self.assertIsNone(host["address"])

    def test_ipv6_address(self):
        output = NMAP_OUTPUT.replace(
            "Nmap scan report for 127.0.0.1", "Nmap scan report for ::1"
        )

        self.assertEqual(parse_nmap(output)["hosts"][0]["address"], "::1")

    def test_multiple_hosts_are_all_parsed_and_tagged(self):
        result = parse_nmap(TWO_HOST_OUTPUT)

        self.assertEqual(
            [host["address"] for host in result["hosts"]],
            ["10.0.0.5", "10.0.0.6"],
        )
        self.assertEqual(result["hosts"][0]["open_port_count"], 2)
        self.assertEqual(result["hosts"][1]["port_count"], 2)
        self.assertEqual(result["hosts"][1]["open_port_count"], 1)
        self.assertEqual(result["hosts_up"], 2)
        self.assertEqual(result["scanned_addresses"], 256)

        tagged = [(p["host_address"], p["port"]) for p in result["ports"]]
        self.assertEqual(
            tagged,
            [
                ("10.0.0.5", 8000),
                ("10.0.0.5", 8443),
                ("10.0.0.6", 5000),
                ("10.0.0.6", 8000),
            ],
        )

    def test_closed_ports_are_kept_but_not_counted_open(self):
        summary = summarize_scan({"success": True, "output": TWO_HOST_OUTPUT})

        self.assertEqual(len(summary["ports"]), 4)
        self.assertEqual(summary["open_port_count"], 3)
        self.assertEqual(summary["host_count"], 2)
        self.assertTrue(
            all(item["state"] == "open" for item in summary["open_ports"])
        )

    def test_not_shown_with_several_entries(self):
        output = (
            "Nmap scan report for 10.0.0.5\n"
            "Host is up (0.001s latency).\n"
            "Not shown: 98 closed tcp ports (reset), "
            "1 filtered tcp port (no-response)\n"
            "PORT   STATE SERVICE\n"
            "22/tcp open  ssh\n"
        )
        host = parse_nmap(output)["hosts"][0]

        self.assertEqual(
            host["not_shown"],
            [
                {"count": 98, "state": "closed", "protocol": "tcp",
                 "reason": "reset"},
                {"count": 1, "state": "filtered", "protocol": "tcp",
                 "reason": "no-response"},
            ],
        )

    def test_all_scanned_ports_closed(self):
        output = (
            "Nmap scan report for 10.0.0.5\n"
            "Host is up (0.001s latency).\n"
            "All 3 scanned ports on 10.0.0.5 are in ignored states.\n"
            "Nmap done: 1 IP address (1 host up) scanned in 0.4 seconds\n"
        )
        result = parse_nmap(output)

        self.assertEqual(result["ports"], [])
        self.assertEqual(
            result["hosts"][0]["all_scanned_ports"],
            {"count": 3, "state": "in ignored states"},
        )

    def test_host_down_notice_without_a_report(self):
        output = (
            "Starting Nmap 7.98 ( https://nmap.org ) at 2026-11-19 10:22\n"
            "Note: Host seems down. If it is really up, but blocking our "
            "ping probes, try -Pn\n"
            "Nmap done: 1 IP address (0 hosts up) scanned in 0.50 seconds\n"
        )
        result = parse_nmap(output)

        self.assertTrue(result["parsed"])
        self.assertEqual(result["hosts"], [])
        self.assertTrue(result["down_notice"])
        self.assertEqual(result["hosts_up"], 0)

    def test_output_without_version_column(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "Host is up (0.0001s latency).\n"
            "PORT     STATE SERVICE\n"
            "5000/tcp open  http\n"
        )
        port = parse_nmap(output)["ports"][0]

        self.assertEqual(port["service"], "http")
        self.assertIsNone(port["version"])

    def test_port_row_without_a_service(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "9999/tcp open\n"
        )
        port = parse_nmap(output)["ports"][0]

        self.assertEqual(port["service"], "unknown")
        self.assertIsNone(port["version"])

    def test_tentative_service_guess(self):
        output = NMAP_OUTPUT.replace("8000/tcp open  http ", "8000/tcp open  http?")
        ports = parse_nmap(output)["ports"]
        guessed = [item for item in ports if item["port"] == 8000][0]

        self.assertEqual(guessed["service"], "http")
        self.assertTrue(guessed["tentative"])

    def test_service_info_line(self):
        output = NMAP_OUTPUT.replace(
            "Nmap done:",
            "Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel\n"
            "Nmap done:",
        )
        host = parse_nmap(output)["hosts"][0]

        self.assertEqual(
            host["service_info"], "OS: Linux; CPE: cpe:/o:linux:linux_kernel"
        )

    def test_windows_line_endings(self):
        result = parse_nmap(NMAP_OUTPUT.replace("\n", "\r\n"))

        self.assertEqual(len(result["ports"]), 3)
        self.assertEqual(result["ports"][0]["state"], "open")

    def test_port_state_with_pipe(self):
        output = (
            "Nmap scan report for 127.0.0.1\n"
            "53/udp open|filtered domain\n"
        )
        port = parse_nmap(output)["ports"][0]

        self.assertEqual(port["state"], "open|filtered")
        self.assertEqual(port["protocol"], "udp")

    def test_unrecognised_text(self):
        result = parse_nmap("this is not nmap output\nat all")

        self.assertFalse(result["parsed"])
        self.assertEqual(result["ports"], [])
        self.assertEqual(len(result["warnings"]), 1)

    def test_missing_output(self):
        for value in (None, "", "   \n ", 123, ["x"]):
            with self.subTest(value=value):
                result = parse_nmap(value)

                self.assertFalse(result["parsed"])
                self.assertEqual(result["hosts"], [])
                self.assertEqual(
                    result["warnings"],
                    ["No Nmap output was available to parse."],
                )


class ScanSummaryTests(unittest.TestCase):
    def test_states(self):
        self.assertEqual(summarize_scan(None)["state"], "not_run")
        self.assertEqual(summarize_scan(real_scan())["state"], "completed")

        failed = summarize_scan(
            {"success": False, "error": "Nmap scan timed out."}
        )

        self.assertEqual(failed["state"], "failed")
        self.assertEqual(failed["error"], "Nmap scan timed out.")
        self.assertEqual(failed["open_ports"], [])

    def test_authorization_failure_is_a_failed_module(self):
        summary = summarize_scan({
            "success": False,
            "error": "A valid target authorization is required.",
        })

        self.assertEqual(summary["state"], "failed")
        self.assertFalse(summary["parsed"])

    def test_raw_output_is_not_carried_into_the_summary(self):
        summary = summarize_scan(real_scan())

        self.assertNotIn("output", summary)


class TrafficSummaryTests(unittest.TestCase):
    def setUp(self):
        self.summary = summarize_traffic(real_traffic())

    def test_counts_are_preserved_as_reported(self):
        self.assertEqual(self.summary["packet_count"], 54)
        self.assertEqual(
            self.summary["protocol_counts"],
            {"DNS": 0, "TCP": 54, "HTTP": 4, "HTTPS": 12},
        )

    def test_distribution_is_exclusive_and_sums_to_the_packet_count(self):
        distribution = self.summary["protocol_distribution"]
        counts = {item["protocol"]: item["count"] for item in distribution}

        self.assertEqual(counts, {"TCP": 38, "TLSV1.3": 12, "HTTP": 4})
        self.assertEqual(sum(counts.values()), self.summary["packet_count"])
        self.assertAlmostEqual(
            sum(item["share"] for item in distribution), 1.0, places=3
        )

    def test_distribution_is_sorted_by_count_then_name(self):
        names = [i["protocol"] for i in self.summary["protocol_distribution"]]

        self.assertEqual(names, ["TCP", "TLSV1.3", "HTTP"])

    def test_conversations(self):
        conversations = self.summary["top_conversations"]

        self.assertEqual(self.summary["conversation_count"], 1)
        self.assertEqual(conversations[0]["source"], "127.0.0.1")
        self.assertEqual(conversations[0]["destination"], "127.0.0.1")
        self.assertEqual(conversations[0]["packets"], 54)
        self.assertEqual(
            conversations[0]["protocols"], ["HTTP", "TCP", "TLSV1.3"]
        )

    def test_connection_attempts_count_initial_syn_packets_only(self):
        self.assertEqual(
            self.summary["connection_attempts"],
            [{"port": 8000, "count": 2}, {"port": 8443, "count": 2}],
        )

    def test_syn_with_ascii_arrow_is_counted(self):
        traffic = {
            "success": True,
            "packet_count": 1,
            "packets": [{
                "number": "1", "source": "a", "destination": "b",
                "protocol": "TCP", "info": "49152 > 8000 [SYN] Seq=0",
            }],
        }

        self.assertEqual(
            summarize_traffic(traffic)["connection_attempts"],
            [{"port": 8000, "count": 1}],
        )

    def test_http_records_are_parsed(self):
        http = self.summary["http"]

        self.assertEqual(http["request_count"], 2)
        self.assertEqual(http["requests"][0]["method"], "GET")
        self.assertEqual(http["requests"][0]["path"], "/")
        self.assertEqual(http["response_count"], 2)
        self.assertEqual(http["responses"][0]["status_code"], 200)
        self.assertEqual(http["responses"][0]["content_type"], "text/html")
        self.assertEqual(
            http["status_counts"], [{"status_code": 200, "count": 2}]
        )

    def test_dns_is_empty_for_a_tcp_only_capture(self):
        dns = self.summary["dns"]

        self.assertEqual(dns["query_count"], 0)
        self.assertEqual(dns["response_count"], 0)
        self.assertEqual(dns["distinct_names"], [])

    def test_dns_records_are_parsed_when_present(self):
        traffic = real_traffic()
        traffic["dns_queries"] = [
            "Standard query 0x1a2b A one.example.com",
            "Standard query 0x1a2c AAAA one.example.com",
            "Standard query 0x1a2d A two.example.com OPT",
        ]
        traffic["dns_responses"] = [
            "Standard query response 0x1a2b No such name A one.example.com",
            "Standard query response 0x1a2d A two.example.com A 10.0.0.1",
        ]
        dns = summarize_traffic(traffic)["dns"]

        self.assertEqual(dns["query_count"], 3)
        self.assertEqual(
            dns["distinct_names"], ["one.example.com", "two.example.com"]
        )
        self.assertEqual(dns["queries"][1]["record_type"], "AAAA")
        self.assertEqual(dns["queries"][0]["transaction_id"], "0x1a2b")
        self.assertTrue(dns["responses"][0]["no_such_name"])
        self.assertFalse(dns["responses"][1]["no_such_name"])

    def test_unparseable_lines_are_kept_raw(self):
        self.assertFalse(parse_dns_query("garbage")["parsed"])
        self.assertEqual(parse_dns_query("garbage")["raw"], "garbage")
        self.assertFalse(parse_dns_response("garbage")["parsed"])
        self.assertFalse(parse_http_request("garbage")["parsed"])
        self.assertFalse(parse_http_response("garbage")["parsed"])

    def test_http_response_without_content_type(self):
        parsed = parse_http_response("HTTP/1.1 404 Not Found")

        self.assertEqual(parsed["status_code"], 404)
        self.assertEqual(parsed["reason"], "Not Found")
        self.assertIsNone(parsed["content_type"])

    def test_http_request_with_odd_method(self):
        parsed = parse_http_request("OPTIONS /api HTTP/1.1")

        self.assertEqual(parsed["method"], "OPTIONS")
        self.assertEqual(parsed["path"], "/api")

    def test_notes_describe_the_capture_honestly(self):
        self.assertIn("overlap", self.summary["counts_note"].lower())
        self.assertIn("TCP traffic", self.summary["capture_note"])
        self.assertIn("DNS is not captured", self.summary["capture_note"])
        self.assertIn("WebRecon", self.summary["capture_note"])

    def test_empty_capture(self):
        summary = summarize_traffic({
            "success": False,
            "packet_count": 0,
            "packets": [],
            "error": "No packets captured.",
        })

        self.assertEqual(summary["state"], "failed")
        self.assertEqual(summary["packet_count"], 0)
        self.assertEqual(summary["protocol_distribution"], [])
        self.assertEqual(summary["top_conversations"], [])
        self.assertEqual(summary["error"], "No packets captured.")

    def test_not_run(self):
        summary = summarize_traffic(None)

        self.assertEqual(summary["state"], "not_run")
        # Unavailable data is not a zero-packet capture.
        self.assertIsNone(summary["packet_count"])

    def test_malformed_packets_are_skipped_and_missing_keys_defaulted(self):
        traffic = {
            "success": True,
            "packets": ["not a dict", None, {"protocol": "TCP"}],
        }
        summary = summarize_traffic(traffic)

        self.assertEqual(summary["packet_count"], 1)
        self.assertEqual(
            summary["top_conversations"][0]["source"], "Unknown"
        )

    def test_special_characters_are_not_altered_by_analysis(self):
        traffic = {
            "success": True,
            "packet_count": 1,
            "http_requests": ["GET /<script>alert(1)</script> HTTP/1.1"],
            "packets": [{
                "number": "1", "source": "a&b", "destination": "<c>",
                "protocol": "HTTP",
                "info": "GET /<script>alert(1)</script> HTTP/1.1",
            }],
        }
        summary = summarize_traffic(traffic)

        # Escaping is a rendering concern; analysis must preserve the data.
        self.assertEqual(
            summary["http"]["requests"][0]["path"],
            "/<script>alert(1)</script>",
        )
        self.assertEqual(summary["top_conversations"][0]["source"], "a&b")

    def test_top_conversations_are_capped(self):
        packets = [
            {"number": str(i), "source": f"10.0.0.{i}",
             "destination": "10.0.1.1", "protocol": "TCP", "info": ""}
            for i in range(1, 30)
        ]
        summary = summarize_traffic(
            {"success": True, "packet_count": 29, "packets": packets}
        )

        self.assertEqual(summary["conversation_count"], 29)
        self.assertEqual(len(summary["top_conversations"]), 10)

    def test_raw_output_and_packets_are_not_carried_into_the_summary(self):
        self.assertNotIn("output", self.summary)
        self.assertNotIn("packets", self.summary)


class OpenSslTimeTests(unittest.TestCase):
    def test_standard_format(self):
        self.assertEqual(
            parse_openssl_time("Nov 19 14:53:20 2026 GMT"),
            datetime(2026, 11, 19, 14, 53, 20, tzinfo=timezone.utc),
        )

    def test_space_padded_day(self):
        self.assertEqual(
            parse_openssl_time("Nov  9 01:02:03 2026 GMT"),
            datetime(2026, 11, 9, 1, 2, 3, tzinfo=timezone.utc),
        )

    def test_missing_zone_is_treated_as_utc(self):
        self.assertEqual(
            parse_openssl_time("Jan 1 00:00:00 2027"),
            datetime(2027, 1, 1, tzinfo=timezone.utc),
        )

    def test_rejects_other_zones_and_bad_values(self):
        for value in (
            "Nov 19 14:53:20 2026 EST",
            "Foo 19 14:53:20 2026 GMT",
            "Feb 30 14:53:20 2026 GMT",
            "2026-11-19T14:53:20Z",
            "",
            None,
            12,
        ):
            with self.subTest(value=value):
                self.assertIsNone(parse_openssl_time(value))


class SubjectAltNameTests(unittest.TestCase):
    def test_dns_and_ip(self):
        self.assertEqual(
            parse_subject_alt_names("DNS:localhost, IP Address:127.0.0.1"),
            [
                {"type": "DNS", "value": "localhost"},
                {"type": "IP", "value": "127.0.0.1"},
            ],
        )

    def test_ipv6_address_keeps_its_colons(self):
        self.assertEqual(
            parse_subject_alt_names("IP Address:0:0:0:0:0:0:0:1"),
            [{"type": "IP", "value": "0:0:0:0:0:0:0:1"}],
        )

    def test_other_types_and_bare_items(self):
        entries = parse_subject_alt_names("email:a@b.example, weird")

        self.assertEqual(entries[0], {"type": "email", "value": "a@b.example"})
        self.assertEqual(entries[1], {"type": "Other", "value": "weird"})

    def test_missing_values(self):
        for value in ("Not found", "", "  ", None, 5):
            with self.subTest(value=value):
                self.assertEqual(parse_subject_alt_names(value), [])


class TlsSummaryTests(unittest.TestCase):
    def setUp(self):
        self.summary = summarize_tls(real_tls(), AS_OF)
        self.certificate = self.summary["certificate"]

    def test_certificate_facts(self):
        self.assertEqual(self.certificate["subject"], "CN = localhost")
        self.assertEqual(self.certificate["public_key_algorithm"], "rsaEncryption")
        self.assertEqual(self.certificate["public_key_bits"], 2048)
        self.assertEqual(
            self.certificate["signature_algorithm"], "sha256WithRSAEncryption"
        )
        self.assertIs(self.certificate["ca"], False)
        self.assertIs(self.certificate["self_signed"], True)
        self.assertIs(self.certificate["san_all_loopback"], True)

    def test_validity(self):
        self.assertEqual(self.certificate["validity_state"], "valid")
        self.assertEqual(self.certificate["days_remaining"], 364)
        self.assertGreater(self.certificate["seconds_remaining"], 0)
        self.assertEqual(
            self.certificate["valid_until_iso"], "2027-11-19T14:53:20Z"
        )

    def test_certificate_source_is_carried_from_the_result(self):
        self.assertEqual(self.summary["certificate_source"], "live")

    def test_connection_and_protocols(self):
        self.assertIs(self.summary["connection"]["connected"], True)
        self.assertEqual(self.summary["connection"]["protocol"], "TLSv1.3")
        self.assertEqual(
            self.summary["supported_versions"], ["TLS 1.2", "TLS 1.3"]
        )

    def test_connected_ip_is_carried_when_present(self):
        result = real_tls()
        result["connection"]["connected_ip"] = "127.0.0.1"

        self.assertEqual(
            summarize_tls(result, AS_OF)["connection"]["connected_ip"],
            "127.0.0.1",
        )

    def test_raw_text_is_not_carried_into_the_summary(self):
        self.assertNotIn("raw_certificate", self.summary)
        self.assertNotIn("raw_connection", self.summary)

    def test_validity_states(self):
        result = real_tls()
        cases = {
            "before": (datetime(2026, 11, 19, tzinfo=timezone.utc),
                       "not_yet_valid"),
            "inside": (AS_OF, "valid"),
            "at_end": (datetime(2027, 11, 19, 14, 53, 20,
                                tzinfo=timezone.utc), "valid"),
            "after": (datetime(2028, 1, 1, tzinfo=timezone.utc), "expired"),
        }

        for label, (moment, expected) in cases.items():
            with self.subTest(label):
                certificate = summarize_tls(result, moment)["certificate"]

                self.assertEqual(certificate["validity_state"], expected)

    def test_days_remaining_is_negative_after_expiry(self):
        moment = datetime(2027, 11, 22, 14, 53, 20, tzinfo=timezone.utc)
        certificate = summarize_tls(real_tls(), moment)["certificate"]

        self.assertEqual(certificate["days_remaining"], -3)

    def test_naive_as_of_is_treated_as_utc(self):
        naive = datetime(2026, 11, 20, 10, 0, 0)
        certificate = summarize_tls(real_tls(), naive)["certificate"]

        self.assertEqual(certificate["days_remaining"], 364)

    def test_unparseable_dates_leave_validity_unknown(self):
        result = real_tls()
        result["certificate"]["valid_until"] = "sometime next year"
        certificate = summarize_tls(result, AS_OF)["certificate"]

        self.assertEqual(certificate["validity_state"], "unknown")
        self.assertIsNone(certificate["days_remaining"])
        self.assertEqual(certificate["valid_until"], "sometime next year")

    def test_missing_and_reversed_validity_windows_are_unknown(self):
        for begin, end in (
            (None, "Nov 19 14:53:20 2027 GMT"),
            ("Nov 19 14:53:20 2026 GMT", None),
            ("Nov 19 14:53:20 2028 GMT", "Nov 19 14:53:20 2027 GMT"),
            ("Nov 19 14:53:20 2026 PST", "Nov 19 14:53:20 2027 GMT"),
        ):
            with self.subTest(begin=begin, end=end):
                tls = real_tls()
                tls["certificate"].update(valid_from=begin, valid_until=end)
                certificate = summarize_tls(tls, AS_OF)["certificate"]
                self.assertEqual(certificate["validity_state"], "unknown")
                self.assertIsNone(certificate["seconds_remaining"])

    def test_placeholders_become_none(self):
        result = real_tls()
        certificate = result["certificate"]
        certificate.update({
            "subject": "Unknown",
            "public_key_bits": "Unknown",
            "signature_algorithm": "Unknown",
            "certificate_authority": "Unknown",
            "self_signed": None,
            "subject_alt_name": "Not found",
        })
        result["raw_certificate"] = "no algorithm line here"
        summary = summarize_tls(result, AS_OF)["certificate"]

        self.assertIsNone(summary["subject"])
        self.assertIsNone(summary["public_key_bits"])
        self.assertIsNone(summary["signature_algorithm"])
        self.assertIsNone(summary["ca"])
        self.assertIsNone(summary["self_signed"])
        self.assertIsNone(summary["public_key_algorithm"])
        self.assertEqual(summary["subject_alt_names"], [])
        self.assertIsNone(summary["san_all_loopback"])

    def test_ca_true(self):
        result = real_tls()
        result["certificate"]["certificate_authority"] = "TRUE"

        self.assertIs(
            summarize_tls(result, AS_OF)["certificate"]["ca"], True
        )

    def test_elliptic_curve_algorithm_is_read_from_the_raw_text(self):
        result = real_tls()
        result["raw_certificate"] = RAW_CERTIFICATE.replace(
            "rsaEncryption", "id-ecPublicKey"
        )
        result["certificate"]["public_key_bits"] = "256"
        certificate = summarize_tls(result, AS_OF)["certificate"]

        self.assertEqual(certificate["public_key_algorithm"], "id-ecPublicKey")
        self.assertEqual(certificate["public_key_bits"], 256)

    def test_san_scope(self):
        cases = {
            "DNS:localhost, IP Address:127.0.0.1": True,
            "DNS:app.localhost": True,
            "IP Address:0:0:0:0:0:0:0:1": True,
            "DNS:localhost, DNS:example.com": False,
            "IP Address:10.0.0.5": False,
            "email:a@b.example": False,
            "Not found": None,
        }

        for text, expected in cases.items():
            with self.subTest(text=text):
                result = real_tls()
                result["certificate"]["subject_alt_name"] = text
                certificate = summarize_tls(result, AS_OF)["certificate"]

                self.assertIs(certificate["san_all_loopback"], expected)

    def test_failed_module_has_no_certificate_or_connection(self):
        summary = summarize_tls(
            {"success": False, "error": "OpenSSL is not installed."}, AS_OF
        )

        self.assertEqual(summary["state"], "failed")
        self.assertEqual(summary["error"], "OpenSSL is not installed.")
        self.assertIsNone(summary["certificate"])
        self.assertIsNone(summary["connection"])
        self.assertEqual(summary["protocols"], [])

    def test_not_run(self):
        self.assertEqual(summarize_tls(None, AS_OF)["state"], "not_run")


class ProtocolProbeTests(unittest.TestCase):
    """Only an explicit 'Not supported' proves a version is not offered."""

    def _probe(self, protocol, supported=False, connected=True):
        result = real_tls()
        result["connection"]["connected"] = connected
        result["protocol_tests"][1] = {
            "version": "TLS 1.3",
            "supported": supported,
            "protocol": protocol,
            "cipher": "None",
        }
        summary = summarize_tls(result, AS_OF)

        return [p for p in summary["protocols"] if p["version"] == "TLS 1.3"][0]

    def test_supported(self):
        probe = self._probe("TLSv1.3", supported=True)

        self.assertEqual((probe["state"], probe["reason"]), ("supported", None))

    def test_explicitly_not_supported_while_connected(self):
        probe = self._probe("Not supported")

        self.assertEqual(
            (probe["state"], probe["reason"]), ("not_offered", "not_negotiated")
        )

    def test_not_supported_means_nothing_when_the_handshake_failed(self):
        probe = self._probe("Not supported", connected=False)

        self.assertEqual(
            (probe["state"], probe["reason"]),
            ("inconclusive", "handshake_failed"),
        )

    def test_inconclusive_results(self):
        cases = {
            "Timeout": "timeout",
            "Not authorized": "not_authorized",
            "OpenSSL is not installed.": "tool_unavailable",
            "something unexpected": "unrecognized_result",
            "": "unrecognized_result",
        }

        for label, reason in cases.items():
            with self.subTest(label=label):
                probe = self._probe(label)

                self.assertEqual(
                    (probe["state"], probe["reason"]),
                    ("inconclusive", reason),
                )

    def test_case_and_whitespace_are_tolerated(self):
        probe = self._probe("  not supported ")

        self.assertEqual(probe["state"], "not_offered")

    def test_malformed_test_entries_are_skipped(self):
        result = real_tls()
        result["protocol_tests"] = ["junk", None, result["protocol_tests"][0]]

        summary = summarize_tls(result, AS_OF)

        self.assertEqual(len(summary["protocols"]), 1)


class AnalyzeEntryPointTests(unittest.TestCase):
    def test_all_three_sections_are_returned(self):
        analysis = analyze(real_scan(), real_traffic(), real_tls(), AS_OF)

        self.assertEqual(set(analysis), {"scan", "traffic", "tls", "http"})
        self.assertEqual(analysis["scan"]["state"], "completed")
        self.assertEqual(analysis["traffic"]["state"], "completed")
        self.assertEqual(analysis["tls"]["state"], "completed")
        self.assertEqual(analysis["http"]["state"], "not_run")

    def test_inputs_are_not_mutated(self):
        scan, traffic, tls = real_scan(), real_traffic(), real_tls()
        before = (clone(scan), clone(traffic), clone(tls))

        analyze(scan, traffic, tls, AS_OF)

        self.assertEqual((scan, traffic, tls), before)

    def test_as_of_changes_only_time_dependent_fields(self):
        later = AS_OF + timedelta(days=100)
        first = analyze(real_scan(), real_traffic(), real_tls(), AS_OF)
        second = analyze(real_scan(), real_traffic(), real_tls(), later)

        self.assertEqual(first["scan"], second["scan"])
        self.assertEqual(first["traffic"], second["traffic"])
        self.assertEqual(
            first["tls"]["certificate"]["days_remaining"]
            - second["tls"]["certificate"]["days_remaining"],
            100,
        )


if __name__ == "__main__":
    unittest.main()
