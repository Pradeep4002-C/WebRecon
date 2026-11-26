"""Shared test fixtures for the analysis, findings and assessment tests.

Provenance
----------
These fixtures are modelled on the assessment you ran on 2026-11-19, adapted
to the collectors as they exist now:

* The Nmap port table and service strings, the certificate fields and TLS
  probe results, and the TCP/HTTP/TLS packet counts (TCP 54, HTTP 4,
  HTTPS 12) come from that run's report.
* That run also captured 4 DNS packets. The current ``traffic.py`` filters
  on ``tcp`` only, so the fixture has none; DNS-bearing captures are
  covered by dedicated tests instead.
* The current ``scanner.py`` passes ``-n``, so Nmap prints a bare IP
  address with no hostname; the fixture uses that form.
* The Nmap banner (version, timestamp, latency, duration), the full OpenSSL
  text dump, serial number, fingerprint and individual packets are
  SYNTHETIC. The report did not contain them, so they are generated
  deterministically here to be consistent with the real counts.

Each ``real_*`` helper returns a fresh deep copy, so tests can mutate freely.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone


# "Today" for the fixture assessment: the certificate is valid until
# 2027-11-19, so on this date it is valid with roughly a year remaining.
AS_OF = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)

NMAP_OUTPUT = """\
Starting Nmap 7.98 ( https://nmap.org ) at 2026-11-19 10:22 -0500
Nmap scan report for 127.0.0.1
Host is up (0.000041s latency).

PORT     STATE SERVICE  VERSION
5000/tcp open  http     Werkzeug httpd 3.1.9 (Python 3.14.7)
8000/tcp open  http     SimpleHTTPServer 0.6 (Python 3.14.7)
8443/tcp open  ssl/http SimpleHTTPServer 0.6 (Python 3.14.7)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 12.47 seconds
"""

RAW_CERTIFICATE = """\
subject=CN = localhost
issuer=CN = localhost
notBefore=Nov 19 14:53:20 2026 GMT
notAfter=Nov 19 14:53:20 2027 GMT
Certificate:
    Data:
        Version: 3 (0x2)
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN = localhost
        Validity
            Not Before: Nov 19 14:53:20 2026 GMT
            Not After : Nov 19 14:53:20 2027 GMT
        Subject: CN = localhost
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
                Exponent: 65537 (0x10001)
        X509v3 extensions:
            X509v3 Subject Alternative Name:
                DNS:localhost, IP Address:127.0.0.1
            X509v3 Basic Constraints: critical
                CA:FALSE
    Signature Algorithm: sha256WithRSAEncryption
"""


def _packet_list() -> list[dict[str, object]]:
    """54 TCP-based packets: 4 HTTP, 12 TLS and 38 plain TCP."""

    packets: list[dict[str, object]] = []

    def add(source: str, destination: str, protocol: str, info: str) -> None:
        packets.append({
            "number": str(len(packets) + 1),
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "info": info,
        })

    # Four connections: two to the HTTP target (8000), two to HTTPS (8443).
    filler_per_connection = [4, 4, 3, 3]
    connections = [
        (49152, 8000), (49154, 8000), (49156, 8443), (49158, 8443),
    ]

    for (client_port, server_port), filler in zip(
        connections, filler_per_connection
    ):
        def tcp(flags: str, outbound: bool = True) -> None:
            src, dst = (
                (client_port, server_port) if outbound
                else (server_port, client_port)
            )
            add(
                "127.0.0.1", "127.0.0.1", "TCP",
                f"{src} \u2192 {dst} {flags} Seq=0 Ack=1 Win=65495 Len=0",
            )

        tcp("[SYN]")
        tcp("[SYN, ACK]", outbound=False)
        tcp("[ACK]")

        if server_port == 8000:
            add("127.0.0.1", "127.0.0.1", "HTTP", "GET / HTTP/1.1")
            add(
                "127.0.0.1", "127.0.0.1", "HTTP",
                "HTTP/1.0 200 OK (text/html)",
            )
        else:
            for info in (
                "Client Hello (SNI=localhost)",
                "Server Hello, Change Cipher Spec, Application Data",
                "Application Data, Application Data",
                "Application Data",
                "Application Data",
                "Alert (Level: Warning, Description: Close Notify)",
            ):
                add("127.0.0.1", "127.0.0.1", "TLSV1.3", info)

        for _ in range(filler):
            tcp("[ACK]", outbound=False)

        tcp("[FIN, ACK]")
        tcp("[FIN, ACK]", outbound=False)
        tcp("[ACK]")

    return packets


def real_scan() -> dict[str, object]:
    return {"success": True, "output": NMAP_OUTPUT, "error": ""}


def real_traffic() -> dict[str, object]:
    packets = _packet_list()

    return {
        "success": True,
        "packet_count": len(packets),
        "protocol_counts": {"DNS": 0, "TCP": 54, "HTTP": 4, "HTTPS": 12},
        "http_requests": ["GET / HTTP/1.1", "GET / HTTP/1.1"],
        "http_responses": [
            "HTTP/1.0 200 OK (text/html)",
            "HTTP/1.0 200 OK (text/html)",
        ],
        "dns_queries": [],
        "dns_responses": [],
        "packets": packets,
        "output": "(raw tshark output)",
        "error": None,
    }


def real_tls() -> dict[str, object]:
    return {
        "success": True,
        "certificate_source": "live",
        "certificate": {
            "subject": "CN = localhost",
            "issuer": "CN = localhost",
            "valid_from": "Nov 19 14:53:20 2026 GMT",
            "valid_until": "Nov 19 14:53:20 2027 GMT",
            "serial_number": "6B35A0E1C2D94F7A8B3E5D0C1F2A4B6C7D8E9F01",
            "sha256_fingerprint": (
                "73:AA:0F:21:5C:9E:44:B8:12:D6:7F:03:AB:90:E1:5D:"
                "28:C4:6A:39:F0:1B:8E:72:D5:4C:A3:09:6E:B1:F7:25"
            ),
            "public_key_bits": "2048",
            "signature_algorithm": "sha256WithRSAEncryption",
            "subject_alt_name": "DNS:localhost, IP Address:127.0.0.1",
            "certificate_authority": "FALSE",
            "self_signed": True,
        },
        "connection": {
            "host": "127.0.0.1",
            "port": 8443,
            "connected": True,
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
        },
        "protocol_tests": [
            {
                "version": "TLS 1.2",
                "supported": True,
                "protocol": "TLSv1.2",
                "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
            },
            {
                "version": "TLS 1.3",
                "supported": True,
                "protocol": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
            },
        ],
        "raw_certificate": RAW_CERTIFICATE,
        "raw_connection": "(raw s_client output)",
        "error": None,
    }


def real_inputs() -> tuple[dict, dict, dict]:
    """Return fresh (scan, traffic, tls) results for the fixture run."""

    return real_scan(), real_traffic(), real_tls()


def clone(value):
    return copy.deepcopy(value)


def empty_nmap_xml(total=1, ports="5000,8000,8443"):
    """A completed test run with no reachable hosts."""
    return (
        '<nmaprun scanner="nmap" version="7.98">'
        f'<scaninfo protocol="tcp" services="{ports}"/>'
        '<runstats><finished exit="success"/>'
        f'<hosts up="0" down="{total}" total="{total}"/></runstats></nmaprun>'
    )
