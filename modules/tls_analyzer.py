import subprocess
import re
from pathlib import Path


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
CERT_FILE = BASE_DIR / "certs" / "server.crt"


def test_tls_version(host, port, version):

    flag = {
        "TLS 1.2": "-tls1_2",
        "TLS 1.3": "-tls1_3"
    }

    try:

        result = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect", f"{host}:{port}",
                "-servername", "localhost",
                flag[version],
                "-brief"
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=10
        )

        output = result.stdout + "\n" + result.stderr

        protocol = re.search(
            r"Protocol version:\s*(.+)",
            output
        )

        cipher = re.search(
            r"Ciphersuite:\s*(.+)",
            output
        )

        supported = bool(protocol and cipher)

        return {
            "version": version,
            "supported": supported,
            "protocol": protocol.group(1).strip() if protocol else "Not supported",
            "cipher": cipher.group(1).strip() if cipher else "None"
        }

    except subprocess.TimeoutExpired:

        return {
            "version": version,
            "supported": False,
            "protocol": "Timeout",
            "cipher": "Unknown"
        }


def analyze_tls(host="127.0.0.1", port=8443):

    try:

        # --------------------------------
        # 1. Inspect TLS certificate
        # --------------------------------

        certificate_result = subprocess.run(
            [
                "openssl",
                "x509",
                "-in", str(CERT_FILE),
                "-noout",
                "-subject",
                "-issuer",
                "-dates",
                "-serial",
                "-fingerprint",
                "-sha256",
                "-text"
            ],
            capture_output=True,
            text=True,
            timeout=10
        )

        if certificate_result.returncode != 0:

            return {
                "success": False,
                "error": certificate_result.stderr.strip()
            }

        cert_output = certificate_result.stdout

        subject = re.search(r"subject=(.*)", cert_output)
        issuer = re.search(r"issuer=(.*)", cert_output)

        not_before = re.search(r"notBefore=(.*)", cert_output)
        not_after = re.search(r"notAfter=(.*)", cert_output)

        serial = re.search(r"serial=(.*)", cert_output)

        fingerprint = re.search(
            r"sha256 Fingerprint=(.*)",
            cert_output,
            re.IGNORECASE
        )

        key_size = re.search(
            r"Public-Key: \((\d+) bit\)",
            cert_output
        )

        signature = re.search(
            r"Signature Algorithm: ([^\n]+)",
            cert_output
        )

        san = re.search(
            r"X509v3 Subject Alternative Name:\s*\n\s*([^\n]+)",
            cert_output
        )

        ca = re.search(r"CA:(TRUE|FALSE)", cert_output)

        certificate = {
            "subject": subject.group(1).strip() if subject else "Unknown",
            "issuer": issuer.group(1).strip() if issuer else "Unknown",
            "valid_from": not_before.group(1).strip() if not_before else "Unknown",
            "valid_until": not_after.group(1).strip() if not_after else "Unknown",
            "serial_number": serial.group(1).strip() if serial else "Unknown",
            "sha256_fingerprint": fingerprint.group(1).strip() if fingerprint else "Unknown",
            "public_key_bits": key_size.group(1) if key_size else "Unknown",
            "signature_algorithm": signature.group(1).strip() if signature else "Unknown",
            "subject_alt_name": san.group(1).strip() if san else "Not found",
            "certificate_authority": ca.group(1) if ca else "Unknown",
            "self_signed": (
                subject.group(1).strip() == issuer.group(1).strip()
                if subject and issuer else None
            )
        }

        # --------------------------------
        # 2. Inspect default TLS connection
        # --------------------------------

        connection_result = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect", f"{host}:{port}",
                "-servername", "localhost",
                "-brief"
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=10
        )

        connection_output = (
            connection_result.stdout + "\n" +
            connection_result.stderr
        )

        protocol = re.search(
            r"Protocol version:\s*(.+)",
            connection_output
        )

        cipher = re.search(
            r"Ciphersuite:\s*(.+)",
            connection_output
        )

        connection = {
            "host": host,
            "port": port,
            "connected": bool(protocol and cipher),
            "protocol": protocol.group(1).strip() if protocol else "Unknown",
            "cipher": cipher.group(1).strip() if cipher else "Unknown"
        }

        # --------------------------------
        # 3. Test TLS protocol compatibility
        # --------------------------------

        protocol_tests = [
            test_tls_version(host, port, "TLS 1.2"),
            test_tls_version(host, port, "TLS 1.3")
        ]

        return {
            "success": True,
            "certificate": certificate,
            "connection": connection,
            "protocol_tests": protocol_tests,
            "raw_certificate": cert_output,
            "raw_connection": connection_output,
            "error": None
        }

    except subprocess.TimeoutExpired:

        return {
            "success": False,
            "error": "TLS analysis timed out."
        }

    except FileNotFoundError:

        return {
            "success": False,
            "error": "OpenSSL is not installed."
        }
