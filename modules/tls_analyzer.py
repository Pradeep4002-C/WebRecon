"""Collect TLS evidence from an authorized, literal execution destination."""

import re
import subprocess
from datetime import datetime, timezone

from config import TLS_PORT
import core.execution
from core.execution import (
    ExecutionAuthorizationError,
    current_authoritative_policy,
    pinned_execution_targets,
    run_authorized_subprocess,
)
from models import AuthorizationCapability, AuthorizationDecision, ScopePolicy


_VERSION_FLAGS = {"TLS 1.2": ("-tls1_2", "TLSv1.2"), "TLS 1.3": ("-tls1_3", "TLSv1.3")}
_PEM = re.compile(r"^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+"
                  r"-----END CERTIFICATE-----$", re.MULTILINE)
_PRIMARY_NEGOTIATION = re.compile(
    r"^(?:New|Reused), ((?:TLS|SSL)v[\d.]+), Cipher is ([\w-]+)$", re.MULTILINE
)
_CERTIFICATE_FIELDS = {
    "subject": r"^subject\s*=\s*(.+)$",
    "issuer": r"^issuer\s*=\s*(.+)$",
    "valid_from": r"^notBefore=(.+)$",
    "valid_until": r"^notAfter=(.+)$",
    "serial_number": r"^serial=(.+)$",
    "sha256_fingerprint": r"^sha256 Fingerprint=(.+)$",
    "public_key_algorithm": r"^ +Public Key Algorithm: (\S+)$",
    "public_key_bits": r"^ +Public-Key: \((\d+) bit\)",
    "signature_algorithm": r"^ +Signature Algorithm: (.+)$",
    "subject_alt_name": r"^ +X509v3 Subject Alternative Name:[^\n]*\n +([^\n]+)",
    "certificate_authority": r"^ +X509v3 Basic Constraints:[^\n]*\n +CA:(TRUE|FALSE)\b",
}
_FAILURES = {
    "timeout": "The TLS attempt timed out.",
    "refused": "The connection was refused.",
    "non_tls": "The peer response could not be interpreted as TLS.",
    "protocol_rejected": "The peer returned a protocol-version alert.",
    "handshake_failed": "The TLS handshake did not complete.",
    "tool_unavailable": "OpenSSL is not installed.",
    "not_authorized": "A valid target authorization is required.",
}


def resolve_executable(name: str):
    return core.execution.resolve_executable(name)


def _field(pattern: str, output: str) -> str | None:
    match = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
    return match.group(1).strip() if match else None


def _connection_arguments(pinned_ip: str, requested_host: str, port: int) -> list[str]:
    connect_ip = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    arguments = ["-connect", f"{connect_ip}:{port}"]
    if requested_host != pinned_ip:
        arguments.extend(["-servername", requested_host, "-verify_hostname", requested_host])
    else:
        arguments.extend(["-noservername", "-verify_ip", pinned_ip])
    return arguments


def _attempt(run, connection_args, flags=()):
    try:
        result = run(["s_client", *connection_args, *flags], "")
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except FileNotFoundError:
        return None, "tool_unavailable"
    except ExecutionAuthorizationError:
        return None, "not_authorized"

    if result.returncode == 0:
        return result, None
    diagnostic = result.stderr.lower()
    if "connection refused" in diagnostic:
        return None, "refused"
    if "alert protocol version" in diagnostic:
        return None, "protocol_rejected"
    if any(message in diagnostic for message in (
        "wrong version number", "packet length too long", "record layer failure",
    )):
        return None, "non_tls"
    return None, "handshake_failed"


def _probe(run, connection_args, version):
    flag, expected = _VERSION_FLAGS[version]
    result, reason = _attempt(run, connection_args, (flag, "-brief"))
    protocol = cipher = None
    if result is not None and re.search(r"^CONNECTION ESTABLISHED$", result.stderr, re.MULTILINE):
        protocol = _field(r"^Protocol version: (\S+)$", result.stderr)
        cipher = _field(r"^Ciphersuite: (\S+)$", result.stderr)
    supported = protocol == expected and bool(cipher) and cipher != "(NONE)"
    return {
        "version": version,
        "supported": supported,
        "protocol": protocol if supported else None,
        "cipher": cipher if supported else None,
        "reason": None if supported else reason or "handshake_failed",
    }


def _certificate_identity(run, pem, target, dns):
    # OpenSSL handles SAN precedence, wildcards and DNS common-name fallback.
    # For an IP literal OpenSSL checks IP SANs, with no CN fallback.
    option, label = ("-checkhost", "Hostname") if dns else ("-checkip", "IP")
    try:
        result = run(["x509", "-noout", option, target], pem)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return "unknown"
    answer = result.stdout.strip()
    if result.returncode == 0 and answer == f"{label} {target} does match certificate":
        return "match"
    if answer == f"{label} {target} does NOT match certificate":
        return "mismatch"
    return "unknown"


def analyze_tls(
    decision: AuthorizationCapability | AuthorizationDecision | None,
    policy: ScopePolicy,
    *,
    port: int = TLS_PORT,
):
    """Capture the leaf and negotiated parameters from the same handshake."""
    try:
        authoritative = current_authoritative_policy()
        addresses, target = pinned_execution_targets(decision, authoritative, module="tls", ports=(port,))
    except ExecutionAuthorizationError:
        return {"success": False, "error": _FAILURES["not_authorized"]}

    if len(addresses) != 1:
        return {"success": False, "error": "TLS analysis requires exactly one authorized address."}

    address = addresses[0]
    openssl = resolve_executable("openssl")
    collected_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    connection = {
        "host": target, "destination_ip": address, "port": port, "connected": False,
        "protocol": None, "cipher": None,
    }

    def failure(reason, message=None):
        return {
            "success": False, "error": message or _FAILURES[reason],
            "failure_reason": reason, "connection": connection, "collected_at": collected_at,
        }

    if openssl is None:
        return failure("tool_unavailable")

    def run(args, input_text):
        return run_authorized_subprocess(
            decision, authoritative, module="tls", ports=(port,),
            args=[openssl, *args], input=input_text, timeout=10,
        )

    connection_args = _connection_arguments(address, target, port)
    result, reason = _attempt(run, connection_args, ("-showcerts", "-check_ss_sig"))
    if result is None:
        return failure(reason)

    # Read only OpenSSL's initial handshake report. TLS 1.2 output may include
    # session secrets, so the complete s_client transcript is never persisted.
    verify = re.search(r"^\s*Verify return code: (\d+) \(([^\r\n]*)\)", result.stdout, re.MULTILINE)
    transcript = result.stdout[:verify.end()] if verify else ""
    negotiation = _PRIMARY_NEGOTIATION.search(transcript)
    if negotiation is None:
        return failure("handshake_failed")

    protocol, cipher = negotiation.groups()
    connection.update(connected=True, connected_ip=address, protocol=protocol, cipher=cipher)
    code = int(verify.group(1))
    connection.update(
        peer_verification="verified" if code == 0 else "failed",
        verification_code=code,
        verification_detail=verify.group(2),
    )

    leaf = _PEM.search(transcript, 0, negotiation.start())
    if leaf is None:
        return failure("certificate_unavailable", "The TLS peer did not supply a leaf certificate.")

    pem = leaf.group() + "\n"
    try:
        parsed = run([
            "x509", "-noout", "-subject", "-issuer", "-dates", "-serial",
            "-fingerprint", "-sha256", "-text",
        ], pem)
        if parsed.returncode != 0:
            return failure("certificate_unavailable", "OpenSSL could not parse the peer certificate.")
        certificate = {name: _field(pattern, parsed.stdout) for name, pattern in _CERTIFICATE_FIELDS.items()}
        if not certificate["sha256_fingerprint"]:
            return failure("certificate_unavailable", "OpenSSL did not return the peer certificate fingerprint.")

        certificate["identity"] = _certificate_identity(run, pem, target, target != address)
        # Verification code 18 is OpenSSL's self-signed leaf result. Equal
        # issuer/subject alone only means self-issued.
        certificate["self_signed"] = True if code == 18 else None

        probes = [_probe(run, connection_args, version) for version in _VERSION_FLAGS]
    except ExecutionAuthorizationError:
        return failure("not_authorized")
    except subprocess.TimeoutExpired:
        return failure("timeout")
    except FileNotFoundError:
        return failure("tool_unavailable")

    return {
        "success": True,
        "certificate_source": "live",
        "certificate": certificate,
        "connection": connection,
        "protocol_tests": probes,
        "collected_at": collected_at,
        "raw_certificate": parsed.stdout,
        "error": None,
    }
