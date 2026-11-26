"""WebRecon findings engine.

This is the single source of truth for security findings. Both the dashboard
API and the PDF report render what this module produces; neither keeps its own
rules, severities or wording.

Design rules
------------
* Only a check with direct evidence in the collected data produces a
  *finding*, and only findings carry a severity.
* Facts that are context rather than weaknesses (cleartext HTTP on a loopback
  address, a self-signed certificate, TLS 1.3 not being offered, captured
  traffic) are *observations* and never carry a severity.
* A check that could not be evaluated is ``inconclusive`` or ``not_run``. A
  capability WebRecon does not have is a ``coverage gap``. Neither is ever
  presented as a vulnerability, and neither is ever presented as secure.
* No risk score or grade is calculated.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from modules.analysis import MODULE_LABELS, is_loopback_address


ENGINE_VERSION = "1.2.3"

EXPIRY_WARNING_DAYS = 30
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224

CLEARTEXT_HTTP_SERVICES = frozenset({"http", "http-alt", "http-proxy"})
DEPRECATED_PROTOCOLS = frozenset(
    {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}
)
MODERN_PROTOCOL_RE = re.compile(r"^tlsv1\.[23]$")
WEAK_SIGNATURE_RE = re.compile(r"(md2|md4|md5|sha-?1)(?!\d)", re.IGNORECASE)
STRONG_SIGNATURE_RE = re.compile(
    r"(sha-?(224|256|384|512)|sha3|ed25519|ed448)", re.IGNORECASE
)

SEVERITY_NOTE = (
    "Severity is a WebRecon classification of the implemented checks. It is "
    "not a CVSS score, and no overall risk score or grade is calculated."
)

SEVERITY_SCALE = (
    {
        "key": "high",
        "label": "High",
        "rank": 4,
        "definition": (
            "A confirmed weakness that materially undermines the "
            "confidentiality, integrity or availability of the assessed "
            "service and should be addressed first."
        ),
    },
    {
        "key": "medium",
        "label": "Medium",
        "rank": 3,
        "definition": (
            "A confirmed weakness that reduces security assurance or "
            "increases risk and should be planned for remediation."
        ),
    },
    {
        "key": "low",
        "label": "Low",
        "rank": 2,
        "definition": (
            "A confirmed minor weakness or hardening gap with limited "
            "impact."
        ),
    },
    {
        "key": "info",
        "label": "Info",
        "rank": 1,
        "definition": (
            "A confirmed, factual item with no direct security impact on "
            "its own, provided for awareness."
        ),
    },
)

SEVERITY_RANK = {item["key"]: item["rank"] for item in SEVERITY_SCALE}

STATUS_DEFINITIONS = {
    "confirmed": {
        "label": "Confirmed",
        "definition": (
            "The collected data shows the issue. Reported as a finding with "
            "a severity."
        ),
    },
    "observed": {
        "label": "Observed",
        "definition": (
            "A notable fact was recorded. It is context, not a confirmed "
            "vulnerability, and carries no severity."
        ),
    },
    "passed": {
        "label": "No issue detected",
        "definition": (
            "The check ran and found no issue. This applies only to what the "
            "check examines; it does not mean the target is secure."
        ),
    },
    "inconclusive": {
        "label": "Inconclusive",
        "definition": (
            "The check ran but could not reach a conclusion, for example "
            "because data was missing, a test timed out or a module failed."
        ),
    },
    "not_run": {
        "label": "Not run",
        "definition": "The module this check depends on has not been run.",
    },
    "not_tested": {
        "label": "Not tested",
        "definition": (
            "WebRecon does not test this. Absence of a finding says nothing "
            "about it."
        ),
    },
}

CHECK_STATUSES = frozenset(
    {"confirmed", "observed", "passed", "inconclusive", "not_run"}
)
OBSERVATION_CATEGORIES = frozenset({"observation", "trust_limitation"})

Evidence = tuple[tuple[str, str], ...]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


def _evidence_to_list(evidence: Evidence) -> list[dict[str, str]]:
    return [{"label": label, "value": value} for label, value in evidence]


@dataclass(frozen=True, slots=True)
class Finding:
    """A confirmed issue with a severity."""

    id: str
    module: str
    severity: str
    title: str
    description: str
    evidence: Evidence
    recommendation: str
    verification: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": _evidence_to_list(self.evidence),
            "recommendation": self.recommendation,
            "verification": self.verification,
        }


@dataclass(frozen=True, slots=True)
class Observation:
    """A notable fact that is context rather than a confirmed weakness."""

    id: str
    module: str
    category: str
    title: str
    description: str
    implication: str
    guidance: str
    evidence: Evidence

    def __post_init__(self) -> None:
        if self.category not in OBSERVATION_CATEGORIES:
            raise ValueError(f"Unknown category: {self.category!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "implication": self.implication,
            "guidance": self.guidance,
            "evidence": _evidence_to_list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class Outcome:
    """The result of evaluating one check.

    The constructor enforces the central honesty rule: only a ``confirmed``
    outcome may carry a finding (and therefore a severity), and only an
    ``observed`` outcome may carry an observation.
    """

    status: str
    detail: str
    finding: Finding | None = None
    observation: Observation | None = None

    def __post_init__(self) -> None:
        if self.status not in CHECK_STATUSES:
            raise ValueError(f"Unknown check status: {self.status!r}")

        if not self.detail:
            raise ValueError("An outcome needs a detail sentence.")

        if (self.status == "confirmed") != (self.finding is not None):
            raise ValueError("Only confirmed outcomes carry a finding.")

        if (self.status == "observed") != (self.observation is not None):
            raise ValueError("Only observed outcomes carry an observation.")


@dataclass(frozen=True, slots=True)
class CheckDefinition:
    id: str
    module: str
    title: str
    evaluate: Callable[[Mapping[str, Any]], Outcome]


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_PASSED = "No issue detected by this check."


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return singular if count == 1 else (plural or singular + "s")


def _is_multi_host(ports: list[Mapping[str, Any]]) -> bool:
    return len({
        (item.get("host_address"), item.get("host_name")) for item in ports
    }) > 1


def _port_label(port: Mapping[str, Any], multi_host: bool) -> str:
    """Label a port, prefixing its host only when several hosts are shown."""

    label = f"{port['port']}/{port['protocol']}"
    address = port.get("host_address") or port.get("host_name")

    if multi_host and address:
        return f"{address} {label}"

    return label


def _ports_text(ports: list[Mapping[str, Any]]) -> str:
    multi_host = _is_multi_host(ports)

    return ", ".join(_port_label(item, multi_host) for item in ports)


def _probe_reason_text(reason: str | None) -> str:
    """Describe why a TLS version probe was inconclusive."""

    return {
        "timeout": "timed out",
        "refused": "could not connect because the connection was refused",
        "non_tls": "did not receive a recognizable TLS response",
        "handshake_failed": (
            "could not be evaluated because the TLS handshake failed"
        ),
        "not_authorized": "was not authorized",
        "tool_unavailable": (
            "could not run because OpenSSL is not installed"
        ),
    }.get(reason or "", "returned a result that was not recognised")


def _service_text(port: Mapping[str, Any]) -> str:
    version = port.get("version")

    if version:
        return f"{port['service']} ({version})"

    return str(port["service"])


def _gate(analysis: Mapping[str, Any], module: str) -> Outcome | None:
    """Return an outcome when a module cannot support its checks."""

    section = analysis.get(module) or {}
    state = section.get("state", "not_run")
    label = MODULE_LABELS[module]

    if state == "not_run":
        return Outcome("not_run", f"{label} has not been run.")

    if state == "failed":
        error = section.get("error")
        suffix = f": {error}" if error else "."
        return Outcome("inconclusive", f"{label} did not complete{suffix}")

    return None


def _scan_gate(analysis: Mapping[str, Any]) -> Outcome | None:
    gate = _gate(analysis, "scan")

    if gate:
        return gate

    scan = analysis["scan"]

    if not scan.get("parsed"):
        return Outcome(
            "inconclusive",
            "The Nmap output could not be parsed, so the services it "
            "reported could not be evaluated.",
        )

    hosts = scan.get("hosts", [])

    if not hosts:
        if scan.get("hosts_up") == 0 or scan.get("down_notice"):
            return Outcome(
                "inconclusive",
                "Nmap reported no hosts up, so no services were evaluated.",
            )

        return Outcome(
            "inconclusive",
            "Nmap did not report any host, so no services were evaluated.",
        )

    if all(host.get("up") is False for host in hosts):
        return Outcome(
            "inconclusive",
            "Nmap reported the host as down, so no services were evaluated.",
        )

    return None


def _certificate(
    analysis: Mapping[str, Any],
) -> tuple[Mapping[str, Any] | None, Outcome | None]:
    gate = _gate(analysis, "tls")

    if gate:
        return None, gate

    certificate = analysis["tls"].get("certificate")

    if certificate is None:
        return None, Outcome(
            "inconclusive",
            "The TLS analysis returned no certificate information.",
        )

    if analysis["tls"].get("certificate_source") != "live":
        return None, Outcome("inconclusive", "The stored certificate lacks live target provenance.")

    return certificate, None


def _certificate_source(analysis: Mapping[str, Any]) -> tuple[str, str]:
    tls = analysis["tls"]
    connection = tls.get("connection") or {}
    return ("Source", f"Leaf presented by {connection.get('host') or 'the target'} "
            f"at {connection.get('connected_ip') or 'an unrecorded address'}")


def _connection(
    analysis: Mapping[str, Any],
) -> tuple[Mapping[str, Any] | None, Outcome | None]:
    gate = _gate(analysis, "tls")

    if gate:
        return None, gate

    connection = analysis["tls"].get("connection")

    if not connection or not connection.get("connected"):
        return None, Outcome(
            "inconclusive",
            "The TLS handshake with the target did not complete, so this "
            "check could not be evaluated against the live service.",
        )

    return connection, None


# ---------------------------------------------------------------------------
# TLS checks
# ---------------------------------------------------------------------------


def _check_self_signed(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)

    if gate:
        return gate

    value = certificate["self_signed"]

    if value is None:
        return Outcome(
            "inconclusive",
            "The collected evidence does not establish whether the leaf is self-signed.",
        )

    if value is False:
        return Outcome(
            "passed",
            "The certificate subject and issuer differ, so it is not "
            "self-signed. WebRecon did not validate the chain to a trusted "
            "root.",
        )

    scope = certificate["san_all_loopback"]

    if scope is True:
        context = (
            "The certificate names only loopback identities (localhost or "
            "loopback addresses), which is consistent with local "
            "development or lab use."
        )
    elif scope is False:
        context = (
            "The certificate names identities beyond loopback, so clients "
            "other than the local machine may be expected to trust it."
        )
    else:
        context = (
            "The certificate's subject alternative names could not be used "
            "to determine its intended scope."
        )

    alt_names = ", ".join(
        f"{entry['type']}:{entry['value']}"
        for entry in certificate["subject_alt_names"]
    ) or "None found"

    observation = Observation(
        id="WR-TLS-01",
        module="tls",
        category="trust_limitation",
        title="Certificate is self-signed and not chained to a trusted CA",
        description=(
            "OpenSSL reported a self-signed leaf. Clients that have not been configured to trust "
            "this specific certificate cannot verify the server's identity "
            "through a certificate authority chain and will typically show "
            "a trust warning. " + context
        ),
        implication=(
            "This is a certificate trust limitation, not a confirmed "
            "vulnerability. Encryption of the connection is not affected by "
            "the certificate being self-signed; what is missing is "
            "third-party assurance of who the server is. Where the "
            "certificate is distributed to, and explicitly trusted by, the "
            "clients that need it, a self-signed certificate is an accepted "
            "arrangement. Where clients cannot be configured that way, users "
            "may learn to click through warnings, which weakens protection "
            "against impersonation."
        ),
        guidance=(
            "Use a certificate issued by a trusted public or internal CA "
            "for production, or for any environment where clients cannot be "
            "configured to trust this certificate explicitly. For local "
            "labs, trust or pin the certificate on the clients that need it."
        ),
        evidence=(
            ("Subject", certificate["subject"] or "Not available"),
            ("Issuer", certificate["issuer"] or "Not available"),
            ("Subject alternative names", alt_names),
            _certificate_source(analysis),
        ),
    )

    return Outcome(
        "observed",
        "The certificate is self-signed. Recorded as a trust limitation, not "
        "as a vulnerability.",
        observation=observation,
    )


def _check_ca_flag(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)

    if gate:
        return gate

    value = certificate["ca"]

    if value is None:
        return Outcome(
            "inconclusive",
            "The certificate's CA flag could not be determined.",
        )

    if value is False:
        return Outcome("passed", "Basic Constraints reports CA:FALSE.")

    finding = Finding(
        id="WR-TLS-02",
        module="tls",
        severity="medium",
        title="Server certificate is marked as a certificate authority",
        description=(
            "The certificate's Basic Constraints extension sets CA:TRUE. A "
            "server certificate normally sets CA:FALSE. A server "
            "certificate that is also a CA can be used to issue further "
            "certificates if its private key is compromised."
        ),
        evidence=(
            ("Basic Constraints", "CA:TRUE"),
            ("Subject", certificate["subject"] or "Not available"),
            _certificate_source(analysis),
        ),
        recommendation=(
            "Reissue the server certificate with CA:FALSE and keep "
            "CA-capable keys separate from the server."
        ),
        verification=(
            "Re-run the TLS Analyzer and confirm the certificate reports "
            "CA:FALSE."
        ),
    )

    return Outcome(
        "confirmed",
        "The server certificate is marked CA:TRUE.",
        finding=finding,
    )


def _check_key_strength(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)

    if gate:
        return gate

    algorithm = certificate["public_key_algorithm"]
    bits = certificate["public_key_bits"]

    if algorithm is None:
        return Outcome(
            "inconclusive",
            "The public key algorithm could not be determined.",
        )

    name = algorithm.lower()

    if name in {"ed25519", "ed448"}:
        return Outcome(
            "passed",
            f"The certificate uses an {algorithm} key, which has a fixed "
            "strength. " + _PASSED,
        )

    if "rsa" in name:
        kind, minimum = "RSA", MIN_RSA_BITS
    elif "ecpublickey" in name:
        kind, minimum = "elliptic-curve", MIN_EC_BITS
    else:
        return Outcome(
            "inconclusive",
            f"The key algorithm {algorithm} is not evaluated by this check.",
        )

    if bits is None:
        return Outcome(
            "inconclusive",
            f"The {kind} key size could not be determined.",
        )

    if bits >= minimum:
        return Outcome(
            "passed",
            f"The {bits}-bit {kind} key meets the {minimum}-bit minimum.",
        )

    finding = Finding(
        id="WR-TLS-03",
        module="tls",
        severity="high",
        title="Certificate uses a weak public key",
        description=(
            f"The certificate uses a {bits}-bit {kind} public key. Keys "
            f"below {minimum} bits are considered too weak to protect "
            "against modern attacks."
        ),
        evidence=(
            ("Key algorithm", algorithm),
            ("Key size", f"{bits} bits"),
            ("Minimum applied", f"{minimum} bits"),
            _certificate_source(analysis),
        ),
        recommendation=(
            "Generate a new key pair of adequate strength (for example RSA "
            "2048-bit or larger, or an ECDSA P-256 key) and reissue the "
            "certificate."
        ),
        verification=(
            "Re-run the TLS Analyzer and confirm the reported key size "
            "meets the minimum."
        ),
    )

    return Outcome(
        "confirmed",
        f"The {kind} key is {bits} bits, below the {minimum}-bit minimum.",
        finding=finding,
    )


def _check_validity(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)

    if gate:
        return gate

    state = certificate["validity_state"]

    if state == "unknown":
        return Outcome(
            "inconclusive",
            "The certificate validity dates could not be parsed.",
        )

    valid_from = certificate["valid_from"]
    valid_until = certificate["valid_until"]
    window = (
        ("Valid from", valid_from or "Not available"),
        ("Valid until", valid_until or "Not available"),
        _certificate_source(analysis),
    )

    if state == "expired":
        finding = Finding(
            id="WR-TLS-04",
            module="tls",
            severity="high",
            title="Certificate has expired",
            description=(
                f"The certificate's validity period ended on {valid_until}. "
                "Clients will reject or warn about an expired certificate, "
                "and it is no longer vouched for by its issuer."
            ),
            evidence=window,
            recommendation=(
                "Issue and deploy a renewed certificate, and monitor "
                "certificate expiry so renewal happens in advance."
            ),
            verification=(
                "Re-run the TLS Analyzer and confirm the validity period "
                "includes the assessment date."
            ),
        )
        return Outcome(
            "confirmed", "The certificate has expired.", finding=finding
        )

    if state == "not_yet_valid":
        finding = Finding(
            id="WR-TLS-04",
            module="tls",
            severity="medium",
            title="Certificate is not yet valid",
            description=(
                f"The certificate's validity period begins on {valid_from}, "
                "which is after the recorded validity check."
            ),
            evidence=window,
            recommendation=(
                "Check the server clock and the certificate's validity "
                "dates, or deploy a certificate that is currently valid."
            ),
            verification=(
                "Re-run the TLS Analyzer and confirm the validity period "
                "includes the assessment date."
            ),
        )
        return Outcome(
            "confirmed",
            "The certificate is not yet valid.",
            finding=finding,
        )

    remaining = certificate["seconds_remaining"]

    if remaining is not None and remaining <= EXPIRY_WARNING_DAYS * 86400:
        days = certificate["days_remaining"]
        finding = Finding(
            id="WR-TLS-04",
            module="tls",
            severity="low",
            title=f"Certificate expires within {EXPIRY_WARNING_DAYS} days",
            description=(
                f"The certificate is valid until {valid_until}, "
                f"{days} {_plural(days, 'day')} after the recorded validity check "
                f"(warning threshold: {EXPIRY_WARNING_DAYS} days)."
            ),
            evidence=window,
            recommendation=(
                "Renew the certificate before it expires and schedule "
                "renewals ahead of future expiry dates."
            ),
            verification=(
                "Re-run the TLS Analyzer and confirm the new expiry date."
            ),
        )
        return Outcome(
            "confirmed",
            f"The certificate expires within {EXPIRY_WARNING_DAYS} days.",
            finding=finding,
        )

    days = certificate["days_remaining"]

    return Outcome(
        "passed",
        f"The certificate is valid until {valid_until} ({days} "
        f"{_plural(days, 'day')} after the recorded validity check). {_PASSED}",
    )


def _check_signature(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)

    if gate:
        return gate

    algorithm = certificate["signature_algorithm"]

    if algorithm is None:
        return Outcome(
            "inconclusive",
            "The certificate signature algorithm could not be determined.",
        )

    if WEAK_SIGNATURE_RE.search(algorithm):
        finding = Finding(
            id="WR-TLS-05",
            module="tls",
            severity="medium",
            title="Certificate uses a weak signature algorithm",
            description=(
                f"The certificate is signed with {algorithm}, which relies "
                "on a hash function (MD5 or SHA-1) that is no longer "
                "considered collision-resistant."
            ),
            evidence=(
                ("Signature algorithm", algorithm),
                _certificate_source(analysis),
            ),
            recommendation=(
                "Reissue the certificate with a SHA-256 or stronger "
                "signature algorithm."
            ),
            verification=(
                "Re-run the TLS Analyzer and confirm the signature "
                "algorithm uses SHA-256 or stronger."
            ),
        )
        return Outcome(
            "confirmed",
            f"The certificate uses {algorithm}.",
            finding=finding,
        )

    if STRONG_SIGNATURE_RE.search(algorithm):
        return Outcome(
            "passed",
            f"The certificate is signed with {algorithm}. {_PASSED}",
        )

    return Outcome(
        "inconclusive",
        f"The signature algorithm {algorithm} is not evaluated by this "
        "check.",
    )


def _check_certificate_identity(analysis: Mapping[str, Any]) -> Outcome:
    certificate, gate = _certificate(analysis)
    if gate:
        return gate
    identity = certificate.get("identity")
    if identity == "match":
        return Outcome("passed", "The presented leaf matches the requested target identity.")
    if identity != "mismatch":
        return Outcome("inconclusive", "Certificate identity could not be determined.")
    target = (analysis["tls"].get("connection") or {}).get("host") or "Unknown"
    finding = Finding(
        id="WR-TLS-10", module="tls", severity="medium",
        title="Certificate does not match the requested target",
        description="OpenSSL found that the presented leaf does not match the requested hostname or IP.",
        evidence=(("Requested target", target), ("Leaf SHA-256", certificate["sha256_fingerprint"] or "Unavailable"),
                  _certificate_source(analysis)),
        recommendation="Serve a certificate with a subject alternative name matching the requested target.",
        verification="Repeat the TLS assessment and confirm that the presented leaf matches the target.",
    )
    return Outcome("confirmed", "The presented certificate does not match the requested target.", finding=finding)


def _check_deprecated_protocol(analysis: Mapping[str, Any]) -> Outcome:
    connection, gate = _connection(analysis)

    if gate:
        return gate

    protocol = connection["protocol"]

    if protocol is None:
        return Outcome(
            "inconclusive",
            "The negotiated protocol version could not be determined.",
        )

    name = protocol.lower()

    if name in DEPRECATED_PROTOCOLS:
        finding = Finding(
            id="WR-TLS-06",
            module="tls",
            severity="medium",
            title="Deprecated TLS protocol negotiated",
            description=(
                f"The default connection negotiated {protocol}. SSL 2.0, "
                "SSL 3.0, TLS 1.0 and TLS 1.1 have been formally deprecated "
                "by the IETF (RFC 6176, RFC 7568 and RFC 8996)."
            ),
            evidence=(
                ("Negotiated protocol", protocol),
                ("Cipher suite", connection["cipher"] or "Not available"),
                (
                    "Endpoint",
                    f"{connection['host']}:{connection['port']}",
                ),
            ),
            recommendation=(
                "Disable protocol versions below TLS 1.2 on the server."
            ),
            verification=(
                "Re-run the TLS Analyzer and confirm the default connection "
                "negotiates TLS 1.2 or TLS 1.3."
            ),
        )
        return Outcome(
            "confirmed",
            f"The default connection negotiated {protocol}.",
            finding=finding,
        )

    if MODERN_PROTOCOL_RE.match(name):
        return Outcome(
            "passed",
            f"The default connection negotiated {protocol}. {_PASSED}",
        )

    return Outcome(
        "inconclusive",
        f"The negotiated protocol {protocol} is not evaluated by this check.",
    )


def _version_probe(
    analysis: Mapping[str, Any], version: str
) -> tuple[Mapping[str, Any] | None, Outcome | None]:
    gate = _gate(analysis, "tls")

    if gate:
        return None, gate

    for item in analysis["tls"].get("protocols", []):
        if item["version"] == version:
            return item, None

    return None, Outcome(
        "inconclusive", f"No {version} test result was returned."
    )


def _version_observation(
    analysis: Mapping[str, Any],
    probe: Mapping[str, Any],
    version: str,
    check_id: str,
    title: str,
    implication: str,
    guidance: str,
) -> Observation:
    tls = analysis["tls"]
    others = [
        item for item in tls["supported_versions"] if item != version
    ]
    negotiated = ", ".join(others) if others else "none"
    connection = tls.get("connection") or {}

    return Observation(
        id=check_id,
        module="tls",
        category="observation",
        title=title,
        description=(
            f"The {version} probe did not complete a handshake. Other "
            f"tested versions that negotiated successfully: {negotiated}."
        ),
        implication=implication,
        guidance=guidance,
        evidence=(
            (f"{version} probe", probe["protocol"] or "Not negotiated"),
            (
                "Default connection protocol",
                connection.get("protocol") or "Not available",
            ),
            ("Versions that negotiated", negotiated),
        ),
    )


def _check_tls13(analysis: Mapping[str, Any]) -> Outcome:
    probe, gate = _version_probe(analysis, "TLS 1.3")

    if gate:
        return gate

    if probe["state"] == "supported":
        return Outcome("passed", f"TLS 1.3 negotiated. {_PASSED}")

    if probe["state"] == "inconclusive":
        reason = _probe_reason_text(probe["reason"])
        return Outcome("inconclusive", f"The TLS 1.3 probe {reason}.")

    observation = _version_observation(
        analysis,
        probe,
        "TLS 1.3",
        "WR-TLS-07",
        "TLS 1.3 probe was rejected" if probe["reason"] == "protocol_rejected" else "TLS 1.3 was not negotiated",
        (
            "This is an observation, not a vulnerability. TLS 1.2 is "
            "widely deployed and acceptable when configured with modern "
            "cipher suites, although WebRecon did not enumerate cipher "
            "suites (see the coverage gaps). Without TLS 1.3, clients "
            "cannot use its streamlined handshake or its removal of legacy "
            "cryptographic options."
        ),
        "Consider enabling TLS 1.3 if the server software supports it.",
    )

    return Outcome(
        "observed",
        "TLS 1.3 was not negotiated. Recorded as an observation, not as a "
        "vulnerability.",
        observation=observation,
    )


def _check_tls12(analysis: Mapping[str, Any]) -> Outcome:
    probe, gate = _version_probe(analysis, "TLS 1.2")

    if gate:
        return gate

    if probe["state"] == "supported":
        return Outcome("passed", f"TLS 1.2 negotiated. {_PASSED}")

    if probe["state"] == "inconclusive":
        reason = _probe_reason_text(probe["reason"])
        return Outcome("inconclusive", f"The TLS 1.2 probe {reason}.")

    observation = _version_observation(
        analysis,
        probe,
        "TLS 1.2",
        "WR-TLS-08",
        "TLS 1.2 probe was rejected" if probe["reason"] == "protocol_rejected" else "TLS 1.2 was not negotiated",
        (
            "This is an observation, not a vulnerability. A TLS 1.3-only "
            "configuration is a valid modern setup, but clients limited to "
            "TLS 1.2 or earlier will not be able to connect."
        ),
        (
            "Confirm that TLS 1.3-only support matches the clients that "
            "need to connect."
        ),
    )

    return Outcome(
        "observed",
        "TLS 1.2 was not negotiated. Recorded as an observation, not as a "
        "vulnerability.",
        observation=observation,
    )


def _check_handshake(analysis: Mapping[str, Any]) -> Outcome:
    gate = _gate(analysis, "tls")

    if gate:
        return gate

    connection = analysis["tls"].get("connection") or {}

    if connection.get("connected"):
        return Outcome(
            "passed",
            "A TLS handshake with the target completed successfully.",
        )

    return Outcome(
        "inconclusive",
        "The TLS handshake with the target did not complete. Protocol and "
        "live-connection checks could not be evaluated; this is an "
        "assessment limitation, not a confirmed vulnerability.",
    )


# ---------------------------------------------------------------------------
# Network scan checks
# ---------------------------------------------------------------------------


def _check_cleartext_http(analysis: Mapping[str, Any]) -> Outcome:
    gate = _scan_gate(analysis)

    if gate:
        return gate

    scan = analysis["scan"]
    candidates = [
        item
        for item in scan["open_ports"]
        if item["service"].lower() in CLEARTEXT_HTTP_SERVICES and not item.get("tunnel")
    ]
    confirmed = [item for item in candidates if not item["tentative"]]
    tentative = [item for item in candidates if item["tentative"]]

    if not confirmed:
        if tentative:
            return Outcome(
                "inconclusive",
                f"Service identification for port "
                f"{_ports_text(tentative)} was tentative, so it was not "
                "counted as cleartext HTTP.",
            )

        if scan.get("scan_format") == "nmap_xml" and any(
            item["service"] == "unknown" or item["tentative"] for item in scan["open_ports"]
        ):
            return Outcome("inconclusive", "Some open ports had no confirmed service identification.")

        return Outcome(
            "passed",
            f"No open port was identified as cleartext HTTP. {_PASSED}",
        )

    count = len(confirmed)
    multi_host = _is_multi_host(confirmed)
    ports = _ports_text(confirmed)
    classified = [
        (item, is_loopback_address(item["host_address"]))
        for item in confirmed
    ]
    exposed = [item for item, status in classified if status is False]
    undetermined = [item for item, status in classified if status is None]

    evidence = []

    for item, status in classified:
        scope = {
            True: "loopback",
            False: "not a loopback address",
            None: "address unknown",
        }[status]
        evidence.append((
            f"Port {_port_label(item, multi_host)}",
            f"{_service_text(item)} [{scope}]",
        ))

    if exposed:
        exposed_count = len(exposed)
        exposed_ports = ", ".join(
            _port_label(item, multi_host) for item in exposed
        )
        finding = Finding(
            id="WR-NET-01",
            module="scan",
            severity="low",
            title="Cleartext HTTP service reachable on a non-loopback address",
            description=(
                f"Service detection found {exposed_count} open "
                f"{_plural(exposed_count, 'port')} serving HTTP without TLS "
                f"({exposed_ports}) on a non-loopback address. "
                "Traffic to these services can be read or altered by "
                "parties on the network path."
            ),
            evidence=tuple(evidence),
            recommendation=(
                "Serve the application over HTTPS, or redirect HTTP to "
                "HTTPS, and restrict the plain HTTP listener if it is not "
                "required."
            ),
            verification=(
                "Re-run the Network Scanner and confirm the services are "
                "identified as HTTPS, or that the HTTP listeners are gone."
            ),
        )
        return Outcome(
            "confirmed",
            f"{exposed_count} cleartext HTTP "
            f"{_plural(exposed_count, 'service')} found on a non-loopback "
            "address.",
            finding=finding,
        )

    if not undetermined:
        implication = (
            "The affected addresses are loopback addresses, so this "
            "traffic does not leave the host and the exposure is limited "
            "to local processes. Cleartext HTTP is common for local "
            "development and lab services, so no severity is assigned."
        )
    else:
        implication = (
            "The address of at least one affected service could not be "
            "determined from the scan output, so network exposure was not "
            "assessed for it and no severity is assigned."
        )

    observation = Observation(
        id="WR-NET-01",
        module="scan",
        category="observation",
        title="Cleartext HTTP service detected",
        description=(
            f"Service detection identified {count} open "
            f"{_plural(count, 'port')} serving HTTP without TLS ({ports}). "
            "Cleartext HTTP does not protect traffic from being read or "
            "altered by anything on the network path."
        ),
        implication=implication,
        guidance=(
            "Serve the service over HTTPS, or redirect HTTP to HTTPS, "
            "before it is exposed beyond the local host."
        ),
        evidence=tuple(evidence),
    )

    return Outcome(
        "observed",
        f"{count} cleartext HTTP {_plural(count, 'service')} detected. "
        "Recorded as an observation; no severity is assigned.",
        observation=observation,
    )


def _check_banners(analysis: Mapping[str, Any]) -> Outcome:
    gate = _scan_gate(analysis)

    if gate:
        return gate

    disclosing = [
        item
        for item in analysis["scan"]["open_ports"]
        if item["version"] and (
            not item["tentative"] if analysis["scan"].get("scan_format") == "nmap_xml"
            else re.search(r"\d", item["version"])
        )
    ]

    if not disclosing:
        return Outcome(
            "passed",
            "No version strings were reported for open services. "
            + _PASSED,
        )

    count = len(disclosing)
    finding = Finding(
        id="WR-NET-02",
        module="scan",
        severity="info",
        title="Service banners disclose software and version information",
        description=(
            f"Service detection reported product and version strings for "
            f"{count} open {_plural(count, 'service')}. Version disclosure "
            "can help an observer match a service to known weaknesses; it "
            "is not a vulnerability by itself."
        ),
        evidence=tuple(
            (
                f"Port {_port_label(item, _is_multi_host(disclosing))}",
                " ".join(value for value in (item.get("product"), item["version"]) if value),
            )
            for item in disclosing
        ),
        recommendation=(
            "Where practical, suppress or generalise version banners, and "
            "keep the software patched regardless of what it discloses."
        ),
        verification=(
            "Re-run the Network Scanner and review the version column for "
            "the affected ports."
        ),
    )

    return Outcome(
        "confirmed",
        f"Version information was disclosed by {count} open "
        f"{_plural(count, 'service')}.",
        finding=finding,
    )


# ---------------------------------------------------------------------------
# Traffic checks (observations only)
# ---------------------------------------------------------------------------


def _traffic_gate(analysis: Mapping[str, Any]) -> Outcome | None:
    gate = _gate(analysis, "traffic")

    if gate:
        return gate

    if analysis["traffic"]["packet_count"] is None:
        return Outcome("inconclusive", "The captured packet count is unavailable.")
    if not analysis["traffic"]["packet_count"]:
        return Outcome(
            "inconclusive",
            "No packets were captured, so traffic could not be evaluated.",
        )

    return None


def _check_http_traffic(analysis: Mapping[str, Any]) -> Outcome:
    gate = _traffic_gate(analysis)

    if gate:
        return gate

    traffic = analysis["traffic"]
    http_count = traffic["protocol_counts"]["HTTP"]

    if http_count is None:
        return Outcome("inconclusive", "The capture did not report an HTTP protocol count.")

    if (http_count < 0 or http_count > traffic["packet_count"]
            or (not http_count and (traffic["http"]["requests"] or traffic["http"]["responses"]
                                    or any(row["protocol"] == "HTTP" for row in traffic["protocol_distribution"])))):
        return Outcome("inconclusive", "The HTTP protocol count conflicts with the capture evidence.")
    if not http_count:
        if traffic["state"] == "partial":
            return Outcome("inconclusive", "The incomplete capture did not record HTTP packets.")
        return Outcome(
            "passed", f"No HTTP packets were captured. {_PASSED}"
        )

    http = traffic["http"]
    evidence = [("HTTP packets", str(http_count))]
    for field, label in (("request_count", "HTTP requests"), ("response_count", "HTTP responses")):
        if http[field] is not None:
            evidence.append((label, str(http[field])))
    evidence.extend(
        ("Request", item["raw"]) for item in http["requests"][:5]
    )

    observation = Observation(
        id="WR-TRF-01",
        module="traffic",
        category="observation",
        title="Unencrypted HTTP traffic observed in the capture",
        description=(
            f"The capture contains {http_count} HTTP "
            f"{_plural(http_count, 'packet')}. "
            + traffic["capture_note"]
        ),
        implication=(
            "No severity is assigned. The capture shows that cleartext HTTP "
            "was used during the capture window, but its content was not "
            "inspected for sensitive data, and some packets may have been generated by "
            "WebRecon's own test requests."
        ),
        guidance=(
            "If real clients use these endpoints, serve them over HTTPS."
        ),
        evidence=tuple(evidence),
    )

    return Outcome(
        "observed",
        f"{http_count} HTTP {_plural(http_count, 'packet')} captured. "
        "Recorded as an observation; no severity is assigned.",
        observation=observation,
    )



def _http(analysis: Mapping[str, Any]) -> Mapping[str, Any] | None:
    http = analysis.get("http") if isinstance(analysis, Mapping) else None
    return http if isinstance(http, Mapping) else None


def _http_state(analysis: Mapping[str, Any], *, require_headers: bool = False) -> str:
    http = _http(analysis)
    if http is None:
        return "not_run"
    state = http.get("state")
    if state == "completed":
        status = http.get("status_code")
        if type(status) is not int or not 100 <= status <= 599:
            return "partial"
        if require_headers and not isinstance(http.get("headers"), Mapping):
            return "partial"
    return state if state in ("not_run", "completed", "failed", "partial") else "partial"


def _header_recorded(http: Mapping[str, Any], name: str) -> bool:
    headers = http.get("headers")
    return (isinstance(headers, Mapping) and name in headers
            and (headers[name] is None or isinstance(headers[name], str)))


def _check_http_redirect(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    http = _http(analysis) or {}
    final_url = http.get("final_url")
    redirects = http.get("redirects") if isinstance(http.get("redirects"), list) else []
    initial = str(http.get("initial_url") or "")

    for hop in redirects:
        if not isinstance(hop, Mapping) or hop.get("status_code") not in (301, 302, 303, 307, 308):
            continue
        source, destination = hop.get("source_url"), hop.get("url")
        if (isinstance(source, str) and source.startswith("https://")
                and isinstance(destination, str) and destination.startswith("http://")):
            detail = "The HTTPS response directed the client to a cleartext HTTP URL."
            return Outcome("confirmed", detail, finding=Finding(
                id="WR-HTTP-01", module="http", severity="medium", title="HTTPS redirects to HTTP",
                description=detail, evidence=(("Redirect source", source), ("Redirect destination", destination)),
                recommendation="Keep the redirect destination on HTTPS.",
                verification="Review the recorded redirects and confirm each destination uses HTTPS.",
            ))

    if state in {"failed", "partial"}:
        return Outcome(
            "inconclusive",
            "HTTP collection did not complete, so redirect behaviour could not be evaluated.",
        )

    if http.get("redirect_loop"):
        return Outcome(
            "confirmed",
            "The HTTP collector observed a redirect loop.",
            finding=Finding(
                id="WR-HTTP-01",
                module="http",
                severity="medium",
                title="HTTP redirect loop detected",
                description="The target returned a redirect loop during HTTP collection.",
                evidence=(("Final URL", str(final_url)), ("Redirects", str(len(redirects)))),
                recommendation="Correct the redirect configuration so clients reach a stable destination.",
                verification="Repeat the HTTP collection and confirm a single final response.",
            ),
        )

    if initial.startswith("http://") and isinstance(final_url, str) and final_url.startswith("https://"):
        return Outcome(
            "passed",
            f"HTTP requests redirect to HTTPS ({final_url}).",
        )

    if initial.startswith(("http://", "https://")) and isinstance(final_url, str) and final_url.startswith("http://"):
        downgrade = initial.startswith("https://")
        detail = ("The HTTPS request redirected to a cleartext HTTP response."
                  if downgrade else "The HTTP endpoint did not redirect to HTTPS.")
        return Outcome(
            "confirmed",
            detail,
            finding=Finding(
                id="WR-HTTP-01",
                module="http",
                severity="medium",
                title="HTTPS redirects to HTTP" if downgrade else "HTTP is not redirected to HTTPS",
                description=detail,
                evidence=(("Initial URL", initial), ("Final URL", str(final_url))),
                recommendation=("Keep the redirect destination on HTTPS." if downgrade
                                else "Configure a 301/308 redirect from HTTP to HTTPS for all paths."),
                verification="Repeat the request and confirm the final response uses HTTPS.",
            ),
        )

    if initial.startswith("https://") and isinstance(final_url, str) and final_url.startswith("https://"):
        return Outcome("passed", "The recorded request started and ended on HTTPS.")
    return Outcome("inconclusive", "The initial or final request scheme was unavailable.")


def _check_hsts(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so HSTS could not be evaluated.")

    http = _http(analysis) or {}
    final_url = str(http.get("final_url") or "")
    value = http.get("hsts")
    if not _header_recorded(http, "strict-transport-security"):
        return Outcome("inconclusive", "The response has no recorded check for strict-transport-security.")


    if not final_url.startswith("https://"):
        return Outcome("inconclusive", "HSTS is only meaningful for an HTTPS response.")

    if isinstance(value, str):
        directives = [part.strip(" \t").lower() for part in value.split(";") if part.strip(" \t")]
        max_age = [re.fullmatch(r'max-age\s*=\s*(?:"([0-9]+)"|([0-9]+))', part, re.ASCII)
                   for part in directives if part != "includesubdomains"]
        if len(max_age) == 1 and max_age[0] and directives.count("includesubdomains") <= 1:
            seconds = max_age[0].group(1) or max_age[0].group(2)
            if seconds.strip("0"):
                return Outcome("passed", f"HSTS advertises a positive max-age: {value}.")
        return Outcome("inconclusive", "The HSTS value does not establish a supported positive max-age.")

    return Outcome(
        "confirmed",
        "The HTTPS response does not advertise Strict-Transport-Security.",
        finding=Finding(
            id="WR-HTTP-02",
            module="http",
            severity="medium",
            title="HSTS header is missing",
            description="The HTTPS response does not include a Strict-Transport-Security header.",
            evidence=(("Final URL", final_url), ("Header", "Strict-Transport-Security")),
            recommendation="Add Strict-Transport-Security with a suitable max-age, and includeSubDomains where appropriate.",
            verification="Inspect the HTTPS response headers for Strict-Transport-Security.",
        ),
    )


def _check_csp(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so CSP could not be evaluated.")

    http = _http(analysis) or {}
    value = http.get("content_security_policy")
    if not _header_recorded(http, "content-security-policy"):
        return Outcome("inconclusive", "The response has no recorded check for content-security-policy.")


    if isinstance(value, str):
        # This is a header-presence check. Recognize common directive names
        # without claiming that a particular source list secures the page.
        directives = {re.split(r"[ \t\r\n\f]+", part.strip(" \t\r\n\f"))[0].lower()
                      for part in re.split("[;,]", value)}
        known = {"default-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
                 "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src",
                 "object-src", "frame-src", "child-src", "worker-src", "manifest-src", "base-uri",
                 "form-action", "frame-ancestors", "sandbox", "upgrade-insecure-requests", "report-uri",
                 "report-to", "trusted-types", "require-trusted-types-for", "block-all-mixed-content"}
        if not directives.intersection(known):
            return Outcome("inconclusive", "No recognized enforced CSP directive was observed.")
        return Outcome("passed", "Content-Security-Policy header present. This check only measures presence.")

    return Outcome(
        "confirmed",
        "The response does not include Content-Security-Policy.",
        finding=Finding(
            id="WR-HTTP-03",
            module="http",
            severity="medium",
            title="Content-Security-Policy header is missing",
            description="No Content-Security-Policy header was observed in the response.",
            evidence=(("Final URL", str(http.get("final_url"))), ("Header", "Content-Security-Policy")),
            recommendation="Define a Content-Security-Policy appropriate for the application and deploy it in enforcement mode.",
            verification="Inspect the response headers for Content-Security-Policy.",
        ),
    )


def _check_content_type_options(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so X-Content-Type-Options could not be evaluated.")

    http = _http(analysis) or {}
    value = http.get("x_content_type_options")
    if not _header_recorded(http, "x-content-type-options"):
        return Outcome("inconclusive", "The response has no recorded check for x-content-type-options.")


    if isinstance(value, str) and value.strip(" \t").lower() == "nosniff":
        return Outcome("passed", "X-Content-Type-Options is set to nosniff.")

    if isinstance(value, str):
        return Outcome("inconclusive", f"X-Content-Type-Options is present but not nosniff: {value}.")

    return Outcome(
        "confirmed",
        "The response does not include X-Content-Type-Options: nosniff.",
        finding=Finding(
            id="WR-HTTP-04",
            module="http",
            severity="low",
            title="X-Content-Type-Options header is missing",
            description="The response does not advertise X-Content-Type-Options: nosniff.",
            evidence=(("Final URL", str(http.get("final_url"))), ("Header", "X-Content-Type-Options")),
            recommendation="Send X-Content-Type-Options: nosniff on all responses.",
            verification="Inspect the response headers for X-Content-Type-Options.",
        ),
    )


# Recognize restrictive ancestor expressions. Unhandled syntax stays
# inconclusive, including scheme-wide policies and unrestricted wildcards.
_HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
_ANCESTOR_HOST = re.compile(
    rf"(?:https?://)?(?:\*\.)?(?:localhost|(?:{_HOST_LABEL}\.)+{_HOST_LABEL})(?::[0-9]+)?/?",
    re.ASCII | re.IGNORECASE,
)


def _ancestor_restriction(csp: str) -> bool | None:
    """First directive per policy wins. Enforced policies apply together."""
    found = False
    for policy in csp.split(","):
        for directive in policy.split(";"):
            tokens = re.split(r"[ \t\r\n\f]+", directive.strip(" \t\r\n\f"))
            if tokens[0].lower() != "frame-ancestors":
                continue
            found = True
            sources = [item.lower() for item in tokens[1:]]
            if not all(token.isascii() for token in tokens):
                break
            if sources == ["'none'"] or (sources and all(
                item == "'self'" or _ANCESTOR_HOST.fullmatch(item) for item in sources
            )):
                return True
            break
    return False if found else None


def _check_framing(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so framing protection could not be evaluated.")

    http = _http(analysis) or {}
    xfo = http.get("x_frame_options")
    csp = http.get("content_security_policy")
    restriction = _ancestor_restriction(csp) if isinstance(csp, str) else None
    if restriction is True:
        return Outcome("passed", "The enforced CSP restricts framing via frame-ancestors.")
    if restriction is False:
        return Outcome("inconclusive", "The frame-ancestors policy does not establish a recognized restriction.")

    if not _header_recorded(http, "content-security-policy"):
        return Outcome("inconclusive", "The enforced CSP header evidence is unavailable.")
    if not _header_recorded(http, "x-frame-options"):
        return Outcome("inconclusive", "The X-Frame-Options evidence is unavailable.")
    if isinstance(xfo, str):
        values = {item.strip(" \t").lower() for item in xfo.split(",")}
        if values in ({"deny"}, {"sameorigin"}):
            return Outcome("passed", f"Framing protection is present via X-Frame-Options: {xfo}.")
        return Outcome("inconclusive", f"Unrecognized or conflicting X-Frame-Options: {xfo}.")

    return Outcome(
        "confirmed",
        "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
        finding=Finding(
            id="WR-HTTP-05",
            module="http",
            severity="low",
            title="Clickjacking protection is missing",
            description="The response does not include X-Frame-Options or a CSP frame-ancestors directive.",
            evidence=(("Final URL", str(http.get("final_url"))), ("Header", "X-Frame-Options / Content-Security-Policy")),
            recommendation="Add X-Frame-Options or a CSP frame-ancestors directive appropriate for the application.",
            verification="Inspect the response headers for framing protection.",
        ),
    )


def _check_referrer_policy(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so Referrer-Policy could not be evaluated.")

    http = _http(analysis) or {}
    value = http.get("referrer_policy")
    if not _header_recorded(http, "referrer-policy"):
        return Outcome("inconclusive", "The response has no recorded check for referrer-policy.")


    if isinstance(value, str):
        recognized = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
                      "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
        if any(token.strip(" \t").lower() in recognized for token in value.split(",")):
            return Outcome("passed", f"A recognized Referrer-Policy is advertised: {value}.")
        return Outcome("inconclusive", "No recognized Referrer-Policy value was observed.")

    return Outcome(
        "confirmed",
        "The response does not include Referrer-Policy.",
        finding=Finding(
            id="WR-HTTP-06",
            module="http",
            severity="low",
            title="Referrer-Policy header is missing",
            description="No Referrer-Policy header was observed in the response.",
            evidence=(("Final URL", str(http.get("final_url"))), ("Header", "Referrer-Policy")),
            recommendation="Set a Referrer-Policy appropriate for the application, such as strict-origin-when-cross-origin.",
            verification="Inspect the response headers for Referrer-Policy.",
        ),
    )


def _check_permissions_policy(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis, require_headers=True)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so Permissions-Policy could not be evaluated.")

    http = _http(analysis) or {}
    value = http.get("permissions_policy")
    if not _header_recorded(http, "permissions-policy"):
        return Outcome("inconclusive", "The response has no recorded check for permissions-policy.")


    if isinstance(value, str):
        # Recognize the common list syntax conservatively. A malformed
        # dictionary member can invalidate the entire header.
        origin = r'"https?://[A-Za-z0-9.*:-]+"'
        item = rf'(?:self|src|{origin})'
        allowlist = rf'(?:\*|\( *({item}( +{item})*)? *\))'
        members = [member.strip(" \t") for member in value.split(",")]
        if not all(re.fullmatch(rf"[a-z][a-z0-9-]*={allowlist}", member) for member in members):
            return Outcome("inconclusive", "No recognized Permissions-Policy declaration was observed.")
        return Outcome("passed", "Permissions-Policy header present. Feature restrictions are not evaluated.")

    return Outcome(
        "confirmed",
        "The response does not include Permissions-Policy.",
        finding=Finding(
            id="WR-HTTP-07",
            module="http",
            severity="low",
            title="Permissions-Policy header is missing",
            description="No Permissions-Policy header was observed in the response.",
            evidence=(("Final URL", str(http.get("final_url"))), ("Header", "Permissions-Policy")),
            recommendation="Define a Permissions-Policy that disables unused browser features.",
            verification="Inspect the response headers for Permissions-Policy.",
        ),
    )


def _check_cookies(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so cookie attributes could not be evaluated.")

    http = _http(analysis) or {}
    cookies = http.get("cookies")

    if not isinstance(cookies, list):
        return Outcome("inconclusive", "Cookie attribute evidence is unavailable.")
    if not cookies:
        return Outcome("passed", "No Set-Cookie headers were observed.")

    issues: list[str] = []
    evidence = []

    incomplete = False
    for cookie in cookies:
        if not isinstance(cookie, Mapping):
            incomplete = True
            continue
        name = str(cookie.get("name") or "unnamed")
        problems = []
        for key, label in (("secure", "Secure"), ("httponly", "HttpOnly")):
            if cookie.get(key) is False:
                problems.append(label)
            elif cookie.get(key) is not True:
                incomplete = True
        if "samesite" not in cookie:
            incomplete = True
        elif str(cookie["samesite"] or "").lower() not in {"strict", "lax", "none"}:
            problems.append("SameSite")

        if problems:
            issues.append(f"{name}: missing or invalid {', '.join(problems)}")
            evidence.append((name, ", ".join(problems)))

    if issues:
        return Outcome(
            "confirmed",
            "Some cookies have missing or invalid security attributes: " + "; ".join(issues) + ".",
            finding=Finding(
                id="WR-HTTP-08",
                module="http",
                severity="medium",
                title="Cookie security attributes are incomplete",
                description="One or more cookies lack Secure, HttpOnly or a recognized SameSite value.",
                evidence=tuple(evidence),
                recommendation="Set Secure, HttpOnly and an appropriate SameSite value on all cookies.",
                verification="Inspect Set-Cookie headers in the HTTP response.",
            ),
        )

    if incomplete:
        return Outcome("inconclusive", "Some cookie attribute evidence is unavailable.")
    return Outcome("passed", "All observed cookies include Secure, HttpOnly and SameSite attributes.")


def _check_server_disclosure(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so server disclosure could not be evaluated.")

    http = _http(analysis) or {}
    server = http.get("server")
    powered_by = http.get("powered_by")
    disclosed = []

    # A digit within a product name or hostname does not identify a version.
    version = r"\b[A-Za-z][A-Za-z0-9_.+-]*(?:/[0-9][A-Za-z0-9_.+-]*| [0-9]+(?:\.[0-9]+)+\b)"
    if isinstance(server, str) and re.search(version, server):
        disclosed.append(f"Server: {server}")

    if isinstance(powered_by, str) and re.search(version, powered_by):
        disclosed.append(f"X-Powered-By: {powered_by}")

    if disclosed:
        return Outcome(
            "confirmed",
            "The response discloses software version information: " + "; ".join(disclosed) + ".",
            finding=Finding(
                id="WR-HTTP-09",
                module="http",
                severity="info",
                title="HTTP server or framework version is disclosed",
                description="The response includes version information in Server or X-Powered-By.",
                evidence=tuple((item.split(": ", 1)[0], item.split(": ", 1)[1]) for item in disclosed),
                recommendation="Suppress or generalise version banners where practical, and keep the software patched.",
                verification="Inspect the Server and X-Powered-By response headers.",
            ),
        )

    if isinstance(server, str) and server or isinstance(powered_by, str) and powered_by:
        return Outcome(
            "observed",
            "Server or framework information is present without an obvious version number.",
            observation=Observation(
                id="WR-HTTP-09",
                module="http",
                category="observation",
                title="HTTP server or framework information is disclosed",
                description="The response includes Server or X-Powered-By information without an obvious version number.",
                implication=(
                    "Server identification helps an attacker choose targeted "
                    "tests, but it is context rather than a confirmed vulnerability."
                ),
                guidance="Suppress or generalise version banners where practical.",
                evidence=(
                    ("Server", server or "Not available"),
                    ("X-Powered-By", powered_by or "Not available"),
                ),
            ),
        )

    if not all(_header_recorded(http, name) for name in ("server", "x-powered-by")):
        return Outcome("inconclusive", "Response header evidence is unavailable.")
    return Outcome("passed", "No Server or X-Powered-By version disclosure was observed.")


def _check_http_methods(analysis: Mapping[str, Any]) -> Outcome:
    state = _http_state(analysis)

    if state == "not_run":
        return Outcome("not_run", "The HTTP module has not been run.")

    if state in {"failed", "partial"}:
        return Outcome("inconclusive", "HTTP collection did not complete, so permitted methods could not be evaluated.")

    http = _http(analysis) or {}
    methods = http.get("allowed_methods")

    if not methods or not isinstance(methods, list) or not all(isinstance(item, str) for item in methods):
        return Outcome("inconclusive", "OPTIONS method evidence: " + http.get("allowed_methods_text", "Unavailable") + ".")

    unsafe = [method for method in methods if method in {"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}]

    if unsafe:
        return Outcome(
            "confirmed",
            "Potentially unsafe HTTP methods are advertised: " + ", ".join(unsafe) + ".",
            finding=Finding(
                id="WR-HTTP-10",
                module="http",
                severity="medium",
                title="Unsafe HTTP methods are advertised",
                description="The OPTIONS response lists methods that may modify state or bypass controls.",
                evidence=(("Allow", ", ".join(methods)),),
                recommendation="Disable unnecessary HTTP methods and restrict state-changing methods to authorised endpoints.",
                verification="Send an OPTIONS request and review the Allow header.",
            ),
        )

    if any(method not in {"GET", "HEAD", "OPTIONS", "POST"} for method in methods):
        return Outcome("inconclusive", "The Allow header contains an unclassified method.")
    return Outcome("passed", "None of the HTTP methods flagged by this check were advertised.")


# ---------------------------------------------------------------------------
# Registry and coverage gaps
# ---------------------------------------------------------------------------

_CHECKS: tuple[CheckDefinition, ...] = (
    CheckDefinition(
        "WR-TLS-01", "tls", "Certificate trust (self-signed)", _check_self_signed
    ),
    CheckDefinition(
        "WR-TLS-02", "tls", "Certificate CA flag", _check_ca_flag
    ),
    CheckDefinition(
        "WR-TLS-03", "tls", "Public key strength", _check_key_strength
    ),
    CheckDefinition(
        "WR-TLS-04", "tls", "Certificate validity period", _check_validity
    ),
    CheckDefinition(
        "WR-TLS-05", "tls", "Signature algorithm", _check_signature
    ),
    CheckDefinition(
        "WR-TLS-06",
        "tls",
        "Deprecated protocol negotiated",
        _check_deprecated_protocol,
    ),
    CheckDefinition(
        "WR-TLS-07", "tls", "TLS 1.3 availability", _check_tls13
    ),
    CheckDefinition(
        "WR-TLS-08", "tls", "TLS 1.2 availability", _check_tls12
    ),
    CheckDefinition(
        "WR-TLS-09", "tls", "TLS handshake completion", _check_handshake
    ),
    CheckDefinition("WR-TLS-10", "tls", "Certificate identity", _check_certificate_identity),
    CheckDefinition(
        "WR-NET-01", "scan", "Cleartext HTTP services", _check_cleartext_http
    ),
    CheckDefinition(
        "WR-NET-02", "scan", "Service banner disclosure", _check_banners
    ),
    CheckDefinition(
        "WR-TRF-01", "traffic", "Cleartext HTTP in capture", _check_http_traffic
    ),
    CheckDefinition("WR-HTTP-01", "http", "HTTP-to-HTTPS redirect", _check_http_redirect),
    CheckDefinition("WR-HTTP-02", "http", "HSTS header", _check_hsts),
    CheckDefinition("WR-HTTP-03", "http", "Content-Security-Policy", _check_csp),
    CheckDefinition("WR-HTTP-04", "http", "X-Content-Type-Options", _check_content_type_options),
    CheckDefinition("WR-HTTP-05", "http", "Framing protection", _check_framing),
    CheckDefinition("WR-HTTP-06", "http", "Referrer-Policy", _check_referrer_policy),
    CheckDefinition("WR-HTTP-07", "http", "Permissions-Policy", _check_permissions_policy),
    CheckDefinition("WR-HTTP-08", "http", "Cookie security attributes", _check_cookies),
    CheckDefinition("WR-HTTP-09", "http", "Server version disclosure", _check_server_disclosure),
    CheckDefinition("WR-HTTP-10", "http", "HTTP method handling", _check_http_methods),
)

COVERAGE_GAPS = (
    {
        "id": "WR-GAP-01",
        "module": "tls",
        "title": "Legacy protocol versions",
        "description": (
            "Only TLS 1.2 and TLS 1.3 are probed. SSL 3.0, TLS 1.0 and "
            "TLS 1.1 are not individually tested; the only older-protocol "
            "evidence is the version the default connection negotiated."
        ),
    },
    {
        "id": "WR-GAP-02",
        "module": "tls",
        "title": "Cipher suite enumeration",
        "description": (
            "Only the cipher suite negotiated in each probe is recorded. "
            "Weak or unsupported cipher suites are not enumerated."
        ),
    },
    {
        "id": "WR-GAP-03",
        "module": "tls",
        "title": "Certificate chain trust and revocation",
        "description": (
            "OpenSSL uses its execution environment trust store. Revocation "
            "(CRL or OCSP) and trust on other clients are not checked."
        ),
    },
    {
        "id": "WR-GAP-04",
        "module": "tls",
        "title": "Live certificate variation across connections",
        "description": (
            "Certificate checks apply to the leaf from the primary handshake. "
            "Alternate certificates and certificate deployment across other endpoints are not enumerated."
        ),
    },
    {
        "id": "WR-GAP-05",
        "module": "scan",
        "title": "Application behaviour and content",
        "description": (
            "HTTP security headers are now assessed where the HTTP module "
            "runs. Application behaviour, content, authentication flows and "
            "business logic are not tested."
        ),
    },
    {
        "id": "WR-GAP-06",
        "module": "scan",
        "title": "Vulnerability scanning",
        "description": (
            "Identified service versions are not matched against "
            "vulnerability databases, and no vulnerability scripts are "
            "run."
        ),
    },
    {
        "id": "WR-GAP-07",
        "module": "scan",
        "title": "Port coverage",
        "description": (
            "Only the TCP ports configured in the scanner module are "
            "scanned. UDP and all other ports are not assessed."
        ),
    },
    {
        "id": "WR-GAP-08",
        "module": "traffic",
        "title": "Encrypted traffic content",
        "description": (
            "Encrypted payloads are not decrypted or inspected, and "
            "captured cleartext is not analysed for sensitive data."
        ),
    },
    {
        "id": "WR-GAP-09",
        "module": "traffic",
        "title": "Traffic capture scope",
        "description": (
            "The capture records only TCP traffic to and from the assessed "
            "target during a short window. UDP traffic such as DNS, "
            "traffic involving other hosts, and anything outside the "
            "capture window are not observed, so the absence of a protocol "
            "in the capture does not mean it was not used."
        ),
    },
)


# ---------------------------------------------------------------------------
# Evaluation and fingerprint
# ---------------------------------------------------------------------------


def evaluate(analysis: Mapping[str, Any]) -> dict[str, Any]:
    """Run every check and return findings, observations and coverage.

    The result is plain, JSON-serialisable data, ready to be served by the
    API and rendered by the PDF report.
    """

    findings: list[Finding] = []
    observations: list[Observation] = []
    checks: list[dict[str, str]] = []

    for definition in _CHECKS:
        outcome = definition.evaluate(analysis)

        for item in (outcome.finding, outcome.observation):
            if item is not None and item.id != definition.id:
                raise ValueError(
                    f"Check {definition.id} produced mismatched id {item.id}."
                )

        if outcome.finding is not None:
            findings.append(outcome.finding)

        if outcome.observation is not None:
            observations.append(outcome.observation)

        checks.append({
            "id": definition.id,
            "module": definition.module,
            "title": definition.title,
            "status": outcome.status,
            "detail": outcome.detail,
        })

    findings.sort(key=lambda item: (-SEVERITY_RANK[item.severity], item.id))

    severity_counts = {item["key"]: 0 for item in SEVERITY_SCALE}

    for finding in findings:
        severity_counts[finding.severity] += 1

    check_counts = {status: 0 for status in sorted(CHECK_STATUSES)}

    for check in checks:
        check_counts[check["status"]] += 1

    return {
        "findings": [item.to_dict() for item in findings],
        "observations": [item.to_dict() for item in observations],
        "checks": checks,
        "coverage_gaps": [dict(item) for item in COVERAGE_GAPS],
        "summary": {
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "observation_count": len(observations),
            "implemented_check_count": len(checks),
            "check_counts": check_counts,
            "not_tested_count": len(COVERAGE_GAPS),
        },
    }


def compute_findings_id(evaluation: Mapping[str, Any], *, engine_version: str | None = None) -> str:
    """Return a short, stable fingerprint of an evaluation.

    The fingerprint covers the engine version and everything a reader sees
    in the findings, observations and check outcomes, so the dashboard and
    the PDF can both display it and a mismatch is immediately visible.
    """

    payload = {
        "engine_version": ENGINE_VERSION if engine_version is None else engine_version,
        "findings": evaluation["findings"],
        "observations": evaluation["observations"],
        "checks": [
            {"id": item["id"], "status": item["status"]}
            for item in evaluation["checks"]
        ],
        "coverage_gaps": [item["id"] for item in evaluation["coverage_gaps"]],
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

    return "WRF-" + hashlib.sha256(encoded).hexdigest()[:12].upper()
