"""Target parsing, normalization and legacy resolution helpers."""

from __future__ import annotations

import ipaddress
import re
import socket
import warnings
from dataclasses import replace

from core.net import is_ipv4_mapped_network
from core.resolver import ResolutionError, SystemResolver
from models import (
    MAX_RESOLVED_ADDRESSES_LIMIT,
    TargetSpec,
    canonicalize_ip,
)


MAX_HOSTNAME_LENGTH = 253
MAX_PORTS_PER_REQUEST = 1024
MAX_PORT = 65535
MAX_PORT_SPEC_LENGTH = 4096
MAX_PORT_TOKEN_LENGTH = 11
MAX_LEGACY_RESOLVED_ADDRESSES = MAX_RESOLVED_ADDRESSES_LIMIT

_LABEL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class TargetValidationError(ValueError):
    """Raised when a target or port specification is invalid."""


def _parse_network(value: str):
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise TargetValidationError("Invalid CIDR range.") from error

        raise TargetValidationError(
            "CIDR range must use the network address, for example "
            "192.168.1.0/24."
        ) from error

    if is_ipv4_mapped_network(network):
        raise TargetValidationError(
            "IPv4-mapped IPv6 CIDR ranges are not supported."
        )

    return network


def parse_target(raw: str) -> TargetSpec:
    """Parse an IP address, hostname or CIDR range into a TargetSpec.

    The target is normalized but not resolved. IPv4-mapped IPv6 addresses are
    normalized to IPv4. Host-bit CIDRs and mapped CIDR ranges are rejected.
    Resolution remains outside this parser; the authorization boundary owns it.
    """

    if not isinstance(raw, str):
        raise TargetValidationError("Target must be a text value.")

    value = raw.strip()

    if not value:
        raise TargetValidationError("Target cannot be empty.")

    if len(value) > MAX_HOSTNAME_LENGTH:
        raise TargetValidationError("Target is too long.")

    if "://" in value or value.lower().startswith(("http:", "https:")):
        raise TargetValidationError(
            "Enter a hostname, IP address or CIDR range, not a URL."
        )

    if any(character.isspace() for character in value):
        raise TargetValidationError("Target cannot contain spaces.")

    if any(character in value for character in "@?#%"):
        raise TargetValidationError("Target contains unsupported characters.")

    if "/" in value:
        network = _parse_network(value)

        return TargetSpec(
            raw=raw,
            kind="cidr",
            normalized=str(network),
            host_count=network.num_addresses,
            network=network,
        )

    try:
        address = canonicalize_ip(value)
    except (TypeError, ValueError):
        address = None

    if address is not None:
        return TargetSpec(
            raw=raw,
            kind="ipv4" if address.version == 4 else "ipv6",
            normalized=str(address),
            host_count=1,
        )

    hostname = value[:-1] if value.endswith(".") else value

    if not hostname or hostname.endswith("."):
        raise TargetValidationError("Invalid hostname.")

    labels = hostname.split(".")

    if any(not label or len(label) > 63 for label in labels):
        raise TargetValidationError("Invalid hostname.")

    if any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise TargetValidationError("Invalid hostname.")

    if all(label.isdigit() for label in labels):
        raise TargetValidationError("Invalid IP address.")

    return TargetSpec(
        raw=raw,
        kind="hostname",
        normalized=hostname.lower(),
        host_count=1,
    )


def resolve_target(spec: TargetSpec) -> TargetSpec:
    """Resolve a hostname target to its IP addresses.

    Deprecated compatibility helper for the pre-pinning authorization path.
    Stage 3 moves resolution fully into the authorization boundary. This
    function is not used by the new resolver and must not be used for routing.
    """

    warnings.warn(
        "resolve_target() is deprecated; authorization owns hostname resolution.",
        DeprecationWarning,
        stacklevel=2,
    )

    if not isinstance(spec, TargetSpec):
        raise TargetValidationError("Invalid target.")

    if spec.kind in {"ipv4", "ipv6"}:
        return replace(
            spec,
            resolved_ips=(spec.normalized,),
            host_count=1,
        )

    if spec.kind == "cidr":
        return spec

    try:
        addresses = SystemResolver(
            timeout_seconds=2.0,
            max_addresses=MAX_LEGACY_RESOLVED_ADDRESSES,
        ).resolve(spec.normalized)
    except ResolutionError as error:
        raise TargetValidationError(str(error)) from error

    return replace(
        spec,
        resolved_ips=addresses,
        host_count=len(addresses),
    )


def _parse_port_number(value: str) -> int:
    if not value or len(value) > 5 or not value.isascii() or not value.isdigit():
        raise TargetValidationError("Invalid port.")

    port = int(value)

    if port < 1 or port > MAX_PORT:
        raise TargetValidationError("Invalid port.")

    return port


def parse_ports(value: str) -> tuple[int, ...]:
    """Parse a comma-separated port list such as ``80,443,8000-8002``.

    Ranges are merged as intervals before expansion, so oversized requests are
    rejected without allocating tens of thousands of intermediate entries.
    """

    if not isinstance(value, str) or not value.strip():
        raise TargetValidationError("Port list cannot be empty.")

    if len(value) > MAX_PORT_SPEC_LENGTH:
        raise TargetValidationError("Port list is too long.")

    intervals: list[tuple[int, int]] = []

    for token in value.split(","):
        token = token.strip()

        if not token:
            raise TargetValidationError("Port list contains an empty entry.")

        if len(token) > MAX_PORT_TOKEN_LENGTH:
            raise TargetValidationError("Invalid port range.")

        if token.count("-") > 1:
            raise TargetValidationError("Invalid port range.")

        if "-" in token:
            start_text, end_text = token.split("-", 1)
            start = _parse_port_number(start_text)
            end = _parse_port_number(end_text)

            if start > end:
                raise TargetValidationError("Invalid port range.")

            intervals.append((start, end))
        else:
            port = _parse_port_number(token)
            intervals.append((port, port))

    if not intervals:
        raise TargetValidationError("Port list cannot be empty.")

    intervals.sort()
    merged: list[list[int]] = []

    for start, end in intervals:
        if not merged or start > merged[-1][1] + 1:
            merged.append([start, end])
        elif end > merged[-1][1]:
            merged[-1][1] = end

    total = sum(end - start + 1 for start, end in merged)

    if total > MAX_PORTS_PER_REQUEST:
        raise TargetValidationError("Too many ports requested.")

    return tuple(
        port
        for start, end in merged
        for port in range(start, end + 1)
    )
