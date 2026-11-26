"""Workspace access, target scope and local service defaults."""

from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlsplit

from core.net import is_ipv4_mapped_network
from core.targets import TargetValidationError, parse_ports
from models import ScopePolicy


DEFAULT_ALLOWED_NETWORKS = (
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fc00::/7",
)

WEBRECON_PORT = 5000
HTTP_PORT = 8000
TLS_PORT = 8443
WEB_PROBE_PORTS = (HTTP_PORT, TLS_PORT)
SCAN_PORTS = (WEBRECON_PORT, *WEB_PROBE_PORTS)
DEFAULT_ALLOWED_PORTS = (80, 443, *SCAN_PORTS)
DEFAULT_ALLOWED_MODULES = frozenset({"scan", "http", "tls", "traffic"})
DEFAULT_MAX_TARGET_HOSTS = 256

REQUEST_BODY_LIMIT = 16 * 1024
REQUEST_QUERY_LIMIT = 2048


def parse_web_origin(value: str) -> tuple[str, str, int]:
    """Parse an HTTP origin for exact comparisons with browser requests."""
    if not value.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("Invalid web origin.")
    parsed = urlsplit(value)
    host = parsed.hostname
    if (
        parsed.scheme not in {"http", "https"} or not host
        or parsed.path or parsed.query or parsed.fragment
        or not re.fullmatch(r"(?:\[[A-Fa-f0-9:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]{1,5})?", parsed.netloc)
        or "?" in value or "#" in value
    ):
        raise ValueError("Invalid web origin.")
    port = parsed.port
    if parsed.netloc.endswith(":") or port == 0:
        raise ValueError("Invalid web origin port.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host, re.ASCII):
            raise ValueError("Invalid web origin host.") from None
    else:
        host = str(address)
    return parsed.scheme, host, port or (443 if parsed.scheme == "https" else 80)


def load_workspace_access() -> tuple[tuple[str, str, int] | None, str | None]:
    """Optional operator credential and explicitly configured HTTPS origin."""
    origin_text = os.getenv("WEBRECON_WORKSPACE_ORIGIN")
    key = os.getenv("WEBRECON_WORKSPACE_KEY")
    if key is not None and not re.fullmatch(r"[\x21-\x7e]{32,256}", key, re.ASCII):
        raise ValueError("WEBRECON_WORKSPACE_KEY must contain 32–256 printable ASCII characters without spaces.")
    if origin_text is None:
        return None, key
    origin = parse_web_origin(origin_text)
    if origin[0] != "https" or key is None:
        raise ValueError("WEBRECON_WORKSPACE_ORIGIN requires HTTPS and WEBRECON_WORKSPACE_KEY.")
    return origin, key


def _parse_bool(value: str, setting_name: str) -> bool:
    normalized = value.strip().lower()

    if normalized in {"1", "true", "yes", "on"}:
        return True

    if normalized in {"0", "false", "no", "off"}:
        return False

    raise ValueError(
        f"{setting_name} must be one of: true, false, 1, 0, yes, no, on, off."
    )


def _parse_networks(value: str) -> tuple:
    networks = []

    for entry in value.split(","):
        entry = entry.strip()

        if not entry:
            raise ValueError("WEBRECON_ALLOWED_NETWORKS contains an empty entry.")

        try:
            # Scope configuration is an authorization boundary. Normalizing a
            # host-bit CIDR here could grant a larger range than intended.
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as error:
            raise ValueError(
                f"Invalid network in WEBRECON_ALLOWED_NETWORKS: {entry}."
            ) from error

        if is_ipv4_mapped_network(network):
            raise ValueError(
                "IPv4-mapped IPv6 networks are not supported in "
                "WEBRECON_ALLOWED_NETWORKS."
            )

        networks.append(network)

    if not networks:
        raise ValueError("WEBRECON_ALLOWED_NETWORKS cannot be empty.")

    return tuple(networks)


def load_scope_policy() -> ScopePolicy:
    """Load the scope policy from environment variables with safe defaults."""

    networks_value = os.getenv("WEBRECON_ALLOWED_NETWORKS")

    if networks_value is None:
        allowed_networks = tuple(
            ipaddress.ip_network(network, strict=False)
            for network in DEFAULT_ALLOWED_NETWORKS
        )
    else:
        allowed_networks = _parse_networks(networks_value)

    ports_value = os.getenv("WEBRECON_ALLOWED_PORTS")

    if ports_value is None:
        allowed_ports = DEFAULT_ALLOWED_PORTS
    else:
        try:
            allowed_ports = parse_ports(ports_value)
        except TargetValidationError as error:
            raise ValueError(
                f"Invalid WEBRECON_ALLOWED_PORTS: {error}"
            ) from error

    modules_value = os.getenv("WEBRECON_ALLOWED_MODULES")

    if modules_value is None:
        allowed_modules = DEFAULT_ALLOWED_MODULES
    else:
        modules = {
            module.strip().lower()
            for module in modules_value.split(",")
            if module.strip()
        }

        if not modules:
            raise ValueError("WEBRECON_ALLOWED_MODULES cannot be empty.")

        unknown = modules - DEFAULT_ALLOWED_MODULES

        if unknown:
            raise ValueError(
                "Unknown modules in WEBRECON_ALLOWED_MODULES: "
                + ", ".join(sorted(unknown))
            )

        allowed_modules = frozenset(modules)

    hosts_value = os.getenv("WEBRECON_ALLOWED_HOSTS", "")
    allowed_hosts = frozenset(
        host.strip().lower()
        for host in hosts_value.split(",")
        if host.strip()
    )

    max_hosts_value = os.getenv(
        "WEBRECON_MAX_TARGET_HOSTS",
        str(DEFAULT_MAX_TARGET_HOSTS),
    )

    try:
        max_hosts = int(max_hosts_value)
    except ValueError as error:
        raise ValueError(
            "WEBRECON_MAX_TARGET_HOSTS must be a positive integer."
        ) from error

    if max_hosts < 1:
        raise ValueError(
            "WEBRECON_MAX_TARGET_HOSTS must be a positive integer."
        )

    allow_public_targets = _parse_bool(
        os.getenv("WEBRECON_ALLOW_PUBLIC_TARGETS", "false"),
        "WEBRECON_ALLOW_PUBLIC_TARGETS",
    )

    return ScopePolicy(
        allowed_networks=allowed_networks,
        allowed_hosts=allowed_hosts,
        allowed_ports=allowed_ports,
        allowed_modules=allowed_modules,
        allow_public_targets=allow_public_targets,
        max_hosts=max_hosts,
    )
