"""Shared data models for WebRecon.

Lesson 1 defines the target, scope, pinning and authorization models. The
models are frozen and validate/coerce their collections so that callers cannot
mutate a policy after it has been created.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import weakref
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Literal, TypeAlias


TargetKind: TypeAlias = Literal["ipv4", "ipv6", "hostname", "cidr"]
IPAddress: TypeAlias = IPv4Address | IPv6Address
IPNetwork: TypeAlias = IPv4Network | IPv6Network

MAX_TARGET_HOSTS_LIMIT = 4096
MAX_ALLOWED_PORTS = 1024
MAX_ALLOWED_HOSTS = 1024
MAX_ALLOWED_MODULES = 64
MAX_MODULE_NAME_LENGTH = 32
DEFAULT_MAX_TARGET_HOSTS = 256
DEFAULT_DNS_TIMEOUT_SECONDS = 2.0
DEFAULT_MAX_RESOLVED_ADDRESSES = 16
DEFAULT_AUTHORIZATION_TTL_SECONDS = 300
MAX_DNS_TIMEOUT_SECONDS = 10.0
MAX_RESOLVED_ADDRESSES_LIMIT = 256
MAX_AUTHORIZATION_TTL_SECONDS = 3600

_MAPPED_IPV4_NETWORK = ipaddress.ip_network("::ffff:0:0/96")
_MODULE_NAME_RE = re.compile(r"^[a-z0-9_-]+$")

# Capabilities are issued by core.authorization using this private issuance
# marker.  The marker is an application-boundary guard, not a defence against
# arbitrary malicious code already executing in this Python process.
_AUTHORIZATION_CAPABILITY_ISSUER = object()
_AUTHORIZATION_CAPABILITY_REGISTRY_LOCK = threading.RLock()
_REGISTRY_LOCK = _AUTHORIZATION_CAPABILITY_REGISTRY_LOCK
_CAPABILITY_REGISTRY_LOCK = _AUTHORIZATION_CAPABILITY_REGISTRY_LOCK
_ISSUED_AUTHORIZATION_CAPABILITIES: dict[int, weakref.ref] = {}


def _authorization_capability_cleanup(key: int, reference: weakref.ref) -> None:
    """Remove a capability from the registry when it is garbage collected."""

    with _AUTHORIZATION_CAPABILITY_REGISTRY_LOCK:
        current = _ISSUED_AUTHORIZATION_CAPABILITIES.get(key)
        if current is reference:
            _ISSUED_AUTHORIZATION_CAPABILITIES.pop(key, None)


def canonicalize_ip(value: str) -> IPAddress:
    """Parse an IP address and normalize IPv4-mapped IPv6 to IPv4.

    Zone identifiers are rejected because they make address comparisons
    ambiguous. Callers must pass a text address, not a pre-built object.
    """

    if not isinstance(value, str):
        raise TypeError("IP address must be a text value.")

    if not value or "%" in value:
        raise ValueError("Invalid IP address.")

    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ValueError("Invalid IP address.") from error

    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped

    return address


def is_ipv4_mapped_network(network: IPNetwork) -> bool:
    """Return True when an IPv6 network is entirely inside the mapped range."""

    return (
        isinstance(network, IPv6Network)
        and network.subnet_of(_MAPPED_IPV4_NETWORK)
    )


def _coerce_network(value: object, field_name: str) -> IPNetwork:
    if not isinstance(value, (IPv4Network, IPv6Network)):
        raise TypeError(f"{field_name} must contain IP network objects.")

    if is_ipv4_mapped_network(value):
        raise ValueError("IPv4-mapped IPv6 networks are not supported.")

    return value


def _coerce_ports(value: object) -> tuple[int, ...]:
    if isinstance(value, (str, bytes)):
        raise TypeError("allowed_ports must be a sequence of integers.")

    try:
        ports = tuple(value)  # type: ignore[arg-type]
    except TypeError as error:
        raise TypeError(
            "allowed_ports must be a sequence of integers."
        ) from error

    if len(ports) > MAX_ALLOWED_PORTS:
        raise ValueError("Too many allowed ports.")

    for port in ports:
        if type(port) is not int:
            raise TypeError("allowed_ports must contain integers only.")

        if port < 1 or port > 65535:
            raise ValueError("Allowed ports must be between 1 and 65535.")

    return tuple(sorted(set(ports)))


def _coerce_modules(value: object) -> frozenset[str]:
    if isinstance(value, (str, bytes)):
        raise TypeError("allowed_modules must be a sequence of names.")

    try:
        modules = tuple(value)  # type: ignore[arg-type]
    except TypeError as error:
        raise TypeError(
            "allowed_modules must be a sequence of names."
        ) from error

    if len(modules) > MAX_ALLOWED_MODULES:
        raise ValueError("Too many allowed modules.")

    normalized: set[str] = set()

    for module in modules:
        if not isinstance(module, str):
            raise TypeError("allowed_modules must contain strings only.")

        name = module.strip().lower()

        if not name or len(name) > MAX_MODULE_NAME_LENGTH:
            raise ValueError("Invalid module name.")

        if not _MODULE_NAME_RE.fullmatch(name):
            raise ValueError("Invalid module name.")

        normalized.add(name)

    return frozenset(normalized)


def _coerce_hosts(value: object) -> frozenset[str]:
    if isinstance(value, (str, bytes)):
        raise TypeError("allowed_hosts must be a sequence of IP addresses.")

    try:
        hosts = tuple(value)  # type: ignore[arg-type]
    except TypeError as error:
        raise TypeError(
            "allowed_hosts must be a sequence of IP addresses."
        ) from error

    if len(hosts) > MAX_ALLOWED_HOSTS:
        raise ValueError("Too many allowed hosts.")

    normalized: set[str] = set()

    for host in hosts:
        if not isinstance(host, str):
            raise TypeError("allowed_hosts must contain strings only.")

        try:
            normalized.add(str(canonicalize_ip(host)))
        except (TypeError, ValueError) as error:
            raise ValueError(
                "allowed_hosts accepts IP addresses only."
            ) from error

    return frozenset(normalized)


def _coerce_ip_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)):
        raise TypeError(f"{field_name} must be a sequence of IP strings.")

    try:
        items = tuple(value)  # type: ignore[arg-type]
    except TypeError as error:
        raise TypeError(
            f"{field_name} must be a sequence of IP strings."
        ) from error

    normalized: list[str] = []

    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} must contain strings only.")

        try:
            normalized.append(str(canonicalize_ip(item)))
        except (TypeError, ValueError) as error:
            raise ValueError(
                f"{field_name} contains an invalid IP address."
            ) from error

    return tuple(normalized)


def _coerce_legacy_ip_tuple(value: object, field_name: str) -> tuple[str, ...]:
    """Validate legacy resolved addresses without mapped-address rewriting."""

    if isinstance(value, (str, bytes)):
        raise TypeError(f"{field_name} must be a sequence of IP strings.")

    try:
        items = tuple(value)  # type: ignore[arg-type]
    except TypeError as error:
        raise TypeError(
            f"{field_name} must be a sequence of IP strings."
        ) from error

    normalized: list[str] = []

    for item in items:
        if not isinstance(item, str):
            raise TypeError(f"{field_name} must contain strings only.")

        if not item or "%" in item:
            raise ValueError(f"{field_name} contains an invalid IP address.")

        try:
            normalized.append(str(ipaddress.ip_address(item)))
        except ValueError as error:
            raise ValueError(
                f"{field_name} contains an invalid IP address."
            ) from error

    return tuple(normalized)


@dataclass(frozen=True, slots=True)
class TargetSpec:
    """A parsed assessment target.

    ``resolved_ips`` is retained temporarily for Lesson 1 compatibility. The
    authorization boundary will stop using it and the field will be removed in
    Stage 3, when resolution moves fully into ``PinnedTarget``.
    """

    raw: str
    kind: TargetKind
    normalized: str
    resolved_ips: tuple[str, ...] = ()
    host_count: int = 1
    network: IPNetwork | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.raw, str) or not self.raw.strip():
            raise ValueError("TargetSpec.raw must be a non-empty string.")

        if self.kind not in {"ipv4", "ipv6", "hostname", "cidr"}:
            raise ValueError("Invalid target kind.")

        if not isinstance(self.normalized, str) or not self.normalized:
            raise ValueError("TargetSpec.normalized must be a non-empty string.")

        if type(self.host_count) is not int or self.host_count < 1:
            raise ValueError("TargetSpec.host_count must be a positive integer.")

        resolved_ips = _coerce_legacy_ip_tuple(
            self.resolved_ips,
            "resolved_ips",
        )
        object.__setattr__(self, "resolved_ips", resolved_ips)

        if self.network is not None:
            object.__setattr__(
                self,
                "network",
                _coerce_network(self.network, "TargetSpec.network"),
            )

        if self.kind == "cidr":
            if self.network is None:
                raise ValueError("CIDR targets require network information.")

            if self.resolved_ips:
                raise ValueError("CIDR targets cannot have resolved addresses.")

            if self.host_count != self.network.num_addresses:
                raise ValueError("CIDR host_count must match the network size.")

            if self.normalized != str(self.network):
                raise ValueError("CIDR target is not normalized.")

            return

        if self.network is not None:
            raise ValueError("Only CIDR targets may carry a network.")

        if self.kind in {"ipv4", "ipv6"}:
            if not self.normalized or "%" in self.normalized:
                raise ValueError("Invalid IP target.")

            try:
                original_address = ipaddress.ip_address(self.normalized)
                address = canonicalize_ip(self.normalized)
            except (TypeError, ValueError) as error:
                raise ValueError("Invalid IP target.") from error

            expected_version = 4 if self.kind == "ipv4" else 6

            if address.version != expected_version:
                # Mapped IPv6 literals have a single, IPv4 authorization
                # identity. Keeping them as IPv6 would make later scope and
                # pin comparisons disagree with resolver normalization.
                if (
                    self.kind == "ipv6"
                    and isinstance(original_address, IPv6Address)
                    and original_address.ipv4_mapped is not None
                ):
                    object.__setattr__(self, "kind", "ipv4")
                else:
                    raise ValueError("Target kind does not match the IP version.")

            object.__setattr__(self, "normalized", str(address))

            if self.resolved_ips and self.resolved_ips != (self.normalized,):
                raise ValueError("IP target has inconsistent resolved addresses.")

            if self.host_count != 1:
                raise ValueError("IP targets have exactly one host.")

            return

        if self.normalized != self.normalized.lower():
            raise ValueError("Hostname targets must be lowercase.")

        if self.resolved_ips and self.host_count != len(self.resolved_ips):
            raise ValueError(
                "Hostname host_count must match its resolved addresses."
            )


@dataclass(frozen=True, slots=True)
class PinnedTarget:
    """An immutable authorization pin for a resolved target.

    Downstream scanners must connect only to ``addresses`` (or the contained
    ``network`` for CIDR targets). The requested hostname must never be used
    for connection routing.
    """

    requested: TargetSpec
    addresses: tuple[str, ...] = ()
    network: IPNetwork | None = None
    policy_fingerprint: str = ""
    ttl_seconds: int = DEFAULT_AUTHORIZATION_TTL_SECONDS
    expires_at: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.requested, TargetSpec):
            raise TypeError("PinnedTarget.requested must be a TargetSpec.")

        addresses = _coerce_ip_tuple(self.addresses, "PinnedTarget.addresses")
        object.__setattr__(self, "addresses", tuple(sorted(set(addresses))))

        if self.network is not None:
            object.__setattr__(
                self,
                "network",
                _coerce_network(self.network, "PinnedTarget.network"),
            )

        if not isinstance(self.policy_fingerprint, str) or not (
            self.policy_fingerprint
        ):
            raise ValueError("PinnedTarget.policy_fingerprint is required.")

        if type(self.ttl_seconds) is not int or not (
            1 <= self.ttl_seconds <= MAX_AUTHORIZATION_TTL_SECONDS
        ):
            raise ValueError("PinnedTarget.ttl_seconds is out of range.")

        if (
            type(self.expires_at) not in {int, float}
            or isinstance(self.expires_at, bool)
            or not math.isfinite(self.expires_at)
            or self.expires_at <= 0
        ):
            raise ValueError("PinnedTarget.expires_at must be positive.")

        if self.requested.kind == "cidr":
            if self.network != self.requested.network:
                raise ValueError("CIDR pin network does not match the target.")

            if self.addresses:
                raise ValueError("CIDR pins must not contain individual addresses.")

            return

        if self.network is not None:
            raise ValueError("Only CIDR pins may carry a network.")

        if self.requested.kind in {"ipv4", "ipv6"}:
            if self.addresses != (self.requested.normalized,):
                raise ValueError("IP pin does not match the requested address.")

            return

        if not self.addresses:
            raise ValueError("Hostname pins require resolved addresses.")

    def is_expired(self, now: float) -> bool:
        """Return True when the pin is no longer valid at ``now``."""

        return now >= self.expires_at


@dataclass(frozen=True, slots=True, weakref_slot=True)
class AuthorizationCapability:
    """Operation-bound capability issued by the authorization service.

    A capability binds a pin to the exact modules and ports an execution API
    may use.  The private issuer marker prevents ordinary callers from
    constructing an accepted capability accidentally.
    """

    pinned: PinnedTarget
    modules: tuple[str, ...]
    ports: tuple[int, ...]
    policy_fingerprint: str
    expires_at: float
    policy_generation: int | None = field(default=None, compare=False)
    generation: int | None = field(default=None, compare=False, repr=False)
    manager_id: int | str | None = field(default=None, compare=False)
    policy_manager_id: int | str | None = field(default=None, compare=False)
    issuer_manager_id: int | str | None = field(default=None, compare=False)
    manager_identity: int | str | None = field(default=None, compare=False, repr=False)
    _issuer: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._issuer is not _AUTHORIZATION_CAPABILITY_ISSUER:
            raise ValueError("AuthorizationCapability must be issued by authorization service.")

        if not isinstance(self.pinned, PinnedTarget):
            raise TypeError("AuthorizationCapability.pinned is invalid.")

        modules = tuple(sorted(set(_coerce_modules(self.modules))))
        object.__setattr__(self, "modules", modules)
        object.__setattr__(self, "ports", _coerce_ports(self.ports))

        if not isinstance(self.policy_fingerprint, str) or not self.policy_fingerprint:
            raise ValueError("AuthorizationCapability.policy_fingerprint is required.")

        if self.policy_fingerprint != self.pinned.policy_fingerprint:
            raise ValueError("Capability fingerprint does not match its pin.")

        if self.policy_generation is None and self.generation is not None:
            object.__setattr__(self, "policy_generation", self.generation)
        if self.generation is None and self.policy_generation is not None:
            object.__setattr__(self, "generation", self.policy_generation)

        manager_values = (
            self.manager_id,
            self.policy_manager_id,
            self.issuer_manager_id,
            self.manager_identity,
        )
        provided_manager_values = [
            value for value in manager_values if value is not None
        ]
        if provided_manager_values and len(set(provided_manager_values)) != 1:
            raise ValueError(
                "AuthorizationCapability manager identity fields disagree."
            )

        resolved_manager_id = next(
            (value for value in manager_values if value is not None),
            None,
        )
        object.__setattr__(self, "manager_id", resolved_manager_id)
        object.__setattr__(self, "policy_manager_id", resolved_manager_id)
        object.__setattr__(self, "issuer_manager_id", resolved_manager_id)
        object.__setattr__(self, "manager_identity", resolved_manager_id)

        for generation_value in (self.policy_generation, self.generation):
            if generation_value is not None and (
                type(generation_value) is not int
                or isinstance(generation_value, bool)
            ):
                raise ValueError(
                    "AuthorizationCapability generation must be an integer or None."
                )

        if (
            type(self.expires_at) not in {int, float}
            or isinstance(self.expires_at, bool)
            or not math.isfinite(self.expires_at)
            or self.expires_at != self.pinned.expires_at
        ):
            raise ValueError("AuthorizationCapability.expires_at does not match its pin.")

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at


def _register_authorization_capability(capability: AuthorizationCapability) -> None:
    """Register a capability created by the authorization service."""

    key = id(capability)

    def cleanup(reference: weakref.ref) -> None:
        _authorization_capability_cleanup(key, reference)

    with _AUTHORIZATION_CAPABILITY_REGISTRY_LOCK:
        _ISSUED_AUTHORIZATION_CAPABILITIES[key] = weakref.ref(
            capability,
            cleanup,
        )


def _is_issued_authorization_capability(value: object) -> bool:
    """Check object identity, rejecting copied/replaced capabilities."""

    with _AUTHORIZATION_CAPABILITY_REGISTRY_LOCK:
        reference = _ISSUED_AUTHORIZATION_CAPABILITIES.get(id(value))
        return reference is not None and reference() is value


@dataclass(frozen=True, slots=True)
class ScopePolicy:
    """Rules that define what WebRecon is allowed to assess."""

    allowed_networks: tuple[IPNetwork, ...]
    allowed_hosts: frozenset[str] = frozenset()
    allowed_ports: tuple[int, ...] = (80, 443, 5000, 8000, 8443)
    allowed_modules: frozenset[str] = frozenset(
        {"scan", "http", "tls", "traffic"}
    )
    allow_public_targets: bool = False
    max_hosts: int = DEFAULT_MAX_TARGET_HOSTS

    def __post_init__(self) -> None:
        if isinstance(self.allowed_networks, (str, bytes)):
            raise TypeError(
                "allowed_networks must be a sequence of IP network objects."
            )

        try:
            networks = tuple(self.allowed_networks)
        except TypeError as error:
            raise TypeError(
                "allowed_networks must be a sequence of IP network objects."
            ) from error

        unique_networks: list[IPNetwork] = []
        seen_networks: set[str] = set()

        for network in networks:
            normalized = _coerce_network(network, "allowed_networks")
            key = str(normalized)

            if key not in seen_networks:
                seen_networks.add(key)
                unique_networks.append(normalized)

        object.__setattr__(self, "allowed_networks", tuple(unique_networks))
        object.__setattr__(self, "allowed_hosts", _coerce_hosts(self.allowed_hosts))
        object.__setattr__(self, "allowed_ports", _coerce_ports(self.allowed_ports))
        object.__setattr__(
            self,
            "allowed_modules",
            _coerce_modules(self.allowed_modules),
        )

        if type(self.allow_public_targets) is not bool:
            raise TypeError("allow_public_targets must be a boolean.")

        if (
            type(self.max_hosts) is not int
            or not 1 <= self.max_hosts <= MAX_TARGET_HOSTS_LIMIT
        ):
            raise ValueError("max_hosts is out of range.")


@dataclass(frozen=True, slots=True)
class AuthorizationSettings:
    """Operational limits for resolution and authorization pinning."""

    dns_timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS
    max_resolved_addresses: int = DEFAULT_MAX_RESOLVED_ADDRESSES
    ttl_seconds: int = DEFAULT_AUTHORIZATION_TTL_SECONDS

    def __post_init__(self) -> None:
        if (
            type(self.dns_timeout_seconds) not in {int, float}
            or isinstance(self.dns_timeout_seconds, bool)
            or not math.isfinite(self.dns_timeout_seconds)
            or not 0.1 <= self.dns_timeout_seconds <= MAX_DNS_TIMEOUT_SECONDS
        ):
            raise ValueError("dns_timeout_seconds is out of range.")

        object.__setattr__(
            self,
            "dns_timeout_seconds",
            float(self.dns_timeout_seconds),
        )

        if (
            type(self.max_resolved_addresses) is not int
            or not 1
            <= self.max_resolved_addresses
            <= MAX_RESOLVED_ADDRESSES_LIMIT
        ):
            raise ValueError("max_resolved_addresses is out of range.")

        if (
            type(self.ttl_seconds) is not int
            or not 1 <= self.ttl_seconds <= MAX_AUTHORIZATION_TTL_SECONDS
        ):
            raise ValueError("ttl_seconds is out of range.")


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """The result of applying a scope policy to a target.

    Every allowed decision has a pin. This prevents downstream code from
    receiving an apparently authorized hostname without the concrete addresses
    that the authorization boundary approved.
    """

    allowed: bool
    reason: str
    target: TargetSpec | None = None
    pinned: PinnedTarget | None = None
    capability: AuthorizationCapability | None = None
    effective_ips: tuple[str, ...] = ()
    effective_ports: tuple[int, ...] = ()
    effective_modules: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.allowed) is not bool:
            raise TypeError("AuthorizationDecision.allowed must be a boolean.")

        if not isinstance(self.reason, str) or not self.reason:
            raise ValueError("AuthorizationDecision.reason is required.")

        if self.target is not None and not isinstance(self.target, TargetSpec):
            raise TypeError("AuthorizationDecision.target is invalid.")

        if self.pinned is not None and not isinstance(self.pinned, PinnedTarget):
            raise TypeError("AuthorizationDecision.pinned is invalid.")

        if self.capability is not None and not isinstance(
            self.capability,
            AuthorizationCapability,
        ):
            raise TypeError("AuthorizationDecision.capability is invalid.")

        if (
            self.capability is not None
            and not _is_issued_authorization_capability(self.capability)
        ):
            raise ValueError("AuthorizationDecision.capability was not issued by authorization service.")

        effective_ips = _coerce_ip_tuple(
            self.effective_ips,
            "effective_ips",
        )
        object.__setattr__(
            self,
            "effective_ips",
            tuple(sorted(set(effective_ips))),
        )

        object.__setattr__(
            self,
            "effective_ports",
            _coerce_ports(self.effective_ports),
        )
        object.__setattr__(
            self,
            "effective_modules",
            tuple(sorted(set(_coerce_modules(self.effective_modules)))),
        )

        if isinstance(self.warnings, (str, bytes)):
            raise TypeError("warnings must be a sequence of strings.")

        try:
            warnings = tuple(self.warnings)
        except TypeError as error:
            raise TypeError(
                "warnings must be a sequence of strings."
            ) from error

        if any(not isinstance(warning, str) for warning in warnings):
            raise TypeError("warnings must contain strings only.")

        object.__setattr__(self, "warnings", warnings)

        if self.pinned is not None:
            if self.target is None:
                object.__setattr__(self, "target", self.pinned.requested)
            elif self.target != self.pinned.requested:
                raise ValueError("Decision target does not match the pin.")

            if self.effective_ips and self.effective_ips != self.pinned.addresses:
                raise ValueError("effective_ips does not match the pin.")

            if not self.effective_ips and self.pinned.addresses:
                object.__setattr__(
                    self,
                    "effective_ips",
                    self.pinned.addresses,
                )

            if self.capability is not None and self.capability.pinned != self.pinned:
                raise ValueError("Decision capability does not match the pin.")

            if self.capability is not None:
                if self.effective_ports and self.effective_ports != self.capability.ports:
                    raise ValueError("Decision ports do not match the capability.")
                if not self.effective_ports:
                    object.__setattr__(self, "effective_ports", self.capability.ports)

                if (
                    self.effective_modules
                    and self.effective_modules != self.capability.modules
                ):
                    raise ValueError("Decision modules do not match the capability.")
                if not self.effective_modules:
                    object.__setattr__(
                        self,
                        "effective_modules",
                        self.capability.modules,
                    )

        if not self.allowed:
            if self.pinned is not None:
                raise ValueError("Denied decisions cannot carry a pin.")

            if self.capability is not None:
                raise ValueError("Denied decisions cannot carry a capability.")

            if self.effective_ips or self.effective_ports:
                raise ValueError(
                    "Denied decisions cannot carry effective addresses or ports."
                )

            if self.effective_modules:
                raise ValueError(
                    "Denied decisions cannot carry effective modules."
                )
        elif self.pinned is None or self.capability is None:
            raise ValueError("Allowed decisions must carry a pin and capability.")
