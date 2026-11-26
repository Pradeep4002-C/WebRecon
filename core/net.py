"""Centralized address and network security classification.

The rules are intentionally explicit. A single ``ipaddress`` property is never
treated as the whole policy: blocked ranges, safe private ranges, loopback and
IPv4-mapped forms are all handled together.
"""

from __future__ import annotations

import ipaddress
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

from models import IPAddress, IPNetwork, canonicalize_ip


# The only ranges that may be assessed when public targets are disabled.
SAFE_PRIVATE_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

# Explicit blocked ranges. These are combined with the relevant ipaddress
# properties, not replaced by them.
BLOCKED_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

MAPPED_IPV4_NETWORK = ipaddress.ip_network("::ffff:0:0/96")


class NetworkPolicyError(ValueError):
    """Raised when a network cannot be used under the security policy."""


def _same_version(left: IPAddress | IPNetwork, right: IPAddress | IPNetwork) -> bool:
    return left.version == right.version


def is_ipv4_mapped_network(network: IPNetwork) -> bool:
    """Return True when an IPv6 network is inside the IPv4-mapped range."""

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    return (
        isinstance(network, IPv6Network)
        and network.subnet_of(MAPPED_IPV4_NETWORK)
    )


def is_blocked_address(address: IPAddress) -> bool:
    """Return True when an address must never be assessed.

    Loopback is the explicit exception: it is allowed when the scope policy
    contains it. IPv4-mapped IPv6 addresses are canonicalized first.
    """

    if not isinstance(address, (IPv4Address, IPv6Address)):
        raise TypeError("Expected an IP address object.")

    try:
        canonical = canonicalize_ip(str(address))
    except (TypeError, ValueError):
        return True

    if canonical.is_loopback:
        return False

    if (
        canonical.is_unspecified
        or canonical.is_multicast
        or canonical.is_link_local
        or canonical.is_reserved
    ):
        return True

    for blocked in BLOCKED_NETWORKS:
        if _same_version(canonical, blocked) and canonical in blocked:
            return True

    return False


def network_overlaps_blocked(network: IPNetwork) -> bool:
    """Return True when a network overlaps any blocked range.

    This is intentionally overlap-based. A network does not need to be fully
    contained in a blocked range to be rejected.
    """

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    if network.is_loopback:
        return False

    if (
        network.is_unspecified
        or network.is_multicast
        or network.is_link_local
        or network.is_reserved
    ):
        return True

    for blocked in BLOCKED_NETWORKS:
        if _same_version(network, blocked) and network.overlaps(blocked):
            return True

    return False


def is_safe_private_address(address: IPAddress) -> bool:
    """Return True when an address is in the approved private/loopback set."""

    if not isinstance(address, (IPv4Address, IPv6Address)):
        raise TypeError("Expected an IP address object.")

    try:
        canonical = canonicalize_ip(str(address))
    except (TypeError, ValueError):
        return False

    for network in SAFE_PRIVATE_NETWORKS:
        if _same_version(canonical, network) and canonical in network:
            return True

    return False


def is_safe_private_network(network: IPNetwork) -> bool:
    """Return True when a network is fully inside the approved private set."""

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    if is_ipv4_mapped_network(network):
        return False

    for safe_network in SAFE_PRIVATE_NETWORKS:
        if _same_version(network, safe_network) and network.subnet_of(
            safe_network
        ):
            return True

    return False


def validate_network(
    network: IPNetwork,
    *,
    require_private: bool = False,
) -> None:
    """Validate a configured or requested network against security rules.

    Any overlap with a blocked range is rejected. When ``require_private`` is
    true, the network must also be fully contained in the approved private set.
    """

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    if type(require_private) is not bool:
        raise TypeError("require_private must be a boolean.")

    if is_ipv4_mapped_network(network):
        raise NetworkPolicyError("IPv4-mapped IPv6 networks are not supported.")

    if network_overlaps_blocked(network):
        raise NetworkPolicyError("Network overlaps a blocked address range.")

    if require_private and not is_safe_private_network(network):
        raise NetworkPolicyError(
            "Network is outside the approved private address ranges."
        )


def is_public_address(address: IPAddress) -> bool:
    """Return True for a globally routable address outside the private set."""

    if not isinstance(address, (IPv4Address, IPv6Address)):
        raise TypeError("Expected an IP address object.")

    try:
        canonical = canonicalize_ip(str(address))
    except (TypeError, ValueError):
        return False

    return canonical.is_global and not is_safe_private_address(canonical)


def is_public_network(network: IPNetwork) -> bool:
    """Return True for a globally routable network outside the private set."""

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    return network.is_global and not is_safe_private_network(network)


def address_in_scope(
    address: IPAddress,
    allowed_networks: tuple[IPNetwork, ...],
    allowed_hosts: frozenset[str],
) -> bool:
    """Return True when an address is in an allowed network or exact host."""

    if not isinstance(address, (IPv4Address, IPv6Address)):
        raise TypeError("Expected an IP address object.")

    try:
        canonical = canonicalize_ip(str(address))
    except (TypeError, ValueError):
        return False

    if str(canonical) in allowed_hosts:
        return True

    for network in allowed_networks:
        if _same_version(canonical, network) and canonical in network:
            return True

    return False


def network_in_scope(
    network: IPNetwork,
    allowed_networks: tuple[IPNetwork, ...],
) -> bool:
    """Return True when a network is fully contained in an allowed network."""

    if not isinstance(network, (IPv4Network, IPv6Network)):
        raise TypeError("Expected an IP network object.")

    for allowed in allowed_networks:
        if _same_version(network, allowed) and network.subnet_of(allowed):
            return True

    return False
