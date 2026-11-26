"""Scope policy, bounded resolution, and immutable authorization pins.

Security notes:
- Authorization must be bound to the authoritative PolicyManager snapshot.
- Capability fingerprints represent the authoritative policy supplied to
  authorize_target(); callers cannot substitute a more permissive policy.
- Manager identity is an in-process binding, not a cross-process credential.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import time
from collections.abc import Callable

from core.net import (
    address_in_scope,
    is_blocked_address,
    is_public_address,
    is_public_network,
    network_in_scope,
    network_overlaps_blocked,
)
from core.resolver import ResolutionError, Resolver, SystemResolver
from models import (
    _AUTHORIZATION_CAPABILITY_ISSUER,
    _register_authorization_capability,
    AuthorizationDecision,
    AuthorizationCapability,
    AuthorizationSettings,
    PinnedTarget,
    ScopePolicy,
    TargetSpec,
    canonicalize_ip,
)


def _deny(
    reason: str,
    target: TargetSpec | None = None,
    *,
    warnings: tuple[str, ...] = (),
) -> AuthorizationDecision:
    return AuthorizationDecision(
        allowed=False,
        reason=reason,
        target=target,
        warnings=warnings,
    )


def policy_fingerprint(policy: ScopePolicy) -> str:
    """Return a stable digest of every field that determines scope."""

    if not isinstance(policy, ScopePolicy):
        raise TypeError("policy must be a ScopePolicy.")

    effective_policy = {
        "allowed_hosts": sorted(policy.allowed_hosts),
        "allowed_modules": sorted(policy.allowed_modules),
        "allowed_networks": sorted(
            str(network) for network in policy.allowed_networks
        ),
        "allowed_ports": list(policy.allowed_ports),
        "allow_public_targets": policy.allow_public_targets,
        "max_hosts": policy.max_hosts,
        "version": 1,
    }
    encoded = json.dumps(
        effective_policy,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _effective_ports(
    requested_ports: object,
    policy: ScopePolicy,
) -> tuple[tuple[int, ...], str | None]:
    if requested_ports is None or isinstance(requested_ports, (str, bytes)):
        return (), "Requested ports must be a sequence of integers."

    try:
        supplied_ports = tuple(requested_ports)
    except TypeError:
        return (), "Requested ports must be a sequence of integers."

    if not supplied_ports:
        return tuple(policy.allowed_ports), None

    if any(type(port) is not int for port in supplied_ports):
        return (), "Requested ports must contain integers only."

    ports = tuple(sorted(set(supplied_ports)))

    if any(port < 1 or port > 65535 for port in ports):
        return (), "Port numbers must be between 1 and 65535."

    disallowed = [port for port in ports if port not in policy.allowed_ports]
    if disallowed:
        return (), "Ports outside the authorized scope: " + ", ".join(
            str(port) for port in disallowed
        )

    return ports, None


def _effective_modules(
    requested_modules: object,
    policy: ScopePolicy,
) -> tuple[tuple[str, ...], str | None]:
    if requested_modules is None or isinstance(requested_modules, (str, bytes)):
        return (), "Requested modules must be a sequence of names."

    try:
        supplied_modules = tuple(requested_modules)
    except TypeError:
        return (), "Requested modules must be a sequence of names."

    if not supplied_modules:
        return tuple(sorted(policy.allowed_modules)), None

    if any(not isinstance(module, str) for module in supplied_modules):
        return (), "Requested modules must contain names only."

    modules = tuple(sorted(set(supplied_modules)))
    disallowed = [
        module for module in modules if module not in policy.allowed_modules
    ]
    if disallowed:
        return (), "Modules outside the authorized scope: " + ", ".join(
            disallowed
        )

    return modules, None


def _authorize_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    policy: ScopePolicy,
    *,
    hostname: bool = False,
) -> str | None:
    """Return a denial reason, or ``None`` when the address is in scope."""

    prefix = "Hostname resolves to " if hostname else "Target address is "
    if is_blocked_address(address):
        return prefix + "blocked by policy."

    if not policy.allow_public_targets and is_public_address(address):
        if hostname:
            return (
                "Hostname resolves to a public address; public targets are "
                "disabled by the scope policy."
            )
        return "Public targets are disabled by the scope policy."

    if not address_in_scope(address, policy.allowed_networks, policy.allowed_hosts):
        if hostname:
            return "Hostname resolves outside the authorized scope."
        return "Target is outside the authorized scope."

    return None


def _make_pin(
    target: TargetSpec,
    policy: ScopePolicy,
    settings: AuthorizationSettings,
    now: float,
    *,
    addresses: tuple[str, ...] = (),
    network=None,
) -> PinnedTarget:
    return PinnedTarget(
        requested=target,
        addresses=addresses,
        network=network,
        policy_fingerprint=policy_fingerprint(policy),
        ttl_seconds=settings.ttl_seconds,
        expires_at=now + settings.ttl_seconds,
    )


def _make_capability(
    pin: PinnedTarget,
    policy: ScopePolicy,
    *,
    modules: tuple[str, ...],
    ports: tuple[int, ...],
    policy_generation=None,
    policy_manager=None,
    manager_id=None,
) -> AuthorizationCapability:
    """Issue an operation-bound capability for an authorized pin.

    The authoritative manager is mandatory. Final generation validation and
    registry registration occur while holding ``policy_manager._issuance_lock()``,
    with lock ordering ``PolicyManager._lock`` -> capability registry lock.
    """

    if policy_manager is None:
        raise PolicyGenerationChangedError(
            "Authoritative policy manager is required."
        )

    if policy_generation is None:
        raise PolicyGenerationChangedError(
            "Authoritative policy generation is required."
        )

    fingerprint = policy_fingerprint(policy)

    resolved_manager_id = manager_id
    if resolved_manager_id is None:
        resolved_manager_id = getattr(policy_manager, "manager_id", None)
    if resolved_manager_id is None:
        resolved_manager_id = getattr(policy_manager, "id", None)

    if resolved_manager_id is None:
        raise PolicyGenerationChangedError(
            "Authoritative manager identity is required."
        )

    # Final validation and registration are atomic with respect to
    # PolicyManager.replace()/mark_unavailable().
    with policy_manager._issuance_lock():
        try:
            authoritative_snapshot = policy_manager.current()
        except Exception as error:
            raise PolicyGenerationChangedError(
                "Authoritative policy is unavailable."
            ) from error

        if authoritative_snapshot.generation != policy_generation:
            raise PolicyGenerationChangedError(
                "Authoritative policy changed during authorization."
            )

        if policy_fingerprint(policy) != policy_fingerprint(
            authoritative_snapshot.policy
        ):
            raise PolicyGenerationChangedError(
                "Supplied policy does not match authoritative policy."
            )

        capability = AuthorizationCapability(
            pinned=pin,
            modules=modules,
            ports=ports,
            policy_fingerprint=fingerprint,
            expires_at=pin.expires_at,
            policy_generation=policy_generation,
            generation=policy_generation,
            manager_id=resolved_manager_id,
            policy_manager_id=resolved_manager_id,
            issuer_manager_id=resolved_manager_id,
            manager_identity=resolved_manager_id,
            _issuer=_AUTHORIZATION_CAPABILITY_ISSUER,
        )

        _register_authorization_capability(capability)
        return capability


def _allow(
    *,
    target: TargetSpec,
    pin: PinnedTarget,
    policy: ScopePolicy,
    ports: tuple[int, ...],
    modules: tuple[str, ...],
    warnings: tuple[str, ...] = (),
    policy_generation=None,
    policy_manager=None,
    manager_id=None,
) -> AuthorizationDecision:
    try:
        capability = _make_capability(
            pin,
            policy,
            modules=modules,
            ports=ports,
            policy_generation=policy_generation,
            policy_manager=policy_manager,
            manager_id=manager_id,
        )
    except PolicyGenerationChangedError:
        return _deny(
            "Authoritative policy changed during authorization.",
            target,
        )
    return AuthorizationDecision(
        allowed=True,
        reason="Target is within the authorized scope.",
        target=target,
        pinned=pin,
        capability=capability,
        effective_ips=pin.addresses,
        effective_ports=ports,
        effective_modules=modules,
        warnings=warnings,
    )


def pin_is_valid(
    pin: PinnedTarget,
    policy: ScopePolicy,
    *,
    now: float | None = None,
) -> bool:
    """Validate a prior pin at the final connection boundary, fail-closed."""

    if not isinstance(pin, PinnedTarget) or not isinstance(policy, ScopePolicy):
        return False

    current_time = time.monotonic() if now is None else now
    if (
        type(current_time) not in {int, float}
        or isinstance(current_time, bool)
        or not math.isfinite(current_time)
        or pin.is_expired(float(current_time))
        or pin.policy_fingerprint != policy_fingerprint(policy)
    ):
        return False

    if pin.requested.kind == "cidr":
        network = pin.network
        return bool(
            network is not None
            and network.num_addresses <= policy.max_hosts
            and network_in_scope(network, policy.allowed_networks)
            and not network_overlaps_blocked(network)
            and (policy.allow_public_targets or not is_public_network(network))
        )

    if not pin.addresses:
        return False

    try:
        addresses = tuple(ipaddress.ip_address(address) for address in pin.addresses)
    except ValueError:
        return False

    return all(
        _authorize_address(address, policy, hostname=True) is None
        for address in addresses
    )


class PolicyGenerationChangedError(Exception):
    """Raised when authoritative policy changes during issuance."""


def get_policy_manager():
    """Return the authoritative policy manager, or None if unavailable.

    Imported lazily to avoid a circular import with ``core.policy_manager``.
    Tests may replace this module-level function to inject a manager.
    """

    try:
        from core.policy_manager import get_policy_manager as _get_policy_manager
    except Exception:
        return None

    try:
        return _get_policy_manager()
    except Exception:
        return None


def authorize_target(
    target: TargetSpec,
    policy: ScopePolicy,
    *,
    authorized: bool,
    requested_ports: tuple[int, ...] = (),
    requested_modules: tuple[str, ...] = (),
    resolver: Resolver | None = None,
    settings: AuthorizationSettings | None = None,
    clock: Callable[[], float] = time.monotonic,
    policy_manager=None,
    manager=None,
    policy_generation=None,
) -> AuthorizationDecision:
    """Authorize a target and issue an expiring immutable connection pin.

    Hostname resolution occurs only through ``SystemResolver`` (or a
    test-injected resolver). ``TargetSpec.resolved_ips`` is a legacy display
    field and is never treated as evidence of DNS authorization.
    """

    if policy is not None and not isinstance(policy, ScopePolicy):
        return _deny("Invalid scope policy.", target)
    if authorized is not True:
        return _deny(
            "Explicit authorization is required before assessing a target.",
            target,
        )

    if manager is not None and policy_manager is None:
        policy_manager = manager

    if policy_manager is None:
        try:
            policy_manager = get_policy_manager()
        except Exception:
            policy_manager = None

    if policy_manager is None:
        return _deny(
            "Authoritative policy is unavailable.",
            target,
        )

    try:
        authoritative_snapshot = policy_manager.current()
    except Exception:
        return _deny(
            "Authoritative policy is unavailable.",
            target,
        )

    authoritative_policy = authoritative_snapshot.policy
    start_generation = authoritative_snapshot.generation

    if policy is None:
        policy = authoritative_policy
    elif not isinstance(policy, ScopePolicy):
        return _deny("Invalid scope policy.", target)
    elif policy_fingerprint(policy) != policy_fingerprint(authoritative_policy):
        return _deny(
            "Supplied policy does not match authoritative policy.",
            target,
        )

    if (
        policy_generation is not None
        and policy_generation != start_generation
    ):
        return _deny(
            "Authoritative policy generation does not match.",
            target,
        )

    manager_id = getattr(policy_manager, "manager_id", None)
    if manager_id is None:
        manager_id = getattr(policy_manager, "id", None)

    if settings is None:
        settings = AuthorizationSettings()
    if not isinstance(settings, AuthorizationSettings):
        return _deny("Invalid authorization settings.", target)
    if not callable(clock):
        return _deny("Invalid authorization clock.", target)

    ports, port_error = _effective_ports(requested_ports, policy)
    if port_error:
        return _deny(port_error, target)

    modules, module_error = _effective_modules(requested_modules, policy)
    if module_error:
        return _deny(module_error, target)

    try:
        current_time = clock()
    except Exception:
        return _deny("Authorization clock failed.", target)
    if (
        type(current_time) not in {int, float}
        or isinstance(current_time, bool)
        or not math.isfinite(current_time)
    ):
        return _deny("Authorization clock returned an invalid value.", target)
    current_time = float(current_time)

    warnings: list[str] = []

    if target.kind == "cidr":
        network = target.network
        if network is None:
            return _deny("CIDR target is missing network information.", target)
        if network.num_addresses > policy.max_hosts:
            return _deny(
                "CIDR range contains "
                f"{network.num_addresses} addresses; the maximum is "
                f"{policy.max_hosts}.",
                target,
            )
        if not network_in_scope(network, policy.allowed_networks):
            return _deny("CIDR range is outside the authorized scope.", target)
        if network_overlaps_blocked(network):
            return _deny("CIDR range includes a blocked address range.", target)
        if not policy.allow_public_targets and is_public_network(network):
            return _deny("Public targets are disabled by the scope policy.", target)

        warnings.append(f"CIDR range contains {network.num_addresses} addresses.")
        if policy_manager is not None and start_generation is not None:
            _current_generation = None
            try:
                _current_generation = policy_manager.current().generation
            except Exception:
                _current_generation = None
            if _current_generation != start_generation:
                return _deny(
                    "Authoritative policy changed during authorization.",
                    target,
                )
            issued_generation = _current_generation
        else:
            issued_generation = policy_generation
        pin = _make_pin(target, policy, settings, current_time, network=network)
        return _allow(
            target=target,
            pin=pin,
            policy=policy,
            ports=ports,
            modules=modules,
            warnings=tuple(warnings),
            policy_generation=issued_generation,
            policy_manager=policy_manager,
            manager_id=manager_id,
        )

    if target.kind in {"ipv4", "ipv6"}:
        try:
            address = canonicalize_ip(target.normalized)
        except (TypeError, ValueError):
            return _deny("Invalid target address.", target)
        reason = _authorize_address(address, policy)
        if reason:
            return _deny(reason, target)
        if address.is_loopback:
            warnings.append("Target is the local machine.")
        addresses = (str(address),)
        if policy_manager is not None and start_generation is not None:
            _current_generation = None
            try:
                _current_generation = policy_manager.current().generation
            except Exception:
                _current_generation = None
            if _current_generation != start_generation:
                return _deny(
                    "Authoritative policy changed during authorization.",
                    target,
                )
            issued_generation = _current_generation
        else:
            issued_generation = policy_generation
        pin = _make_pin(target, policy, settings, current_time, addresses=addresses)
        return _allow(
            target=target,
            pin=pin,
            policy=policy,
            ports=ports,
            modules=modules,
            warnings=tuple(warnings),
            policy_generation=issued_generation,
            policy_manager=policy_manager,
            manager_id=manager_id,
        )

    if target.kind == "hostname":
        if resolver is None:
            resolver = SystemResolver(
                timeout_seconds=settings.dns_timeout_seconds,
                max_addresses=settings.max_resolved_addresses,
            )
        if not callable(getattr(resolver, "resolve", None)):
            return _deny("Invalid hostname resolver.", target)
        try:
            resolved_values = resolver.resolve(target.normalized)
            if isinstance(resolved_values, (str, bytes)):
                raise ResolutionError("Hostname resolution returned invalid data.")
            raw_addresses = tuple(resolved_values)
        except ResolutionError as error:
            return _deny(str(error), target)
        except Exception:
            return _deny("Hostname resolution failed.", target)

        if not raw_addresses:
            return _deny("Hostname did not resolve to any addresses.", target)
        if len(raw_addresses) > settings.max_resolved_addresses:
            return _deny("Hostname resolves to too many addresses.", target)

        try:
            addresses = tuple(
                sorted({str(canonicalize_ip(value)) for value in raw_addresses})
            )
        except (TypeError, ValueError):
            return _deny("Hostname resolved to an invalid address.", target)
        if not addresses or len(addresses) > settings.max_resolved_addresses:
            return _deny("Hostname resolves to too many addresses.", target)

        for address_text in addresses:
            reason = _authorize_address(
                ipaddress.ip_address(address_text), policy, hostname=True
            )
            if reason:
                return _deny(reason, target)

        if len(addresses) > 1:
            warnings.append("Hostname resolves to multiple addresses; all are in scope.")
        if policy_manager is not None and start_generation is not None:
            _current_generation = None
            try:
                _current_generation = policy_manager.current().generation
            except Exception:
                _current_generation = None
            if _current_generation != start_generation:
                return _deny(
                    "Authoritative policy changed during authorization.",
                    target,
                )
            issued_generation = _current_generation
        else:
            issued_generation = policy_generation
        pin = _make_pin(target, policy, settings, current_time, addresses=addresses)
        return _allow(
            target=target,
            pin=pin,
            policy=policy,
            ports=ports,
            modules=modules,
            warnings=tuple(warnings),
            policy_generation=issued_generation,
            policy_manager=policy_manager,
            manager_id=manager_id,
        )

    return _deny("Unsupported target type.", target)
