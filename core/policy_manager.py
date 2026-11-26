"""Atomic, authoritative scope-policy snapshots for live revocation.

Security notes:
- PolicyManager owns the authoritative policy snapshot and generation.
- issuance_lock() is an internal synchronization primitive. Lock ordering is
  PolicyManager._lock, then the capability registry lock.
- Manager identity is process-local and can be spoofed by in-process code.
- Python cannot make authorization validation atomic with socket.connect() or
  subprocess.Popen(); those remain check-to-use races.
"""

from __future__ import annotations

import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from core.authorization import policy_fingerprint
from models import ScopePolicy


class PolicyUnavailableError(RuntimeError):
    """Raised when no validated authoritative policy is available."""


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    """One complete immutable policy generation."""

    policy: ScopePolicy
    fingerprint: str
    generation: int


class PolicyManager:
    """Publish complete immutable policies with atomic replacement.

    Reloading is explicit. A failed reload marks the manager unavailable so
    callers fail closed rather than silently continuing with a stale policy.
    """

    def __init__(self, initial_policy: ScopePolicy | None = None) -> None:
        self._lock = threading.RLock()
        self._snapshot: PolicySnapshot | None = None
        self._generation = 0
        self._unavailable_reason: str | None = "No policy has been loaded."
        # A process-unique identity prevents generation numbers from one
        # manager being accepted by an unrelated manager.
        self._manager_identity = uuid.uuid4().hex
        self.id = self._manager_identity
        self.identity = self.id
        self.manager_id = self.id
        self.instance_id = self.id

        if initial_policy is not None:
            self.replace(initial_policy)

    def current(self) -> PolicySnapshot:
        """Return one complete current snapshot or fail closed."""

        with self._lock:
            if self._snapshot is None or self._unavailable_reason is not None:
                raise PolicyUnavailableError("Authoritative policy is unavailable.")
            return self._snapshot

    def replace(self, policy: ScopePolicy) -> PolicySnapshot:
        """Atomically publish an already-validated immutable policy."""

        if not isinstance(policy, ScopePolicy):
            raise TypeError("policy must be a ScopePolicy.")

        fingerprint = policy_fingerprint(policy)
        with self._lock:
            self._generation += 1
            snapshot = PolicySnapshot(policy, fingerprint, self._generation)
            self._snapshot = snapshot
            self._unavailable_reason = None
            return snapshot

    def reload(self, loader: Callable[[], ScopePolicy]) -> PolicySnapshot:
        """Load then atomically publish a policy, failing closed on error."""

        if not callable(loader):
            self.mark_unavailable("Policy reload configuration is invalid.")
            raise PolicyUnavailableError("Authoritative policy is unavailable.")

        try:
            policy = loader()
            return self.replace(policy)
        except Exception as error:
            self.mark_unavailable("Policy reload failed.")
            raise PolicyUnavailableError("Authoritative policy is unavailable.") from error

    def mark_unavailable(self, reason: str = "Policy is unavailable.") -> None:
        """Fail closed until a successful replacement restores availability."""

        with self._lock:
            self._unavailable_reason = reason

    @contextmanager
    def _issuance_lock(self):
        """Internal synchronization primitive.

        Hold the manager lock across final generation validation and registration.

        Lock ordering: PolicyManager._lock must be acquired before the capability
        registry lock. Registry operations never acquire PolicyManager._lock, so
        this ordering is acyclic. Keep the critical section short and do not
        perform DNS resolution, policy evaluation, network operations, or
        subprocess execution while holding it.
        """

        with self._lock:
            yield self


_DEFAULT_POLICY_MANAGER = PolicyManager()


def get_policy_manager() -> PolicyManager:
    """Return the application-wide authoritative policy manager."""

    return _DEFAULT_POLICY_MANAGER
