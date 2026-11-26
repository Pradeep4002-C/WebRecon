"""Bounded hostname resolution for the authorization boundary.

Resolution is deliberately not performed by target parsing or by downstream
scanners. This module provides a fail-closed resolver with a hard worker cap,
a timeout, and an address-count limit.
"""

from __future__ import annotations

import math
import socket
import threading
import time
from concurrent.futures import Future, TimeoutError as FutureTimeoutError
from typing import Callable, Protocol

from models import (
    MAX_DNS_TIMEOUT_SECONDS,
    MAX_RESOLVED_ADDRESSES_LIMIT,
    canonicalize_ip,
)


MAX_RESOLVER_WORKERS = 32
DEFAULT_RESOLVER_WORKERS = 4


class ResolutionError(ValueError):
    """Raised when a hostname cannot be resolved safely."""


class Resolver(Protocol):
    """Minimal resolver interface used by the authorization boundary."""

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Resolve a hostname to a sorted tuple of canonical IP strings."""


def _validate_hostname(hostname: str) -> None:
    if not isinstance(hostname, str):
        raise ResolutionError("Invalid hostname.")

    if not hostname or len(hostname) > 253 or not hostname.isascii():
        raise ResolutionError("Invalid hostname.")

    if "%" in hostname:
        raise ResolutionError("Invalid hostname.")

    if any(
        character.isspace() or ord(character) < 32 or ord(character) == 127
        for character in hostname
    ):
        raise ResolutionError("Invalid hostname.")


class SystemResolver:
    """Resolve hostnames with bounded daemon workers and a timeout.

    A semaphore is acquired before a worker is started. If every worker is
    occupied by a timed-out lookup, subsequent calls fail closed immediately
    instead of accumulating queued work. Timed-out workers are daemon threads
    and eventually release their slot when the operating-system resolver
    returns.
    """

    def __init__(
        self,
        *,
        timeout_seconds: float = 2.0,
        max_addresses: int = 16,
        max_workers: int = DEFAULT_RESOLVER_WORKERS,
        getaddrinfo: Callable[..., list[tuple]] | None = None,
    ) -> None:
        if (
            type(timeout_seconds) not in {int, float}
            or isinstance(timeout_seconds, bool)
            or not math.isfinite(timeout_seconds)
            or not 0.1 <= timeout_seconds <= MAX_DNS_TIMEOUT_SECONDS
        ):
            raise ValueError("timeout_seconds is out of range.")

        if (
            type(max_addresses) is not int
            or not 1 <= max_addresses <= MAX_RESOLVED_ADDRESSES_LIMIT
        ):
            raise ValueError("max_addresses is out of range.")

        if (
            type(max_workers) is not int
            or not 1 <= max_workers <= MAX_RESOLVER_WORKERS
        ):
            raise ValueError("max_workers is out of range.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_addresses = max_addresses
        self.max_workers = max_workers
        self._getaddrinfo = getaddrinfo or socket.getaddrinfo
        self._slots = threading.BoundedSemaphore(max_workers)
        self._state_lock = threading.Lock()
        self._active = 0
        self._closed = False

    @property
    def active_resolutions(self) -> int:
        """Number of worker slots currently held by unresolved lookups."""

        with self._state_lock:
            return self._active

    @property
    def closed(self) -> bool:
        with self._state_lock:
            return self._closed

    def resolve(self, hostname: str) -> tuple[str, ...]:
        """Resolve a hostname or fail closed with ``ResolutionError``."""

        _validate_hostname(hostname)

        with self._state_lock:
            if self._closed:
                raise ResolutionError("Resolver is closed.")

        if not self._slots.acquire(blocking=False):
            raise ResolutionError("Resolver is busy; try again later.")

        with self._state_lock:
            self._active += 1

        future: Future[list[tuple]] = Future()
        worker = threading.Thread(
            target=self._run_lookup,
            args=(hostname, future),
            name="webrecon-dns",
            daemon=True,
        )

        try:
            worker.start()
        except Exception as error:
            self._release_slot()
            raise ResolutionError("Could not start hostname resolution.") from error

        try:
            records = future.result(timeout=self.timeout_seconds)
        except FutureTimeoutError as error:
            raise ResolutionError("Hostname resolution timed out.") from error
        except (socket.gaierror, OSError, UnicodeError) as error:
            raise ResolutionError("Could not resolve hostname.") from error
        except ResolutionError:
            raise
        except Exception as error:
            raise ResolutionError("Hostname resolution failed.") from error

        return self._parse_records(records)

    def wait_for_idle(self, timeout: float = 1.0) -> bool:
        """Wait for timed-out workers to release their slots."""

        deadline = time.monotonic() + timeout

        while self.active_resolutions:
            if time.monotonic() >= deadline:
                return False

            time.sleep(0.005)

        return True

    def close(self) -> None:
        """Stop accepting new lookups; running workers finish on their own."""

        with self._state_lock:
            self._closed = True

    def _run_lookup(
        self,
        hostname: str,
        future: Future[list[tuple]],
    ) -> None:
        try:
            records = self._getaddrinfo(
                hostname,
                None,
                type=socket.SOCK_STREAM,
            )
            future.set_result(records)
        except BaseException as error:
            try:
                future.set_exception(error)
            except Exception:
                pass
        finally:
            self._release_slot()

    def _release_slot(self) -> None:
        with self._state_lock:
            if self._active > 0:
                self._active -= 1

        try:
            self._slots.release()
        except ValueError:
            # A defensive guard against an accidental double release.
            pass

    def _parse_records(self, records: object) -> tuple[str, ...]:
        if not records:
            raise ResolutionError("Hostname did not resolve to any addresses.")

        addresses: set[str] = set()

        try:
            iterator = iter(records)  # type: ignore[arg-type]
        except TypeError as error:
            raise ResolutionError("Hostname resolution returned invalid data.") from error

        try:
            for record in iterator:
                if not isinstance(record, (tuple, list)) or len(record) < 5:
                    continue

                sockaddr = record[4]

                if not isinstance(sockaddr, (tuple, list)) or not sockaddr:
                    continue

                address_text = str(sockaddr[0]).split("%", 1)[0]

                try:
                    address = canonicalize_ip(address_text)
                except (TypeError, ValueError):
                    continue

                addresses.add(str(address))

                if len(addresses) > self.max_addresses:
                    raise ResolutionError(
                        "Hostname resolves to too many addresses."
                    )
        except ResolutionError:
            raise
        except Exception as error:
            raise ResolutionError(
                "Hostname resolution returned invalid data."
            ) from error

        if not addresses:
            raise ResolutionError("Hostname did not resolve to any addresses.")

        return tuple(sorted(addresses))
