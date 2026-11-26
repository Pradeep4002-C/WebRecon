"""An absolute deadline for a pinned HTTP exchange, including socket reads."""

from __future__ import annotations

import socket
import threading
import time


class SocketDeadline:
    def __init__(self, seconds: float):
        self._expires = time.monotonic() + seconds
        self._socket: socket.socket | None = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(seconds, self._interrupt)
        self._timer.daemon = True

    def __enter__(self):
        self._timer.start()
        return self

    def __exit__(self, *_exc):
        self._timer.cancel()
        self.release_socket()

    def remaining(self) -> float:
        remaining = self._expires - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("The HTTP collection deadline expired.")
        return remaining

    def track(self, connection: socket.socket) -> None:
        # Keep a handle to the connection across TLS wrapping and while a
        # response stream owns the original socket descriptor.
        with self._lock:
            self.remaining()
            self._socket = connection.dup()

    def release_socket(self) -> None:
        with self._lock:
            if self._socket is not None:
                self._socket.close()
                self._socket = None

    def _interrupt(self) -> None:
        with self._lock:
            if self._socket is not None:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
