"""Threaded TCP transport with single-peer listener, dialer, and framed message loop."""

from __future__ import annotations

import socket
import threading
from typing import Any, Callable

from app.protocol import ProtocolError, decode_frame, encode_frame


class TCPTransport:
    """Manages a background TCP listener and one active peer connection."""

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        on_message: Callable[[dict[str, Any]], None],
        on_connect: Callable[[tuple[str, int], str], None],
        on_disconnect: Callable[[str], None],
        on_error: Callable[[str], None],
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self._on_message = on_message
        self._on_connect = on_connect
        self._on_disconnect = on_disconnect
        self._on_error = on_error

        self._stop_event = threading.Event()
        self._conn_lock = threading.RLock()
        self._send_lock = threading.Lock()

        self._server_sock: socket.socket | None = None
        self._peer_sock: socket.socket | None = None
        self._peer_addr: tuple[str, int] | None = None

        self._accept_thread: threading.Thread | None = None
        self._recv_thread: threading.Thread | None = None

    @property
    def is_connected(self) -> bool:
        with self._conn_lock:
            return self._peer_sock is not None

    @property
    def peer_address(self) -> tuple[str, int] | None:
        with self._conn_lock:
            return self._peer_addr

    def start_listener(self) -> None:
        """Bind listening TCP socket and start background accept loop."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(5)
        srv.settimeout(1.0)
        self._server_sock = srv

        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="tcp-accept", daemon=True
        )
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                client_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._conn_lock:
                if self._peer_sock is not None:
                    self._on_error(
                        f"Rejected incoming connection from {addr[0]}:{addr[1]} (already connected)."
                    )
                    try:
                        client_sock.close()
                    except OSError:
                        pass
                    continue
                self._attach_peer_socket(client_sock, addr, direction="inbound")

    def connect(self, host: str, port: int, timeout: float = 10.0) -> None:
        """Actively connect to a remote peer over TCP."""
        with self._conn_lock:
            if self._peer_sock is not None:
                raise RuntimeError(
                    "Already connected to a peer. Run /disconnect first."
                )

        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(None)
        with self._conn_lock:
            if self._peer_sock is not None:
                sock.close()
                raise RuntimeError("A peer connected while dialing. Try again.")
            self._attach_peer_socket(sock, (host, port), direction="outbound")

    def _attach_peer_socket(
        self, sock: socket.socket, addr: tuple[str, int], direction: str
    ) -> None:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._peer_sock = sock
        self._peer_addr = addr
        self._on_connect(addr, direction)

        self._recv_thread = threading.Thread(
            target=self._recv_loop,
            args=(sock, addr),
            name="tcp-recv",
            daemon=True,
        )
        self._recv_thread.start()

    def _recv_loop(self, sock: socket.socket, addr: tuple[str, int]) -> None:
        reason = "Peer closed the connection."
        try:
            while not self._stop_event.is_set():
                msg = decode_frame(sock)
                if msg is None:
                    break
                try:
                    self._on_message(msg)
                except Exception as exc:
                    self._on_error(
                        f"Unhandled error processing message from {addr[0]}:{addr[1]}: {exc}"
                    )
        except ProtocolError as exc:
            reason = f"Protocol error from {addr[0]}:{addr[1]}: {exc}"
        except OSError as exc:
            if not self._stop_event.is_set():
                reason = f"Connection lost ({exc})."
            else:
                reason = "Local shutdown."
        finally:
            self._clear_peer_socket(sock, reason)

    def _clear_peer_socket(self, sock: socket.socket, reason: str) -> None:
        should_notify = False
        with self._conn_lock:
            if self._peer_sock is sock:
                self._peer_sock = None
                self._peer_addr = None
                should_notify = True
        try:
            sock.close()
        except OSError:
            pass
        if should_notify:
            self._on_disconnect(reason)

    def send_message(self, payload: dict[str, Any]) -> None:
        """Frame and send a JSON message over the active TCP socket."""
        frame = encode_frame(payload)
        with self._conn_lock:
            sock = self._peer_sock
        if sock is None:
            raise RuntimeError("Not connected to any peer. Use /connect <ip> <port>.")

        with self._send_lock:
            try:
                sock.sendall(frame)
            except OSError as exc:
                self._clear_peer_socket(sock, f"Send failed ({exc}).")
                raise RuntimeError(f"Failed to send message: {exc}") from exc

    def disconnect(self) -> bool:
        """Close the active peer connection if one exists."""
        with self._conn_lock:
            sock = self._peer_sock
            if sock is None:
                return False
            self._peer_sock = None
            self._peer_addr = None

        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
        self._on_disconnect("Disconnected by local user.")
        return True

    def shutdown(self) -> None:
        """Stop listener and close any active connection."""
        self._stop_event.set()
        self.disconnect()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None