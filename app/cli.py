"""Interactive terminal CLI with thread-safe output, status panels, and commands."""

from __future__ import annotations

import os
import sys
import threading
from typing import Any

from app.crypto_manager import CryptoManager
from app.session import ChatSession
from app.transport import TCPTransport


class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"


class ChatCLI:
    """Command-line interface driving TCPTransport and ChatSession."""

    def __init__(
        self,
        local_name: str,
        listen_host: str,
        listen_port: int,
        crypto: CryptoManager,
        use_color: bool = True,
        require_oob_verify: bool = False,
    ) -> None:
        self.local_name = local_name
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.crypto = crypto
        self.use_color = use_color and sys.stdout.isatty()
        if self.use_color and os.name == "nt":
            os.system("")  # Enable ANSI VT processing on Windows 10/11

        self._print_lock = threading.Lock()
        self._running = True

        self.session = ChatSession(
            local_name=local_name,
            crypto=crypto,
            emit_ui=self.emit,
            require_oob_verify=require_oob_verify,
        )
        self.transport = TCPTransport(
            listen_host=listen_host,
            listen_port=listen_port,
            on_message=self.session.handle_message,
            on_connect=self.session.on_connect,
            on_disconnect=self.session.on_disconnect,
            on_error=self.session.on_transport_error,
        )
        self.session.attach_transport(self.transport)

    def _c(self, text: str, color: str) -> str:
        if not self.use_color:
            return text
        return f"{color}{text}{Colors.RESET}"

    def _prompt_str(self) -> str:
        return self._c(f"{self.local_name}> ", Colors.BOLD + Colors.CYAN)

    def emit(self, level: str, message: str) -> None:
        """Thread-safe styled print that redraws the active user prompt cleanly."""
        palette = {
            "info": Colors.BLUE,
            "ok": Colors.GREEN,
            "warn": Colors.YELLOW,
            "error": Colors.RED,
            "sec": Colors.MAGENTA,
            "clear": Colors.YELLOW,
            "enc": Colors.GREEN,
        }
        color = palette.get(level, "")
        formatted = self._c(message, color) if color else message

        with self._print_lock:
            if self.use_color:
                sys.stdout.write("\r\033[K")
            else:
                sys.stdout.write("\n")
            sys.stdout.write(formatted + "\n")
            if self._running:
                sys.stdout.write(self._prompt_str())
            sys.stdout.flush()

    def _print_banner(self) -> None:
        lines = [
            "+" + "-" * 74 + "+",
            f"|  CSE722 Encrypted Chat Utility   |  User: {self.local_name:<28} |",
            f"|  Listening on {self.listen_host}:{self.listen_port:<14} |  Data Dir: {str(self.crypto.data_dir):<24} |",
            "+" + "-" * 74 + "+",
            f"  Local SHA-256 Fingerprint: {self.crypto.fingerprint}",
            "  Type /help for all commands (Steps ii-vii).",
        ]
        print(self._c("\n".join(lines), Colors.CYAN))

    def _print_help(self) -> None:
        help_text = """
Commands (Mapped to Project Sequences ii-vii):
  /fingerprint              (ii)  Show local RSA-2048 public key SHA-256 fingerprint
  /connect <ip> <port>      (iii) Connect over TCP to a remote peer
  /disconnect                     Close the current TCP peer connection
  /clear <message>          (iv)  Send an UNENCRYPTED clear-text message
  /exchange-pubkeys         (v)   Exchange RSA-2048 public keys with connected peer
  /verify <hex_prefix>      (v)   Mark peer fingerprint verified OOB (min 8 hex chars)
  /unverify                 (v)   Revoke verification for current peer & clear AES key
  /reset-trust                    Clear all saved peer trust records from known_peers.json
  /exchange-aes             (vi)  Establish authenticated AES-256 key (OAEP + PSS)
  /enc <message>            (vii) Send an AES-256-GCM encrypted & authenticated message
  /status                         Display connection, trust, and encryption panel
  /peers                          List persistent known peers and verification state
  /events [count]                 Show recent security audit events (default: 15)
  /help                           Show this help menu
  /quit                           Exit cleanly
""".strip()
        print(help_text)

    def _print_status(self) -> None:
        st: dict[str, Any] = self.session.get_status()
        verified_badge = (
            self._c("VERIFIED (OOB)", Colors.GREEN)
            if st["peer_verified"]
            else self._c("UNVERIFIED", Colors.YELLOW)
        )
        if st["aes_active"] and st["key_confirmed"]:
            aes_badge = self._c("ACTIVE & CONFIRMED (AES-256-GCM)", Colors.GREEN)
        elif st["aes_active"]:
            aes_badge = self._c("ACTIVE (Awaiting ACK)", Colors.YELLOW)
        else:
            aes_badge = self._c("INACTIVE", Colors.RED)

        panel = [
            "+" + "=" * 74 + "+",
            "| SECURITY & SESSION STATUS".ljust(75) + "|",
            "+" + "=" * 74 + "+",
            f"  Local Identity   : {st['local_name']} ({self.listen_host}:{self.listen_port})",
            f"  Local SHA-256 FP : {st['local_fp']}",
            f"  TCP Connection   : {'CONNECTED' if st['connected'] else 'IDLE'} ({st['peer_addr']})",
            f"  Peer Name        : {st['peer_name']}",
            f"  Peer SHA-256 FP  : {st['peer_fp']}",
            f"  Peer Trust       : {verified_badge}",
            f"  AES-256 Session  : {aes_badge}",
            f"  Session ID / Seq : {st['session_id']} | sent={st['send_seq']} recv={st['recv_seq']}",
            "+" + "=" * 74 + "+",
        ]
        print("\n".join(panel))

    def _print_peers(self) -> None:
        peers = self.crypto.list_known_peers()
        if not peers:
            print("No known peers recorded in trust store yet.")
            return
        print(f"Known Peers ({len(peers)}):")
        for idx, p in enumerate(peers, start=1):
            status = "VERIFIED" if p.get("verified") else "UNVERIFIED"
            print(
                f"  {idx}. {p.get('name', 'Unknown')} [{status}] "
                f"fp={p['fingerprint']} (verified_at={p.get('verified_at') or 'never'})"
            )

    def _print_events(self, count_str: str | None) -> None:
        limit = 15
        if count_str:
            try:
                limit = max(1, min(100, int(count_str)))
            except ValueError:
                print("Usage: /events [number]")
                return
        events = self.crypto.get_recent_events(limit=limit)
        if not events:
            print("No audit events logged yet.")
            return
        print(f"--- Last {len(events)} Security Audit Events ---")
        for line in events:
            print(" ", line)

    def _dispatch_command(self, raw_line: str) -> None:
        line = raw_line.strip()
        if not line:
            return
        if not line.startswith("/"):
            print(
                self._c(
                    "Hint: Specify /clear <msg> for plaintext (Step iv) or /enc <msg> for AES-256-GCM (Step vii).",
                    Colors.YELLOW,
                )
            )
            return

        parts = line.split(" ", 1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        try:
            if cmd in ("/quit", "/exit"):
                self._running = False
            elif cmd == "/help":
                self._print_help()
            elif cmd == "/status":
                self._print_status()
            elif cmd == "/fingerprint":
                print(
                    self._c("Local RSA-2048 Public Key SHA-256 Fingerprint:", Colors.BOLD)
                )
                print(f"  {self.crypto.fingerprint}")
            elif cmd == "/connect":
                tokens = arg.split()
                if len(tokens) != 2:
                    print("Usage: /connect <peer_ip> <peer_port>")
                    return
                host, port_str = tokens[0], tokens[1]
                self.transport.connect(host, int(port_str))
            elif cmd == "/disconnect":
                if not self.transport.disconnect():
                    print("Not currently connected to any peer.")
            elif cmd == "/clear":
                if not arg:
                    print("Usage: /clear <plaintext message>")
                    return
                self.session.send_clear_text(arg)
            elif cmd == "/exchange-pubkeys":
                self.session.initiate_pubkey_exchange()
            elif cmd == "/verify":
                if not arg:
                    print("Usage: /verify <hex_prefix> (at least 8 hex chars of peer SHA-256 fingerprint)")
                    return
                self.session.verify_peer_fingerprint(prefix=arg)
            elif cmd == "/unverify":
                self.session.unverify_current_peer()
            elif cmd == "/reset-trust":
                self.session.reset_trust_store()
            elif cmd == "/exchange-aes":
                self.session.initiate_aes_key_exchange()
            elif cmd == "/enc":
                if not arg:
                    print("Usage: /enc <secret message>")
                    return
                self.session.send_encrypted_message(arg)
            elif cmd == "/peers":
                self._print_peers()
            elif cmd == "/events":
                self._print_events(arg or None)
            else:
                print(f"Unknown command '{cmd}'. Type /help for available commands.")
        except Exception as exc:
            print(self._c(f"Error: {exc}", Colors.RED))

    def run(self, initial_connect: str | None = None) -> None:
        """Start listener, optionally dial initial peer, and enter CLI loop."""
        self.transport.start_listener()
        self._print_banner()

        if initial_connect:
            try:
                host, port_str = initial_connect.rsplit(":", 1)
                self.transport.connect(host, int(port_str))
            except Exception as exc:
                print(self._c(f"Initial --connect failed: {exc}", Colors.RED))

        try:
            while self._running:
                try:
                    sys.stdout.write(self._prompt_str())
                    sys.stdout.flush()
                    line = sys.stdin.readline()
                    if line == "":  # EOF (Ctrl+D / Ctrl+Z)
                        break
                    self._dispatch_command(line)
                except KeyboardInterrupt:
                    print()
                    break
        finally:
            self._running = False
            self.transport.shutdown()
            print(self._c("Shut down cleanly. Goodbye.", Colors.DIM))