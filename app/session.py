"""Chat session state machine enforcing Sequences (iv)-(vii) security invariants."""

from __future__ import annotations

import base64
import hashlib
import os
import threading
import time
import uuid
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto_manager import CryptoManager
from app.protocol import (
    MSG_CLEAR_TEXT,
    MSG_ENCRYPTED_MSG,
    MSG_ERROR,
    MSG_PUBKEY_EXCHANGE,
    MSG_SESSION_KEY_ACK,
    MSG_SESSION_KEY_EXCHANGE,
    build_encrypted_msg_aad,
    build_key_ack_signed_bytes,
    build_key_exchange_signed_bytes,
    make_clear_text,
    make_encrypted_msg,
    make_error,
    make_pubkey_exchange,
    make_session_key_ack,
    make_session_key_exchange,
)
from app.transport import TCPTransport

MAX_CLOCK_SKEW_SECONDS = 300  # 5-minute replay freshness window across two machines
MIN_VERIFY_PREFIX_HEX = 8


def _parse_int_field(value: Any, field_name: str) -> int:
    """Parse an integer protocol field safely, rejecting booleans and malformed values."""
    if isinstance(value, bool):
        raise ValueError(f"Field '{field_name}' must be an integer, not bool.")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer for '{field_name}': {value!r}") from exc


class ChatSession:
    """Coordinates protocol messages, peer verification, key agreement, and AES-GCM chat."""

    def __init__(
        self,
        local_name: str,
        crypto: CryptoManager,
        emit_ui: Callable[[str, str], None],
        require_oob_verify: bool = False,
    ) -> None:
        self.local_name = local_name
        self.crypto = crypto
        self._emit_ui = emit_ui
        self.require_oob_verify = require_oob_verify
        self._transport: TCPTransport | None = None
        self._lock = threading.RLock()

        # Peer connection and identity state
        self.peer_name: str | None = None
        self.peer_public_key: rsa.RSAPublicKey | None = None
        self.peer_public_key_pem: str | None = None
        self.peer_fingerprint: str | None = None
        self.peer_verified: bool = False

        # Active AES-256 session state
        self.session_id: str | None = None
        self.aes_key: bytes | None = None
        self.key_confirmed: bool = False
        self.send_seq: int = 0
        self.recv_seq: int = 0
        self._seen_kex_nonces: set[str] = set()

    def attach_transport(self, transport: TCPTransport) -> None:
        self._transport = transport

    def _require_transport(self) -> TCPTransport:
        if self._transport is None or not self._transport.is_connected:
            raise RuntimeError("Not connected to a peer. Run /connect <ip> <port> first.")
        return self._transport

    # ---- Transport Callbacks ----

    def on_connect(self, addr: tuple[str, int], direction: str) -> None:
        self.crypto.log_event("TCP_CONNECTED", f"{direction} peer {addr[0]}:{addr[1]}")
        self._emit_ui(
            "ok",
            f"TCP connected ({direction}) <-> {addr[0]}:{addr[1]}. "
            "You can now send clear-text via /clear or start /exchange-pubkeys.",
        )

    def on_disconnect(self, reason: str) -> None:
        with self._lock:
            self.peer_name = None
            self.peer_public_key = None
            self.peer_public_key_pem = None
            self.peer_fingerprint = None
            self.peer_verified = False
            self.session_id = None
            self.aes_key = None
            self.key_confirmed = False
            self.send_seq = 0
            self.recv_seq = 0
        self.crypto.log_event("TCP_DISCONNECTED", reason)
        self._emit_ui("warn", f"Disconnected: {reason} (volatile session keys cleared).")

    def on_transport_error(self, message: str) -> None:
        self.crypto.log_event("TRANSPORT_ERROR", message)
        self._emit_ui("error", message)

    # ---- Outgoing User Actions (Steps iv - vii) ----

    def send_clear_text(self, text: str) -> None:
        """Step (iv): Send an unencrypted clear-text message."""
        if not text.strip():
            raise ValueError("Message cannot be empty.")
        transport = self._require_transport()
        msg = make_clear_text(self.local_name, text)
        transport.send_message(msg)
        self.crypto.log_event("CLEAR_TEXT_SENT", f"bytes={len(text.encode('utf-8'))}")
        self._emit_ui(
            "clear",
            f"[YOU -> PEER | CLEAR-TEXT | UNENCRYPTED] {text}",
        )

    def initiate_pubkey_exchange(self) -> None:
        """Step (v): Send local RSA-2048 public key and request peer's public key."""
        transport = self._require_transport()
        msg = make_pubkey_exchange(
            sender_name=self.local_name,
            public_key_pem=self.crypto.export_public_key_pem(),
            fingerprint=self.crypto.fingerprint,
            is_reply=False,
        )
        transport.send_message(msg)
        self.crypto.log_event("PUBKEY_SENT", f"fp={self.crypto.short_fp(self.crypto.fingerprint)}")
        self._emit_ui(
            "info",
            "Sent your RSA-2048 public key to peer. Awaiting peer's public key...",
        )

    def _reset_active_aes_state(self) -> None:
        """Clear volatile AES-256 session state (caller must hold self._lock)."""
        self.session_id = None
        self.aes_key = None
        self.key_confirmed = False
        self.send_seq = 0
        self.recv_seq = 0

    def verify_peer_fingerprint(self, prefix: str | None = None) -> None:
        """Step (v): Confirm out-of-band fingerprint match and persist trust."""
        with self._lock:
            if not self.peer_fingerprint:
                raise RuntimeError(
                    "No peer public key received yet. Run /exchange-pubkeys first."
                )

            norm_prefix_nocolon = (
                (prefix or "").strip().upper().replace(" ", "").replace(":", "")
            )
            if len(norm_prefix_nocolon) < MIN_VERIFY_PREFIX_HEX or not all(
                c in "0123456789ABCDEF" for c in norm_prefix_nocolon
            ):
                raise ValueError(
                    f"Verification requires at least {MIN_VERIFY_PREFIX_HEX} hex characters "
                    "of the peer's SHA-256 fingerprint (e.g., /verify 7B07056E)."
                )

            norm_fp = self.peer_fingerprint.replace(":", "")
            if not norm_fp.startswith(norm_prefix_nocolon):
                self.crypto.log_event(
                    "VERIFY_MISMATCH",
                    f"User prefix '{prefix}' did not match peer fp {self.peer_fingerprint}",
                )
                raise ValueError(
                    f"Prefix '{prefix}' does NOT match peer fingerprint:\n"
                    f"  {self.peer_fingerprint}"
                )

            self.peer_verified = True
            self.crypto.mark_peer_verified(self.peer_fingerprint)
            self.crypto.log_event(
                "PEER_VERIFIED_OOB",
                f"peer={self.peer_name} fp={self.peer_fingerprint}",
            )
            self._emit_ui(
                "ok",
                f"Peer '{self.peer_name}' marked as VERIFIED out-of-band!\n"
                f"  Verified SHA-256: {self.peer_fingerprint}\n"
                "  Next step: Run /exchange-aes to establish an authenticated AES-256 key.",
            )

    def unverify_current_peer(self) -> None:
        """Revoke verification for the current peer and clear any active AES session."""
        with self._lock:
            if not self.peer_fingerprint:
                raise RuntimeError("No peer public key loaded in this session.")
            fp = self.peer_fingerprint
            peer_label = self.peer_name or "Peer"
            self.peer_verified = False
            self._reset_active_aes_state()
            self.crypto.unverify_peer(fp)

        self.crypto.log_event("PEER_UNVERIFIED", f"peer={peer_label} fp={fp}")
        self._emit_ui(
            "warn",
            f"Revoked verification for '{peer_label}' and cleared active AES session. "
            "Run /verify <prefix> before /exchange-aes.",
        )

    def reset_trust_store(self) -> int:
        """Clear all saved peer trust records and reset current session verification/AES state."""
        with self._lock:
            self.peer_verified = False
            self._reset_active_aes_state()
            cleared = self.crypto.clear_known_peers()

        self.crypto.log_event("TRUST_STORE_RESET", f"cleared_peers={cleared}")
        self._emit_ui(
            "warn",
            f"Trust store reset ({cleared} peer record(s) removed; active verification/AES state cleared).",
        )
        return cleared

    def initiate_aes_key_exchange(self) -> None:
        """Step (vi): Generate AES-256 key, encrypt with RSA-OAEP, sign with RSA-PSS."""
        transport = self._require_transport()
        with self._lock:
            if self.peer_public_key is None or self.peer_fingerprint is None:
                raise RuntimeError(
                    "Peer public key is missing. Run /exchange-pubkeys first."
                )
            if not self.peer_verified:
                raise RuntimeError(
                    "Peer fingerprint is NOT verified out-of-band! "
                    "Compare fingerprints and run /verify before exchanging AES keys."
                )

            aes_key = self.crypto.generate_aes256_key()
            session_id = uuid.uuid4().hex[:16]
            timestamp = int(time.time())
            nonce_b64 = base64.b64encode(os.urandom(16)).decode("ascii")

            encrypted_key = self.crypto.rsa_oaep_encrypt(self.peer_public_key, aes_key)
            encrypted_key_b64 = base64.b64encode(encrypted_key).decode("ascii")

            signed_bytes = build_key_exchange_signed_bytes(
                session_id=session_id,
                sender_fingerprint=self.crypto.fingerprint,
                recipient_fingerprint=self.peer_fingerprint,
                timestamp=timestamp,
                nonce_b64=nonce_b64,
                encrypted_key_b64=encrypted_key_b64,
            )
            signature = self.crypto.rsa_pss_sign(signed_bytes)
            signature_b64 = base64.b64encode(signature).decode("ascii")

            msg = make_session_key_exchange(
                session_id=session_id,
                sender_fingerprint=self.crypto.fingerprint,
                recipient_fingerprint=self.peer_fingerprint,
                timestamp=timestamp,
                nonce_b64=nonce_b64,
                encrypted_key_b64=encrypted_key_b64,
                signature_b64=signature_b64,
            )

            self.session_id = session_id
            self.aes_key = aes_key
            self.key_confirmed = False
            self.send_seq = 0
            self.recv_seq = 0

        transport.send_message(msg)
        self.crypto.log_event(
            "AES_KEX_INITIATED",
            f"session={session_id} peer={self.peer_name} alg=RSA-OAEP-SHA256+RSA-PSS-SHA256",
        )
        self._emit_ui(
            "sec",
            f"Initiated Authenticated AES-256 Key Exchange (session={session_id}):\n"
            "  [1/3] Generated fresh 256-bit (32-byte) AES session key\n"
            "  [2/3] Encrypted AES key with peer's RSA-2048 public key (OAEP-SHA256)\n"
            "  [3/3] Signed canonical payload with local RSA-2048 private key (PSS-SHA256)\n"
            "  Awaiting signed key-confirmation ACK from peer...",
        )

    def send_encrypted_message(self, text: str) -> None:
        """Step (vii): Encrypt and authenticate a chat message with AES-256-GCM."""
        if not text.strip():
            raise ValueError("Message cannot be empty.")
        transport = self._require_transport()

        with self._lock:
            if not self.peer_verified:
                raise RuntimeError("Peer is not verified. Run /verify first.")
            if self.aes_key is None or self.session_id is None:
                raise RuntimeError(
                    "No active AES-256 session key. Run /exchange-aes first."
                )
            if not self.key_confirmed:
                raise RuntimeError(
                    "AES-256 session key is not confirmed yet. Wait for peer key-confirmation ACK."
                )

            self.send_seq += 1
            seq = self.send_seq
            timestamp = int(time.time())
            aad = build_encrypted_msg_aad(
                session_id=self.session_id,
                seq=seq,
                sender_fingerprint=self.crypto.fingerprint,
                timestamp=timestamp,
            )
            nonce, ct_and_tag = self.crypto.aes_gcm_encrypt(
                self.aes_key, text.encode("utf-8"), aad
            )

            msg = make_encrypted_msg(
                session_id=self.session_id,
                seq=seq,
                sender_fingerprint=self.crypto.fingerprint,
                timestamp=timestamp,
                nonce_b64=base64.b64encode(nonce).decode("ascii"),
                ciphertext_b64=base64.b64encode(ct_and_tag).decode("ascii"),
            )

        transport.send_message(msg)
        self.crypto.log_event(
            "ENCRYPTED_MSG_SENT",
            f"session={self.session_id} seq={seq} nonce={nonce.hex()[:12]}... ct_len={len(ct_and_tag)}",
        )
        self._emit_ui(
            "enc",
            f"[YOU -> {self.peer_name or 'PEER'} | AES-256-GCM ENCRYPTED | seq={seq} | "
            f"nonce={nonce.hex()[:8]}.. | tag=128b] {text}",
        )

    # ---- Incoming Message Dispatch ----

    def handle_message(self, msg: dict[str, Any]) -> None:
        msg_type = msg.get("type")
        if msg_type == MSG_CLEAR_TEXT:
            self._handle_clear_text(msg)
        elif msg_type == MSG_PUBKEY_EXCHANGE:
            self._handle_pubkey_exchange(msg)
        elif msg_type == MSG_SESSION_KEY_EXCHANGE:
            self._handle_session_key_exchange(msg)
        elif msg_type == MSG_SESSION_KEY_ACK:
            self._handle_session_key_ack(msg)
        elif msg_type == MSG_ENCRYPTED_MSG:
            self._handle_encrypted_msg(msg)
        elif msg_type == MSG_ERROR:
            self._handle_error(msg)
        else:
            self.crypto.log_event("UNKNOWN_MSG_TYPE", str(msg_type))
            self._emit_ui("warn", f"Ignored unknown message type: {msg_type}")

    def _handle_clear_text(self, msg: dict[str, Any]) -> None:
        sender = str(msg.get("sender_name", "Peer"))
        text = str(msg.get("text", ""))
        self.crypto.log_event("CLEAR_TEXT_RECV", f"from={sender} bytes={len(text.encode('utf-8'))}")
        self._emit_ui("clear", f"[{sender} | CLEAR-TEXT | UNENCRYPTED] {text}")

    def _handle_pubkey_exchange(self, msg: dict[str, Any]) -> None:
        sender_name = str(msg.get("sender_name", "Peer"))
        pem_str = str(msg.get("public_key_pem", ""))
        claimed_fp = str(msg.get("fingerprint", "")).strip().upper()
        is_reply = bool(msg.get("is_reply", False))

        try:
            peer_pub = self.crypto.load_public_key_pem(pem_str)
            computed_fp = self.crypto.compute_fingerprint(peer_pub)
        except Exception as exc:
            self.crypto.log_event("PUBKEY_INVALID", f"from={sender_name} err={exc}")
            self._emit_ui("error", f"Rejected invalid public key from {sender_name}: {exc}")
            return

        if claimed_fp and claimed_fp != computed_fp:
            self.crypto.log_event(
                "PUBKEY_FP_MISMATCH",
                f"claimed={claimed_fp} computed={computed_fp}",
            )
            self._emit_ui(
                "error",
                "SECURITY ALERT: Peer's claimed fingerprint does not match the PEM public key!",
            )
            return

        already_verified, name_conflict = self.crypto.record_peer_key(
            computed_fp, sender_name, pem_str
        )
        effective_verified = False if self.require_oob_verify else already_verified

        key_changed = False
        aes_cleared = False
        with self._lock:
            if self.peer_fingerprint is not None and self.peer_fingerprint != computed_fp:
                key_changed = True
                if self.aes_key is not None or self.session_id is not None:
                    aes_cleared = True
                self._reset_active_aes_state()
            self.peer_name = sender_name
            self.peer_public_key = peer_pub
            self.peer_public_key_pem = pem_str
            self.peer_fingerprint = computed_fp
            self.peer_verified = effective_verified

        if key_changed:
            self.crypto.log_event(
                "PEER_KEY_CHANGED",
                f"peer={sender_name} new_fp={self.crypto.short_fp(computed_fp)} aes_cleared={aes_cleared}",
            )

        self.crypto.log_event(
            "PUBKEY_RECV",
            f"peer={sender_name} fp={self.crypto.short_fp(computed_fp)} previously_verified={already_verified}",
        )

        lines = [
            f"Received RSA-2048 Public Key from '{sender_name}':",
            f"  Peer SHA-256 Fingerprint : {computed_fp}",
            f"  Your SHA-256 Fingerprint : {self.crypto.fingerprint}",
        ]
        if key_changed:
            lines.append(
                "  WARNING: Peer public key fingerprint CHANGED mid-session! "
                "Active AES session state was cleared; re-verify before /exchange-aes."
            )
        if name_conflict:
            lines.append(
                "  WARNING: A different fingerprint was previously seen for this peer name! Verify carefully."
            )
        if effective_verified:
            lines.append(
                "  Trust Store Status       : PREVIOUSLY VERIFIED (you may still re-verify via /verify <prefix>)."
            )
        elif already_verified and self.require_oob_verify:
            lines.append(
                "  Trust Store Status       : OOB RE-VERIFY REQUIRED (--require-oob-verify) — "
                "Compare fingerprints out-of-band, then run /verify <8+ hex chars>"
            )
        else:
            lines.append(
                "  Trust Store Status       : UNVERIFIED — Compare fingerprints out-of-band, "
                "then run /verify <8+ hex chars>"
            )
        self._emit_ui("sec", "\n".join(lines))

        if not is_reply and self._transport and self._transport.is_connected:
            reply = make_pubkey_exchange(
                sender_name=self.local_name,
                public_key_pem=self.crypto.export_public_key_pem(),
                fingerprint=self.crypto.fingerprint,
                is_reply=True,
            )
            self._transport.send_message(reply)
            self.crypto.log_event("PUBKEY_REPLY_SENT", f"to={sender_name}")

    def _reject_kex(self, reason: str) -> None:
        self.crypto.log_event("AES_KEX_REJECTED", reason)
        self._emit_ui("error", f"AES-256 KEY EXCHANGE REJECTED: {reason}")
        if self._transport and self._transport.is_connected:
            try:
                self._transport.send_message(make_error("KEY_EXCHANGE_REJECTED", reason))
            except RuntimeError:
                pass

    def _handle_session_key_exchange(self, msg: dict[str, Any]) -> None:
        """Step (vi) Receiver: Perform explicit, auditable 5-step verification."""
        steps: list[str] = ["Incoming Authenticated AES-256 Key Exchange — Verification Steps:"]

        with self._lock:
            # Step 1: Identity & Out-of-Band Trust Check
            if self.peer_public_key is None or self.peer_fingerprint is None:
                self._reject_kex("No peer public key on record. Run /exchange-pubkeys first.")
                return
            if not self.peer_verified:
                self._reject_kex(
                    "Peer fingerprint is NOT verified out-of-band on this client. Run /verify first."
                )
                return
            steps.append(
                f"  [PASS 1/5] Peer '{self.peer_name}' identity is verified out-of-band "
                f"({self.crypto.short_fp(self.peer_fingerprint)})"
            )

            # Step 2: Binding & Replay Freshness Check
            session_id = str(msg.get("session_id", ""))
            sender_fp = str(msg.get("sender_fingerprint", ""))
            recipient_fp = str(msg.get("recipient_fingerprint", ""))
            try:
                timestamp = _parse_int_field(msg.get("timestamp"), "timestamp")
            except ValueError as exc:
                self._reject_kex(f"Malformed key-exchange header ({exc}).")
                return
            nonce_b64 = str(msg.get("nonce_b64", ""))
            encrypted_key_b64 = str(msg.get("encrypted_key_b64", ""))
            signature_b64 = str(msg.get("signature_b64", ""))

            if sender_fp != self.peer_fingerprint:
                self._reject_kex("Sender fingerprint mismatch in key-exchange header.")
                return
            if recipient_fp != self.crypto.fingerprint:
                self._reject_kex("Recipient fingerprint does not match local identity (possible redirection).")
                return
            if abs(int(time.time()) - timestamp) > MAX_CLOCK_SKEW_SECONDS:
                self._reject_kex("Timestamp outside freshness window (possible replay).")
                return
            if not nonce_b64 or nonce_b64 in self._seen_kex_nonces:
                self._reject_kex("Duplicate or missing freshness nonce (replay detected).")
                return
            steps.append(
                f"  [PASS 2/5] Recipient binding & freshness verified (session={session_id})"
            )

            # Step 3: RSA-2048 PSS-SHA256 Digital Signature Verification
            try:
                signature = base64.b64decode(signature_b64, validate=True)
                encrypted_key = base64.b64decode(encrypted_key_b64, validate=True)
            except Exception:
                self._reject_kex("Malformed Base64 encoding in signature or ciphertext.")
                return

            signed_bytes = build_key_exchange_signed_bytes(
                session_id=session_id,
                sender_fingerprint=sender_fp,
                recipient_fingerprint=recipient_fp,
                timestamp=timestamp,
                nonce_b64=nonce_b64,
                encrypted_key_b64=encrypted_key_b64,
            )
            if not self.crypto.rsa_pss_verify(self.peer_public_key, signature, signed_bytes):
                self._reject_kex(
                    "INVALID RSA-2048 PSS-SHA256 SIGNATURE! Payload tampered or forged."
                )
                return
            steps.append(
                "  [PASS 3/5] RSA-2048 PSS-SHA256 digital signature VALID (authenticity & integrity confirmed)"
            )

            # Step 4: RSA-2048 OAEP-SHA256 Decryption
            try:
                aes_key = self.crypto.rsa_oaep_decrypt(encrypted_key)
            except Exception as exc:
                self._reject_kex(f"RSA-OAEP decryption failed ({exc}).")
                return
            steps.append(
                "  [PASS 4/5] Decrypted AES session key using local RSA-2048 private key (OAEP-SHA256)"
            )

            # Step 5: Key Validation & Installation
            if len(aes_key) != CryptoManager.AES_KEY_SIZE:
                self._reject_kex(f"Invalid AES key length: {len(aes_key)} bytes (expected 32).")
                return

            self._seen_kex_nonces.add(nonce_b64)
            self.session_id = session_id
            self.aes_key = aes_key
            self.key_confirmed = True
            self.send_seq = 0
            self.recv_seq = 0

            key_digest = hashlib.sha256(session_id.encode("utf-8") + aes_key).digest()
            key_hash_b64 = base64.b64encode(key_digest).decode("ascii")
            ack_ts = int(time.time())
            ack_signed_bytes = build_key_ack_signed_bytes(
                session_id=session_id,
                sender_fingerprint=self.crypto.fingerprint,
                recipient_fingerprint=self.peer_fingerprint,
                key_hash_b64=key_hash_b64,
                timestamp=ack_ts,
            )
            ack_sig_b64 = base64.b64encode(
                self.crypto.rsa_pss_sign(ack_signed_bytes)
            ).decode("ascii")
            ack_msg = make_session_key_ack(
                session_id=session_id,
                sender_fingerprint=self.crypto.fingerprint,
                recipient_fingerprint=self.peer_fingerprint,
                key_hash_b64=key_hash_b64,
                timestamp=ack_ts,
                signature_b64=ack_sig_b64,
            )

            steps.append(
                f"  [PASS 5/5] Installed 256-bit AES session key (confirm_hash={key_digest.hex()[:12]}...) "
                "and sent signed ACK."
            )
            steps.append("  Encrypted channel READY. Send encrypted messages with: /enc <message>")

        if self._transport and self._transport.is_connected:
            self._transport.send_message(ack_msg)

        self.crypto.log_event(
            "AES_KEX_VERIFIED",
            f"session={session_id} peer={self.peer_name} status=ESTABLISHED",
        )
        self._emit_ui("ok", "\n".join(steps))

    def _handle_session_key_ack(self, msg: dict[str, Any]) -> None:
        with self._lock:
            if (
                self.aes_key is None
                or self.session_id is None
                or self.peer_public_key is None
                or self.peer_fingerprint is None
            ):
                return

            session_id = str(msg.get("session_id", ""))
            sender_fp = str(msg.get("sender_fingerprint", ""))
            recipient_fp = str(msg.get("recipient_fingerprint", ""))
            key_hash_b64 = str(msg.get("key_hash_b64", ""))
            try:
                timestamp = _parse_int_field(msg.get("timestamp"), "timestamp")
            except ValueError as exc:
                self._emit_ui("error", f"Rejected SESSION_KEY_ACK: {exc}")
                return
            signature_b64 = str(msg.get("signature_b64", ""))

            if (
                session_id != self.session_id
                or sender_fp != self.peer_fingerprint
                or recipient_fp != self.crypto.fingerprint
            ):
                self._emit_ui("error", "Rejected SESSION_KEY_ACK: session/identity mismatch.")
                return

            try:
                signature = base64.b64decode(signature_b64, validate=True)
            except Exception:
                self._emit_ui("error", "Rejected SESSION_KEY_ACK: invalid Base64 signature.")
                return

            signed_bytes = build_key_ack_signed_bytes(
                session_id=session_id,
                sender_fingerprint=sender_fp,
                recipient_fingerprint=recipient_fp,
                key_hash_b64=key_hash_b64,
                timestamp=timestamp,
            )
            if not self.crypto.rsa_pss_verify(self.peer_public_key, signature, signed_bytes):
                self.crypto.log_event("AES_ACK_INVALID_SIG", f"session={session_id}")
                self._emit_ui("error", "SECURITY ALERT: Invalid RSA-PSS signature on SESSION_KEY_ACK!")
                return

            expected_hash = base64.b64encode(
                hashlib.sha256(session_id.encode("utf-8") + self.aes_key).digest()
            ).decode("ascii")
            if key_hash_b64 != expected_hash:
                self.crypto.log_event("AES_ACK_HASH_MISMATCH", f"session={session_id}")
                self._emit_ui("error", "SECURITY ALERT: Peer key-confirmation hash mismatch!")
                return

            self.key_confirmed = True

        self.crypto.log_event("AES_KEX_CONFIRMED", f"session={session_id} peer={self.peer_name}")
        self._emit_ui(
            "ok",
            f"Received & Verified Signed Key-Confirmation ACK from '{self.peer_name}' (session={session_id}):\n"
            "  [PASS] Peer RSA-2048 PSS-SHA256 ACK signature valid\n"
            "  [PASS] SHA-256 key-confirmation digest matches local AES-256 key\n"
            "  Encrypted channel READY. Send encrypted messages with: /enc <message>",
        )

    def _handle_encrypted_msg(self, msg: dict[str, Any]) -> None:
        """Step (vii) Receiver: Validate sequence, verify GCM auth tag + AAD, decrypt."""
        with self._lock:
            if self.aes_key is None or self.session_id is None:
                self.crypto.log_event("DECRYPT_NO_KEY", "Received ENCRYPTED_MSG without active AES key.")
                self._emit_ui("error", "Received encrypted message, but no AES-256 key is established.")
                return

            session_id = str(msg.get("session_id", ""))
            try:
                seq = _parse_int_field(msg.get("seq"), "seq")
                timestamp = _parse_int_field(msg.get("timestamp"), "timestamp")
            except ValueError as exc:
                self.crypto.log_event("ENCRYPTED_MSG_MALFORMED", str(exc))
                self._emit_ui("error", f"Rejected malformed encrypted message: {exc}")
                return
            sender_fp = str(msg.get("sender_fingerprint", ""))
            nonce_b64 = str(msg.get("nonce_b64", ""))
            ciphertext_b64 = str(msg.get("ciphertext_b64", ""))

            if session_id != self.session_id:
                self._emit_ui("error", f"Rejected encrypted message for unknown session '{session_id}'.")
                return
            if sender_fp != self.peer_fingerprint:
                self._emit_ui("error", "Rejected encrypted message: sender fingerprint mismatch.")
                return
            if seq <= self.recv_seq:
                self.crypto.log_event(
                    "REPLAY_BLOCKED",
                    f"session={session_id} received_seq={seq} last_seq={self.recv_seq}",
                )
                self._emit_ui(
                    "error",
                    f"SECURITY ALERT: Replay/out-of-order message blocked (seq={seq}, expected > {self.recv_seq}).",
                )
                return

            try:
                nonce = base64.b64decode(nonce_b64, validate=True)
                ct_and_tag = base64.b64decode(ciphertext_b64, validate=True)
                aad = build_encrypted_msg_aad(session_id, seq, sender_fp, timestamp)
                plaintext_bytes = self.crypto.aes_gcm_decrypt(
                    self.aes_key, nonce, ct_and_tag, aad
                )
                plaintext = plaintext_bytes.decode("utf-8")
            except InvalidTag:
                self.crypto.log_event(
                    "GCM_TAG_INVALID",
                    f"session={session_id} seq={seq} (tampering or wrong key)",
                )
                self._emit_ui(
                    "error",
                    f"SECURITY ALERT: AES-256-GCM authentication tag verification FAILED (seq={seq})! "
                    "Message was tampered with or corrupted.",
                )
                return
            except Exception as exc:
                self.crypto.log_event("DECRYPT_ERROR", str(exc))
                self._emit_ui("error", f"Failed to decrypt message: {exc}")
                return

            self.recv_seq = seq
            peer_label = self.peer_name or "PEER"

        self.crypto.log_event(
            "ENCRYPTED_MSG_DECRYPTED",
            f"session={session_id} seq={seq} nonce={nonce.hex()[:12]}... gcm_tag=VALID",
        )
        self._emit_ui(
            "enc",
            f"[{peer_label} | AES-256-GCM VERIFIED | seq={seq} | "
            f"nonce={nonce.hex()[:8]}.. | tag=VALID] {plaintext}",
        )

    def _handle_error(self, msg: dict[str, Any]) -> None:
        code = str(msg.get("code", "ERROR"))
        detail = str(msg.get("message", ""))
        if code == "KEY_EXCHANGE_REJECTED":
            with self._lock:
                self.aes_key = None
                self.session_id = None
                self.key_confirmed = False
        self.crypto.log_event("PEER_ERROR", f"{code}: {detail}")
        self._emit_ui("error", f"[PEER ERROR | {code}] {detail}")

    # ---- Status Snapshot ----

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            peer_addr = self._transport.peer_address if self._transport else None
            return {
                "local_name": self.local_name,
                "local_fp": self.crypto.fingerprint,
                "connected": bool(self._transport and self._transport.is_connected),
                "peer_addr": f"{peer_addr[0]}:{peer_addr[1]}" if peer_addr else "Not connected",
                "peer_name": self.peer_name or "Unknown",
                "peer_fp": self.peer_fingerprint or "Not exchanged",
                "peer_verified": self.peer_verified,
                "session_id": self.session_id or "None",
                "aes_active": self.aes_key is not None,
                "key_confirmed": self.key_confirmed,
                "send_seq": self.send_seq,
                "recv_seq": self.recv_seq,
            }