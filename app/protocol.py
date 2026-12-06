"""Wire framing, canonical signing payloads, and JSON message constructors."""

from __future__ import annotations

import json
import socket
import struct
import time
from typing import Any

PROTOCOL_VERSION = "1.0"
MAX_FRAME_SIZE = 1024 * 1024  # 1 MiB safety limit

MSG_CLEAR_TEXT = "CLEAR_TEXT"
MSG_PUBKEY_EXCHANGE = "PUBKEY_EXCHANGE"
MSG_SESSION_KEY_EXCHANGE = "SESSION_KEY_EXCHANGE"
MSG_SESSION_KEY_ACK = "SESSION_KEY_ACK"
MSG_ENCRYPTED_MSG = "ENCRYPTED_MSG"
MSG_ERROR = "ERROR"


class ProtocolError(Exception):
    """Raised when a received frame violates framing or JSON rules."""


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    """Serialize a dict deterministically for signatures and GCM AAD."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encode_frame(payload: dict[str, Any]) -> bytes:
    """Encode a JSON payload with a 4-byte big-endian length prefix."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME_SIZE:
        raise ProtocolError(f"Outgoing frame exceeds {MAX_FRAME_SIZE} bytes.")
    return struct.pack("!I", len(body)) + body


def recv_exact(sock: socket.socket, num_bytes: int) -> bytes | None:
    """Read exactly num_bytes from a TCP socket, returning None on clean EOF."""
    chunks = bytearray()
    while len(chunks) < num_bytes:
        chunk = sock.recv(num_bytes - len(chunks))
        if not chunk:
            if not chunks:
                return None
            raise ProtocolError("Connection closed mid-frame.")
        chunks.extend(chunk)
    return bytes(chunks)


def decode_frame(sock: socket.socket) -> dict[str, Any] | None:
    """Read and parse one length-prefixed JSON frame from a TCP socket."""
    header = recv_exact(sock, 4)
    if header is None:
        return None

    (length,) = struct.unpack("!I", header)
    if length == 0 or length > MAX_FRAME_SIZE:
        raise ProtocolError(f"Invalid frame length: {length} bytes.")

    raw_body = recv_exact(sock, length)
    if raw_body is None:
        raise ProtocolError("Connection closed before frame body arrived.")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON payload: {exc}") from exc

    if not isinstance(payload, dict) or "type" not in payload:
        raise ProtocolError("Frame JSON must be an object containing a 'type' field.")
    return payload


def build_key_exchange_signed_bytes(
    session_id: str,
    sender_fingerprint: str,
    recipient_fingerprint: str,
    timestamp: int,
    nonce_b64: str,
    encrypted_key_b64: str,
) -> bytes:
    """Build canonical bytes signed by the initiator during Step (vi)."""
    return canonical_json_bytes(
        {
            "version": PROTOCOL_VERSION,
            "type": MSG_SESSION_KEY_EXCHANGE,
            "session_id": session_id,
            "sender_fingerprint": sender_fingerprint,
            "recipient_fingerprint": recipient_fingerprint,
            "timestamp": timestamp,
            "nonce_b64": nonce_b64,
            "encrypted_key_b64": encrypted_key_b64,
        }
    )


def build_key_ack_signed_bytes(
    session_id: str,
    sender_fingerprint: str,
    recipient_fingerprint: str,
    key_hash_b64: str,
    timestamp: int,
) -> bytes:
    """Build canonical bytes signed by the responder for key confirmation."""
    return canonical_json_bytes(
        {
            "version": PROTOCOL_VERSION,
            "type": MSG_SESSION_KEY_ACK,
            "session_id": session_id,
            "sender_fingerprint": sender_fingerprint,
            "recipient_fingerprint": recipient_fingerprint,
            "key_hash_b64": key_hash_b64,
            "timestamp": timestamp,
        }
    )


def build_encrypted_msg_aad(
    session_id: str,
    seq: int,
    sender_fingerprint: str,
    timestamp: int,
) -> bytes:
    """Build Associated Authenticated Data (AAD) bound to AES-256-GCM."""
    return canonical_json_bytes(
        {
            "version": PROTOCOL_VERSION,
            "type": MSG_ENCRYPTED_MSG,
            "session_id": session_id,
            "seq": seq,
            "sender_fingerprint": sender_fingerprint,
            "timestamp": timestamp,
        }
    )


def make_clear_text(sender_name: str, text: str) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_CLEAR_TEXT,
        "sender_name": sender_name,
        "timestamp": int(time.time()),
        "text": text,
    }


def make_pubkey_exchange(
    sender_name: str,
    public_key_pem: str,
    fingerprint: str,
    is_reply: bool = False,
) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_PUBKEY_EXCHANGE,
        "sender_name": sender_name,
        "public_key_pem": public_key_pem,
        "fingerprint": fingerprint,
        "is_reply": is_reply,
        "timestamp": int(time.time()),
    }


def make_session_key_exchange(
    session_id: str,
    sender_fingerprint: str,
    recipient_fingerprint: str,
    timestamp: int,
    nonce_b64: str,
    encrypted_key_b64: str,
    signature_b64: str,
) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_SESSION_KEY_EXCHANGE,
        "session_id": session_id,
        "sender_fingerprint": sender_fingerprint,
        "recipient_fingerprint": recipient_fingerprint,
        "timestamp": timestamp,
        "nonce_b64": nonce_b64,
        "encrypted_key_b64": encrypted_key_b64,
        "signature_b64": signature_b64,
    }


def make_session_key_ack(
    session_id: str,
    sender_fingerprint: str,
    recipient_fingerprint: str,
    key_hash_b64: str,
    timestamp: int,
    signature_b64: str,
) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_SESSION_KEY_ACK,
        "session_id": session_id,
        "sender_fingerprint": sender_fingerprint,
        "recipient_fingerprint": recipient_fingerprint,
        "key_hash_b64": key_hash_b64,
        "timestamp": timestamp,
        "signature_b64": signature_b64,
    }


def make_encrypted_msg(
    session_id: str,
    seq: int,
    sender_fingerprint: str,
    timestamp: int,
    nonce_b64: str,
    ciphertext_b64: str,
) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_ENCRYPTED_MSG,
        "session_id": session_id,
        "seq": seq,
        "sender_fingerprint": sender_fingerprint,
        "timestamp": timestamp,
        "nonce_b64": nonce_b64,
        "ciphertext_b64": ciphertext_b64,
    }


def make_error(code: str, message: str) -> dict[str, Any]:
    return {
        "version": PROTOCOL_VERSION,
        "type": MSG_ERROR,
        "code": code,
        "message": message,
        "timestamp": int(time.time()),
    }