"""RSA-2048 identity management, OAEP/PSS, AES-256-GCM, trust store, and audit log."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CryptoManager:
    """Manages local RSA-2048 identity keys, crypto primitives, trust store, and audit log."""

    RSA_KEY_SIZE = 2048
    AES_KEY_SIZE = 32  # 256 bits
    GCM_NONCE_SIZE = 12  # 96 bits

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self._private_key_path = self.data_dir / "identity_private.pem"
        self._public_key_path = self.data_dir / "identity_public.pem"
        self._known_peers_path = self.data_dir / "known_peers.json"
        self._audit_log_path = self.data_dir / "security_events.log"

        self._lock = threading.RLock()
        self._events_memory: list[str] = []

        self.key_generated_on_startup = False
        self.private_key, self.public_key = self._load_or_generate_identity()
        self.fingerprint = self.compute_fingerprint(self.public_key)
        self._known_peers: dict[str, dict[str, Any]] = self._load_known_peers()

        if self.key_generated_on_startup:
            self.log_event(
                "IDENTITY_CREATED",
                f"Generated new RSA-2048 keypair in {self.data_dir} | fp={self.short_fp(self.fingerprint)}",
            )
        else:
            self.log_event(
                "IDENTITY_LOADED",
                f"Loaded existing RSA-2048 keypair from {self.data_dir} | fp={self.short_fp(self.fingerprint)}",
            )

    def _load_or_generate_identity(
        self,
    ) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        if self._private_key_path.exists():
            private_key = serialization.load_pem_private_key(
                self._private_key_path.read_bytes(), password=None
            )
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise ValueError("Stored private key is not an RSA key.")
            public_key = private_key.public_key()
            if not self._public_key_path.exists():
                public_pem = public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                self._public_key_path.write_bytes(public_pem)
            return private_key, public_key

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.RSA_KEY_SIZE,
        )
        public_key = private_key.public_key()

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        self._private_key_path.write_bytes(private_pem)
        try:
            os.chmod(self._private_key_path, 0o600)
        except OSError:
            pass

        self._public_key_path.write_bytes(public_pem)
        self.key_generated_on_startup = True
        return private_key, public_key

    @staticmethod
    def compute_fingerprint(public_key: rsa.RSAPublicKey) -> str:
        """Compute colon-separated uppercase SHA-256 fingerprint of DER public key."""
        der_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        digest = hashlib.sha256(der_bytes).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

    @staticmethod
    def short_fp(fingerprint: str) -> str:
        """Return first 8 octets for compact status displays."""
        return fingerprint[:23] + "..."

    @staticmethod
    def load_public_key_pem(pem_str: str) -> rsa.RSAPublicKey:
        key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("Peer public key is not an RSA key.")
        if key.key_size < 2048:
            raise ValueError(f"Rejected weak RSA key size: {key.key_size} bits.")
        return key

    def export_public_key_pem(self) -> str:
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    # ---- Asymmetric Primitives (RSA-2048 OAEP & PSS) ----

    @staticmethod
    def rsa_oaep_encrypt(peer_public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
        return peer_public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def rsa_oaep_decrypt(self, ciphertext: bytes) -> bytes:
        return self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    def rsa_pss_sign(self, data: bytes) -> bytes:
        return self.private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )

    @staticmethod
    def rsa_pss_verify(
        peer_public_key: rsa.RSAPublicKey, signature: bytes, data: bytes
    ) -> bool:
        try:
            peer_public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return True
        except InvalidSignature:
            return False

    # ---- Symmetric Primitives (AES-256-GCM) ----

    @classmethod
    def generate_aes256_key(cls) -> bytes:
        return os.urandom(cls.AES_KEY_SIZE)

    @classmethod
    def aes_gcm_encrypt(
        cls, key: bytes, plaintext: bytes, aad: bytes
    ) -> tuple[bytes, bytes]:
        """Encrypt with AES-256-GCM using a fresh 96-bit nonce; returns (nonce, ct+tag)."""
        if len(key) != cls.AES_KEY_SIZE:
            raise ValueError("AES-256 key must be exactly 32 bytes.")
        nonce = os.urandom(cls.GCM_NONCE_SIZE)
        aesgcm = AESGCM(key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, aad)
        return nonce, ciphertext_with_tag

    @classmethod
    def aes_gcm_decrypt(
        cls, key: bytes, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes
    ) -> bytes:
        """Decrypt and verify AES-256-GCM ciphertext; raises InvalidTag on tamper."""
        if len(key) != cls.AES_KEY_SIZE:
            raise ValueError("AES-256 key must be exactly 32 bytes.")
        if len(nonce) != cls.GCM_NONCE_SIZE:
            raise ValueError("AES-GCM nonce must be exactly 12 bytes.")
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext_with_tag, aad)

    # ---- Persistent Trust Store (known_peers.json) ----

    def _load_known_peers(self) -> dict[str, dict[str, Any]]:
        if not self._known_peers_path.exists():
            return {}
        try:
            data = json.loads(self._known_peers_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_known_peers(self) -> None:
        self._known_peers_path.write_text(
            json.dumps(self._known_peers, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    def record_peer_key(
        self, fingerprint: str, peer_name: str, public_key_pem: str
    ) -> tuple[bool, bool]:
        """
        Save or update peer key in trust store.
        Returns (already_verified, name_fingerprint_conflict).
        """
        with self._lock:
            conflict = any(
                fp != fingerprint and rec.get("name") == peer_name
                for fp, rec in self._known_peers.items()
            )
            existing = self._known_peers.get(fingerprint)
            if existing:
                existing["name"] = peer_name
                existing["last_seen"] = _utc_now()
                self._save_known_peers()
                return bool(existing.get("verified", False)), conflict

            self._known_peers[fingerprint] = {
                "name": peer_name,
                "public_key_pem": public_key_pem,
                "verified": False,
                "first_seen": _utc_now(),
                "last_seen": _utc_now(),
                "verified_at": None,
            }
            self._save_known_peers()
            return False, conflict

    def mark_peer_verified(self, fingerprint: str) -> bool:
        with self._lock:
            record = self._known_peers.get(fingerprint)
            if not record:
                return False
            record["verified"] = True
            record["verified_at"] = _utc_now()
            self._save_known_peers()
            return True

    def unverify_peer(self, fingerprint: str) -> bool:
        with self._lock:
            record = self._known_peers.get(fingerprint)
            if not record:
                return False
            record["verified"] = False
            record["verified_at"] = None
            self._save_known_peers()
            return True

    def clear_known_peers(self) -> int:
        with self._lock:
            count = len(self._known_peers)
            self._known_peers.clear()
            self._save_known_peers()
            return count

    def list_known_peers(self) -> list[dict[str, Any]]:
        with self._lock:
            result = []
            for fp, rec in self._known_peers.items():
                result.append({"fingerprint": fp, **rec})
            return result

    # ---- Audit Event Log ----

    def log_event(self, event_type: str, detail: str) -> None:
        line = f"[{_utc_now()}] [{event_type}] {detail}"
        with self._lock:
            self._events_memory.append(line)
            if len(self._events_memory) > 200:
                self._events_memory = self._events_memory[-200:]
            try:
                with self._audit_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass

    def get_recent_events(self, limit: int = 15) -> list[str]:
        with self._lock:
            if self._events_memory:
                return self._events_memory[-limit:]
            if self._audit_log_path.exists():
                lines = self._audit_log_path.read_text(encoding="utf-8").splitlines()
                return lines[-limit:]
            return []