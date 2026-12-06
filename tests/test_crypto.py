"""Unit tests for cryptographic primitives and session replay/freshness checks."""

from __future__ import annotations

import base64
import os
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from app.crypto_manager import CryptoManager
from app.protocol import (
    build_encrypted_msg_aad,
    build_key_exchange_signed_bytes,
    make_encrypted_msg,
    make_pubkey_exchange,
    make_session_key_exchange,
)
from app.session import ChatSession


class TestCryptoAndSession(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.alice_crypto = CryptoManager(self.tmp_path / "alice")
        self.bob_crypto = CryptoManager(self.tmp_path / "bob")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_fingerprint_stability_across_reload(self) -> None:
        fp_initial = self.alice_crypto.fingerprint
        reloaded = CryptoManager(self.tmp_path / "alice")
        self.assertEqual(fp_initial, reloaded.fingerprint)
        self.assertEqual(
            fp_initial,
            CryptoManager.compute_fingerprint(reloaded.public_key),
        )

    def test_rsa_oaep_round_trip(self) -> None:
        aes_key = CryptoManager.generate_aes256_key()
        ct = CryptoManager.rsa_oaep_encrypt(self.bob_crypto.public_key, aes_key)
        pt = self.bob_crypto.rsa_oaep_decrypt(ct)
        self.assertEqual(pt, aes_key)

    def test_rsa_pss_sign_verify_and_tamper_rejection(self) -> None:
        payload = b"canonical-key-exchange-payload"
        sig = self.alice_crypto.rsa_pss_sign(payload)
        self.assertTrue(
            CryptoManager.rsa_pss_verify(self.alice_crypto.public_key, sig, payload)
        )
        self.assertFalse(
            CryptoManager.rsa_pss_verify(
                self.alice_crypto.public_key, sig, b"tampered-payload"
            )
        )

    def test_aes_gcm_round_trip_and_tamper_raises_invalid_tag(self) -> None:
        key = CryptoManager.generate_aes256_key()
        aad = build_encrypted_msg_aad("sess1", 1, self.alice_crypto.fingerprint, 1700000000)
        nonce, ct_and_tag = CryptoManager.aes_gcm_encrypt(key, b"secret hello", aad)

        self.assertEqual(
            CryptoManager.aes_gcm_decrypt(key, nonce, ct_and_tag, aad),
            b"secret hello",
        )

        # Tamper ciphertext
        tampered_ct = bytearray(ct_and_tag)
        tampered_ct[0] ^= 0xFF
        with self.assertRaises(InvalidTag):
            CryptoManager.aes_gcm_decrypt(key, nonce, bytes(tampered_ct), aad)

        # Tamper AAD
        bad_aad = build_encrypted_msg_aad("sess1", 2, self.alice_crypto.fingerprint, 1700000000)
        with self.assertRaises(InvalidTag):
            CryptoManager.aes_gcm_decrypt(key, nonce, ct_and_tag, bad_aad)

    def _make_verified_session_pair(self) -> tuple[ChatSession, ChatSession, list[tuple[str, str]]]:
        bob_events: list[tuple[str, str]] = []
        alice = ChatSession("Alice", self.alice_crypto, lambda *_: None)
        bob = ChatSession("Bob", self.bob_crypto, lambda lvl, msg: bob_events.append((lvl, msg)))

        alice.handle_message(
            make_pubkey_exchange(
                "Bob",
                self.bob_crypto.export_public_key_pem(),
                self.bob_crypto.fingerprint,
                is_reply=True,
            )
        )
        bob.handle_message(
            make_pubkey_exchange(
                "Alice",
                self.alice_crypto.export_public_key_pem(),
                self.alice_crypto.fingerprint,
                is_reply=True,
            )
        )
        alice.verify_peer_fingerprint(self.bob_crypto.fingerprint.replace(":", "")[:8])
        bob.verify_peer_fingerprint(self.alice_crypto.fingerprint.replace(":", "")[:8])
        return alice, bob, bob_events

    def _build_signed_kex(
        self,
        session_id: str,
        timestamp: int,
        nonce_b64: str,
    ) -> dict:
        aes_key = CryptoManager.generate_aes256_key()
        enc_key_b64 = base64.b64encode(
            CryptoManager.rsa_oaep_encrypt(self.bob_crypto.public_key, aes_key)
        ).decode("ascii")
        signed = build_key_exchange_signed_bytes(
            session_id=session_id,
            sender_fingerprint=self.alice_crypto.fingerprint,
            recipient_fingerprint=self.bob_crypto.fingerprint,
            timestamp=timestamp,
            nonce_b64=nonce_b64,
            encrypted_key_b64=enc_key_b64,
        )
        sig_b64 = base64.b64encode(self.alice_crypto.rsa_pss_sign(signed)).decode("ascii")
        return make_session_key_exchange(
            session_id=session_id,
            sender_fingerprint=self.alice_crypto.fingerprint,
            recipient_fingerprint=self.bob_crypto.fingerprint,
            timestamp=timestamp,
            nonce_b64=nonce_b64,
            encrypted_key_b64=enc_key_b64,
            signature_b64=sig_b64,
        )

    def test_stale_timestamp_and_repeated_nonce_rejected(self) -> None:
        _, bob, bob_events = self._make_verified_session_pair()
        nonce_b64 = base64.b64encode(os.urandom(16)).decode("ascii")

        # Stale timestamp (> 300s old)
        stale_kex = self._build_signed_kex("sess-stale", int(time.time()) - 600, nonce_b64)
        bob.handle_message(stale_kex)
        self.assertIsNone(bob.aes_key)
        self.assertTrue(any("Timestamp outside freshness window" in m for _, m in bob_events))

        # Fresh KEX succeeds
        fresh_kex = self._build_signed_kex("sess-ok", int(time.time()), nonce_b64)
        bob.handle_message(fresh_kex)
        self.assertIsNotNone(bob.aes_key)

        # Repeated nonce rejected
        bob_events.clear()
        replay_kex = self._build_signed_kex("sess-replay", int(time.time()), nonce_b64)
        bob.handle_message(replay_kex)
        self.assertTrue(any("Duplicate or missing freshness nonce" in m for _, m in bob_events))

    def test_replayed_seq_rejected(self) -> None:
        _, bob, bob_events = self._make_verified_session_pair()
        aes_key = CryptoManager.generate_aes256_key()
        bob.session_id = "sess-seq"
        bob.aes_key = aes_key
        bob.key_confirmed = True

        ts = int(time.time())
        aad = build_encrypted_msg_aad("sess-seq", 1, self.alice_crypto.fingerprint, ts)
        nonce, ct = CryptoManager.aes_gcm_encrypt(aes_key, b"msg-1", aad)
        frame = make_encrypted_msg(
            "sess-seq",
            1,
            self.alice_crypto.fingerprint,
            ts,
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(ct).decode("ascii"),
        )

        bob.handle_message(frame)
        self.assertEqual(bob.recv_seq, 1)

        bob_events.clear()
        bob.handle_message(frame)
        self.assertTrue(any("Replay/out-of-order message blocked" in m for _, m in bob_events))


if __name__ == "__main__":
    unittest.main()
