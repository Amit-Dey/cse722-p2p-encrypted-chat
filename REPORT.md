# CSE722 Fall 26 Project 1 — Encrypted Peer-to-Peer Chat Report

**Repository:** [https://github.com/Amit-Dey/cse722-p2p-encrypted-chat](https://github.com/Amit-Dey/cse722-p2p-encrypted-chat)

---

## 1. Overview & System Architecture

This project implements a peer-to-peer encrypted TCP chat application in Python (`main.py`, `app/cli.py`, `app/transport.py`, `app/protocol.py`, `app/session.py`, `app/crypto_manager.py`) using the `cryptography` library. Each client runs both a TCP listener and an outbound dialer (`TCPTransport`), exchanging 4-byte big-endian length-prefixed JSON frames (`MAX_FRAME_SIZE = 1 MiB`) over a single active peer connection.

---

## 2. Cryptographic Protocol Design & Message Flow

### 2.1 Long-Term Identity Keys & Fingerprints (Step ii)
- On first launch, `CryptoManager._load_or_generate_identity()` generates an **RSA-2048** keypair (`public_exponent=65537`) and persists it in the client's `--data-dir` as `identity_private.pem` (PKCS#8 PEM, `0600` permissions) and `identity_public.pem` (SubjectPublicKeyInfo PEM).
- If `identity_private.pem` already exists, the client loads it and derives `public_key()` from it (recreating `identity_public.pem` if missing).
- `compute_fingerprint()` computes the **SHA-256** digest of the DER-encoded SubjectPublicKeyInfo public key, formatted as colon-separated uppercase hex octets, and exposes it at startup and via `/fingerprint`.

### 2.2 TCP Connection & Clear-Text Messaging (Steps iii–iv)
- Two clients connect over TCP using `/connect <ip> <port>` (or `--connect IP:PORT`).
- Before key exchange, `/clear <message>` sends a `CLEAR_TEXT` JSON frame containing `sender_name`, `timestamp`, and `text`. Both peers display received clear-text messages immediately.

### 2.3 Public Key Exchange & Out-of-Band Verification (Step v)
1. One client runs `/exchange-pubkeys`, sending a `PUBKEY_EXCHANGE` frame (`is_reply=false`) containing its `public_key_pem` and `fingerprint`.
2. The receiver parses the PEM key (enforcing RSA `key_size >= 2048`), verifies `claimed_fp == compute_fingerprint(peer_pub)`, records the key in `known_peers.json`, prints both fingerprints, and automatically replies with its own `PUBKEY_EXCHANGE` (`is_reply=true`).
3. Both users compare SHA-256 fingerprints out-of-band (e.g., verbally or via a separate channel) and run `/verify <hex_prefix>` (minimum 8 hex characters). Passing `--require-oob-verify` enforces per-session `/verify` even when the peer is already recorded in `known_peers.json`.
4. If a peer's public key fingerprint changes mid-session, `ChatSession._handle_pubkey_exchange()` clears all active AES session state (`aes_key`, `session_id`, `key_confirmed`, `send_seq`, `recv_seq`) and warns the user.

### 2.4 Authenticated AES-256 Key Exchange (Step vi)
Once both peers are verified out-of-band, one client initiates `/exchange-aes`:
1. **Key Generation:** Generates a fresh 256-bit (32-byte) key via `os.urandom(32)`, a `session_id`, a `timestamp`, and a 16-byte `nonce_b64`.
2. **Confidentiality:** Encrypts the 32-byte AES key under the peer's RSA-2048 public key using **RSA-OAEP** (`MGF1(SHA-256)`, `SHA-256`).
3. **Authenticity & Integrity:** Signs the canonical JSON payload (`version`, `type`, `session_id`, `sender_fingerprint`, `recipient_fingerprint`, `timestamp`, `nonce_b64`, `encrypted_key_b64`) with the sender's RSA-2048 private key using **RSA-PSS** (`MGF1(SHA-256)`, `PSS.MAX_LENGTH`, `SHA-256`).
4. **Receiver Verification (5-Step Audit Output):** The receiver validates:
   - `[PASS 1/5]` Peer identity is verified out-of-band.
   - `[PASS 2/5]` `sender_fingerprint` and `recipient_fingerprint` match, `timestamp` is within `±300s` (`MAX_CLOCK_SKEW_SECONDS`), and `nonce_b64` has not been seen before.
   - `[PASS 3/5]` RSA-2048 PSS-SHA256 signature is valid.
   - `[PASS 4/5]` RSA-2048 OAEP-SHA256 decryption succeeds.
   - `[PASS 5/5]` Decrypted key is 32 bytes; installs the key and returns a signed `SESSION_KEY_ACK` containing `SHA-256(session_id || aes_key)`.
5. **Key Confirmation:** The initiator verifies the `SESSION_KEY_ACK` signature and key-confirmation digest, setting `key_confirmed = True` before `/enc` is permitted.

### 2.5 Bidirectional Encrypted Messaging (Step vii)
- `/enc <message>` encrypts UTF-8 plaintext using **AES-256-GCM** with a fresh 96-bit (`12`-byte) random nonce (`os.urandom(12)`) per message.
- **Associated Authenticated Data (AAD):** `canonical_json_bytes({"version", "type", "session_id", "seq", "sender_fingerprint", "timestamp"})` binds metadata to the GCM tag.
- **Replay & Tamper Protection:** Each direction maintains monotonic sequence numbers (`send_seq`, `recv_seq`); frames with `seq <= recv_seq` are rejected as replays, and modified ciphertext/AAD triggers `InvalidTag`.

```
Alice                                                    Bob
  |--- TCP Connect (Step iii) -------------------------->|
  |<-- CLEAR_TEXT (Step iv) ---------------------------->|
  |--- PUBKEY_EXCHANGE (is_reply=false) (Step v) ------->|
  |<-- PUBKEY_EXCHANGE (is_reply=true)  (Step v) --------|
  |    [OOB Fingerprint Compare + /verify <prefix>]      |
  |--- SESSION_KEY_EXCHANGE (OAEP + PSS) (Step vi) ----->|
  |                         [5-Step Verify + Install]    |
  |<-- SESSION_KEY_ACK (Signed SHA-256) (Step vi) -------|
  |<== ENCRYPTED_MSG (AES-256-GCM + AAD) (Step vii) ====>|
```

---

## 3. Packet Capture Evidence (`tcpdump` on Ubuntu)

- **Capture Tool & Filter:** `tcpdump` on `lo` (loopback) or the active LAN interface with `tcp port 5001` and `-A -nn` to display ASCII packet payloads.

### 3.1 Step (iv) — Clear-Text Packet Capture
![Step 4 Clear-Text Packet Capture](screenshots/step4_cleartext.png)

*Caption:* `tcpdump -i lo -A -nn tcp port 5001` capture of Step (iv) `CLEAR_TEXT` frames in both directions. The JSON payload (`"type": "CLEAR_TEXT"`, `"text": "..."`) is transmitted unencrypted and is directly readable in ASCII on the wire.

### 3.2 Steps (v)–(vi) — Alice & Bob Console Verification
![Alice Console Steps 5-6](screenshots/step5_6_alice_console.png)
![Bob Console Steps 5-6](screenshots/step5_6_bob_console.png)

*Caption:* Alice and Bob console transcripts showing `/exchange-pubkeys`, out-of-band `/verify <prefix>`, `/exchange-aes`, Bob's `[PASS 1/5]`–`[PASS 5/5]` verification steps, and bidirectional `/enc` messaging (`session=cfc4a254c0a64f26`).

### 3.3 Step (vi)–(vii) — Key Exchange & Encrypted Packet Captures
![Step 7 Key Exchange Capture](screenshots/step7_encrypted_1.png)
![Step 7 Encrypted Messages Capture](screenshots/step7_encrypted_2.png)

*Caption:* `tcpdump -i lo -A -nn tcp port 5001` captures of `PUBKEY_EXCHANGE` / `SESSION_KEY_EXCHANGE` (`screenshots/step7_encrypted_1.png`) and `SESSION_KEY_ACK` + bidirectional `ENCRYPTED_MSG` frames (`screenshots/step7_encrypted_2.png`). Only framing metadata (`"session_id"`, `"seq"`, `"nonce_b64"`) and Base64-encoded AES-256-GCM ciphertext + 128-bit authentication tag (`"ciphertext_b64"`) are visible; the plaintext message is confidential.

---

## 4. Alternative Secure Key-Exchange Methods & Trade-offs

| Method | How It Works | Strengths | Trade-offs vs. Current Design |
|---|---|---|---|
| **Current Design (RSA-OAEP + RSA-PSS Key Transport)** | Initiator generates AES-256 key, encrypts with peer's long-term RSA-2048 key, signs with own RSA-2048 key. | Simple, satisfies explicit RSA key-transport requirement, low round-trip count. | **No Forward Secrecy:** compromise of either long-term `identity_private.pem` exposes past recorded sessions. |
| **Ephemeral ECDH (ECDHE + HKDF + RSA-PSS/Ed25519)** | Both peers generate ephemeral X25519/P-256 keypairs, sign them with long-term identity keys, and derive the AES-256 key via `HKDF-SHA256`. | Provides **Forward Secrecy (FS)**; smaller/faster keys than RSA-2048. | Requires an interactive 2-way DH exchange before deriving the key; slightly more state to manage. |
| **X3DH + Double Ratchet (Signal Protocol)** | Combines asynchronous prekey bundles (X3DH) with continuous Diffie-Hellman + symmetric key ratcheting per message. | Provides **Forward Secrecy** and **Post-Compromise Security** (self-healing after key leak); supports offline peers. | Significantly higher protocol complexity (prekey server, ratchet state synchronization, out-of-order message key caching). |
| **PKI / X.509 Certificates** | Binds each peer's public key and identity to a certificate signed by a trusted Certificate Authority (CA). | Eliminates manual OOB `/verify` for large user bases; integrates with TLS 1.3. | Introduces CA trust dependency, certificate issuance/renewal, and revocation checking (CRL/OCSP). |

---

## 5. References & Attribution

- Python `cryptography` library: <https://cryptography.io/>
- NIST SP 800-38D (AES-GCM), RFC 8017 (PKCS #1 v2.2: RSA-OAEP and RSA-PSS)
