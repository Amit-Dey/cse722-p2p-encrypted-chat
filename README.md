# CSE722 Fall 26 Project 1 — Encrypted Peer-to-Peer TCP Chat

A Python peer-to-peer TCP chat application demonstrating clear-text messaging, long-term RSA-2048 identity keys with SHA-256 fingerprint verification, authenticated AES-256 key exchange (RSA-OAEP + RSA-PSS), and AES-256-GCM encrypted messaging.

- **Project Report (PDF):** [CSE722_Fall_26_Project_1_Report.pdf](CSE722_Fall_26_Project_1_Report.pdf)
- **Environment:** Tested on Ubuntu Linux, Python 3.14.

## Project Structure

- `main.py` — CLI entry point and argument parser (`--name`, `--host`, `--port`, `--data-dir`, `--connect`, `--no-color`, `--require-oob-verify`)
- `app/cli.py` — Interactive terminal UI, color formatting, and command dispatcher (`ChatCLI`)
- `app/transport.py` — Threaded single-peer TCP listener/dialer (`TCPTransport`)
- `app/protocol.py` — 4-byte length-prefixed JSON framing and canonical signing/AAD builders
- `app/session.py` — Protocol state machine enforcing Steps (iv)–(vii) (`ChatSession`)
- `app/crypto_manager.py` — RSA-2048 identity keys, OAEP/PSS, AES-256-GCM, trust store (`known_peers.json`), and audit log (`security_events.log`)
- `requirements.txt` — Python dependencies (`cryptography>=42.0.0`)

## Setup (Linux / Python Virtual Environment)

1. **Create and activate a virtual environment** (Python 3.10+ recommended):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
   *(If using system packages on Debian/Ubuntu where `python3-cryptography` is already installed, you can alternatively run with `python3` directly or create the venv with `--system-site-packages`.)*

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Running Two Client Instances

### Option A: Single Machine (Loopback)

Open two terminals in the repository root:

- **Terminal 1 (Alice — Listener):**
  ```bash
  python3 main.py --name Alice --host 0.0.0.0 --port 5001 --data-dir ./data_alice --require-oob-verify
  ```
- **Terminal 2 (Bob — Dialer):**
  ```bash
  python3 main.py --name Bob --host 0.0.0.0 --port 5002 --data-dir ./data_bob --require-oob-verify
  ```
  Then in Bob's prompt, connect to Alice:
  ```text
  /connect 127.0.0.1 5001
  ```
  *(Or pass `--connect 127.0.0.1:5001` on Bob's command line.)*

### Option B: Two Machines (LAN)

Assume Machine A (`Alice`) has LAN IP `192.168.1.10` (ensure TCP port `5001` is allowed through the host firewall) and Machine B (`Bob`) has LAN IP `192.168.1.20`:

- **Machine A (Alice):**
  ```bash
  python3 main.py --name Alice --host 0.0.0.0 --port 5001 --data-dir ./data_alice --require-oob-verify
  ```
- **Machine B (Bob):**
  ```bash
  python3 main.py --name Bob --host 0.0.0.0 --port 5002 --data-dir ./data_bob --connect 192.168.1.10:5001 --require-oob-verify
  ```

> **Note on `--require-oob-verify`:** By default, `known_peers.json` remembers previously verified peers across restarts. Pass `--require-oob-verify` during demos to require explicit `/verify <hex_prefix>` in every new session.

## CLI Command Reference

| Command | Step | Description |
|---|---|---|
| `/fingerprint` | (ii) | Display local RSA-2048 public key SHA-256 fingerprint |
| `/connect <ip> <port>` | (iii) | Connect over TCP to a remote peer |
| `/disconnect` | — | Close the active TCP connection and clear volatile AES keys |
| `/clear <message>` | (iv) | Send an unencrypted `CLEAR_TEXT` message |
| `/exchange-pubkeys` | (v) | Send local RSA-2048 public key and request peer's public key |
| `/verify <hex_prefix>` | (v) | Mark peer fingerprint verified out-of-band (requires at least 8 hex chars) |
| `/unverify` | (v) | Revoke verification for the current peer and clear active AES state |
| `/reset-trust` | — | Remove all saved peer records from `known_peers.json` and clear AES state |
| `/exchange-aes` | (vi) | Generate and send an AES-256 key protected by RSA-OAEP + RSA-PSS |
| `/enc <message>` | (vii) | Send an AES-256-GCM encrypted and authenticated message |
| `/status` | — | Show connection, peer trust, AES session, and sequence number status |
| `/peers` | — | List persistent known peers from `known_peers.json` |
| `/events [count]` | — | Show recent security audit log entries (default: 15) |
| `/help` | — | Show available commands |
| `/quit` | — | Shut down cleanly |

## Demo Flow

Run these commands in order after launching Alice (`--port 5001`) and Bob (`--port 5002`) with `--require-oob-verify`:

1. `/fingerprint` on both clients (Step ii)
2. `/connect 127.0.0.1 5001` on Bob (Step iii)
3. `/clear <message>` from Bob, then `/clear <message>` from Alice (Step iv)
4. `/exchange-pubkeys` on Alice, then `/verify <8+_hex_chars>` on both clients (Step v)
5. `/exchange-aes` on Alice (Step vi — receiver prints `[PASS 1/5]`–`[PASS 5/5]`)
6. `/enc <message>` from Alice, then `/enc <message>` from Bob (Step vii)

## Troubleshooting

- **Port already in use (`Address already in use`):** Another instance or process is bound to `5001`/`5002`. Check with `ss -tlnp | grep -E '5001|5002'` or pass a different `--port`.
- **LAN connection refused / timed out:** Ensure the listener uses `--host 0.0.0.0` and allow TCP port `5001` through the host firewall (e.g., `sudo ufw allow 5001/tcp`).
- **Python version / missing `cryptography`:** Requires **Python 3.10+** (`Tested on Ubuntu Linux, Python 3.14`). Activate your venv (`source .venv/bin/activate`) and run `pip install -r requirements.txt`.

## Packet Capture Verification (`tcpdump` / Wireshark)

- **Capture interface:** `lo` (loopback) or active LAN interface (`wlp2s0` / `enp0s25` / `eth0`).
- **`tcpdump` command:** `sudo tcpdump -i lo -A -nn tcp port 5001` (or Wireshark display filter `tcp.port == 5001 && tcp.len > 0`).
- **Step (iv) (`CLEAR_TEXT`):** The JSON payload `"type": "CLEAR_TEXT"` and `"text": "..."` are visible in plaintext on the wire ([screenshots/step4_cleartext.png](screenshots/step4_cleartext.png)).
- **Steps (v)–(vi) (Consoles):** Public key exchange, OOB `/verify`, and 5-step AES-256 key exchange verification outputs ([screenshots/step5_6_alice_console.png](screenshots/step5_6_alice_console.png), [screenshots/step5_6_bob_console.png](screenshots/step5_6_bob_console.png)).
- **Step (vii) (`ENCRYPTED_MSG` & Key Exchange):** `PUBKEY_EXCHANGE` / `SESSION_KEY_EXCHANGE` ([screenshots/step7_encrypted_1.png](screenshots/step7_encrypted_1.png)) and `SESSION_KEY_ACK` + bidirectional `ENCRYPTED_MSG` frames containing `"session_id"`, `"seq"`, `"nonce_b64"`, and `"ciphertext_b64"` with no plaintext visible ([screenshots/step7_encrypted_2.png](screenshots/step7_encrypted_2.png)).

## References & Attribution

- **Python `cryptography` library:** Used for RSA-2048 key generation/serialization, RSA-OAEP (SHA-256), RSA-PSS (SHA-256), and AES-256-GCM (`cryptography.hazmat.primitives` and `AESGCM`). See <https://cryptography.io/>.

