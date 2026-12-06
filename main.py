"""Entry point for the CSE722 Fall 26 Project 1 Encrypted Chat Application."""

from __future__ import annotations

import argparse
import socket
from pathlib import Path

from app.cli import ChatCLI
from app.crypto_manager import CryptoManager


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CSE722 Fall 26 Project 1 - Encrypted Peer-to-Peer TCP Chat",
    )
    parser.add_argument(
        "--name",
        default=socket.gethostname(),
        help="Display name for this client instance (default: local hostname).",
    )
    parser.add_argument(
        "--host",
        default="0.0.0.0",
        help="Local IP interface to bind the TCP listener (default: 0.0.0.0).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5001,
        help="Local TCP port to listen on (default: 5001).",
    )
    parser.add_argument(
        "--data-dir",
        default="./data",
        help="Directory for persistent RSA keys, known peers, and audit log.",
    )
    parser.add_argument(
        "--connect",
        default=None,
        metavar="IP:PORT",
        help="Optional peer address (IP:PORT) to connect to automatically on startup.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )
    parser.add_argument(
        "--require-oob-verify",
        action="store_true",
        help="Require /verify <prefix> in each session even if peer is already verified in known_peers.json.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    crypto = CryptoManager(data_dir=Path(args.data_dir))
    cli = ChatCLI(
        local_name=args.name,
        listen_host=args.host,
        listen_port=args.port,
        crypto=crypto,
        use_color=not args.no_color,
        require_oob_verify=args.require_oob_verify,
    )
    cli.run(initial_connect=args.connect)


if __name__ == "__main__":
    main()