"""Unified launcher for PromptShield: TrustTrace (development and production modes)."""

from __future__ import annotations

import argparse
import os
import socket
import sys

from backend.config import DIST_DIR, FRONTEND_DIR, get_env_config
from backend.server import PromptShieldApp, create_server


def _find_available_port(host: str, preferred_port: int) -> int:
    """Return preferred_port if free, otherwise scan upward for an open port."""
    for candidate in [preferred_port] + list(range(preferred_port + 1, preferred_port + 30)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, candidate))
                return candidate
            except OSError:
                continue
    return preferred_port


def main() -> None:
    parser = argparse.ArgumentParser(description="Start PromptShield: TrustTrace server.")
    parser.add_argument("--host", default=None, help="Bind host (default from HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from PORT or 8000)")
    parser.add_argument(
        "--prod",
        action="store_true",
        help="Serve production assets from dist/ instead of frontend/",
    )
    args = parser.parse_args()

    env = get_env_config()
    host = args.host or env["host"]
    requested_port = args.port or env["port"]
    port = _find_available_port(host, requested_port)
    if port != requested_port:
        print(f"Notice: Port {requested_port} is busy; using available port {port}.")

    use_prod = args.prod or os.environ.get("PROMPTSHIELD_PROD") == "1"
    static_dir = DIST_DIR if (use_prod and DIST_DIR.is_dir()) else FRONTEND_DIR
    if use_prod and not DIST_DIR.is_dir():
        print("Warning: dist/ not found; run 'python build.py' first. Falling back to frontend/.")

    app = PromptShieldApp(static_dir=static_dir)
    server = create_server(host=host, port=port, app=app)
    mode_label = "PRODUCTION (dist/)" if static_dir == DIST_DIR else "DEVELOPMENT (frontend/)"
    print(f"PromptShield: TrustTrace [{mode_label}]")
    print(f"Application URL: http://{host}:{port}")
    print(f"Health Check:    http://{host}:{port}/api/health")
    sys.stdout.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped PromptShield: TrustTrace.")
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
