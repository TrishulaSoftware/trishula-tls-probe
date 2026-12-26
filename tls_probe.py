#!/usr/bin/env python3
"""Trishula TLS Probe: inspect TCP reachability and TLS certificate metadata."""

import argparse
import json
import socket
import ssl
from typing import Any, Dict


def probe_tls(host: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            return {
                "host": host,
                "port": port,
                "protocol": ssock.version(),
                "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                "subject": dict(x[0] for x in cert.get("subject", ())),
                "issuer": dict(x[0] for x in cert.get("issuer", ())),
                "notBefore": cert.get("notBefore"),
                "notAfter": cert.get("notAfter"),
                "san": [v for _, v in cert.get("subjectAltName", ())],
            }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect TLS certificate metadata for a host.")
    parser.add_argument("host", help="Target hostname")
    parser.add_argument("--port", type=int, default=443, help="Target TCP port (default: 443)")
    args = parser.parse_args()
    result = probe_tls(args.host, args.port)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
