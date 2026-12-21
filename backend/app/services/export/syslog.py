"""Opt-in syslog forwarding of CEF lines over UDP.

Nothing is sent on import or startup. Forwarding happens only when a caller
invokes ``forward_cef_lines`` and ``SYSLOG_HOST`` is configured.
"""
from __future__ import annotations

import socket
from typing import Any

from app.core.config import get_settings

# syslog facility local0 (16) * 8 + severity informational (6).
SYSLOG_PRI = 134


def syslog_configured() -> bool:
    return bool(get_settings().syslog_host.strip())


def forward_cef_lines(lines: list[str]) -> dict[str, Any]:
    settings = get_settings()
    host = settings.syslog_host.strip()
    port = settings.syslog_port
    if not host:
        return {"configured": False, "sent": 0, "host": "", "port": port}
    sent = 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        for line in lines:
            payload = f"<{SYSLOG_PRI}>{line}".encode("utf-8")
            sock.sendto(payload, (host, port))
            sent += 1
    except OSError as exc:
        return {
            "configured": True,
            "sent": sent,
            "host": host,
            "port": port,
            "error": str(exc),
        }
    finally:
        sock.close()
    return {"configured": True, "sent": sent, "host": host, "port": port}
