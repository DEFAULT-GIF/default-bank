"""Validation for bank/office apps embedded in the organization portal.

The platform never fetches these URLs. The browser loads them in a sandboxed
frame without same-origin access. The rules below still block dangerous URL
forms, local/private hosts, non-standard ports and links back to this platform.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit

from app.core.config import get_settings

BLOCKED_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".localdomain")


def normalize_embed_url(value: str) -> str:
    """Validate and normalize an app embed URL. Raises ValueError on bad input."""
    raw = (value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("embed_url must be 1 to 2048 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("embed_url must not contain spaces or control characters")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise ValueError("embed_url is not a valid URL") from exc
    if parts.scheme.lower() != "https":
        raise ValueError("embed_url must use https")
    if parts.username is not None or parts.password is not None:
        raise ValueError("embed_url must not contain credentials")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or "." not in host:
        raise ValueError("embed_url must use a public host name")
    if host in BLOCKED_HOSTS or host.endswith(BLOCKED_SUFFIXES):
        raise ValueError("embed_url must not use a local or internal host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("embed_url must not use an IP address")
    if port not in (None, 443):
        raise ValueError("embed_url must use the standard https port")

    own_hosts = set()
    for origin in get_settings().cors_origins:
        origin_host = (urlsplit(origin).hostname or "").rstrip(".").lower()
        if origin_host:
            own_hosts.add(origin_host)
    if host in own_hosts:
        raise ValueError("embed_url must not point to this platform")

    normalized = urlunsplit(("https", host, parts.path or "/", parts.query, parts.fragment))
    if len(normalized) > 2048:
        raise ValueError("embed_url is too long")
    return normalized
