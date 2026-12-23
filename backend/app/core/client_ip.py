"""Trusted-proxy-aware client IP resolution.

Forwarded headers (``X-Forwarded-For`` and ``X-Real-IP``) are ONLY consulted
when the direct peer address belongs to ``TRUSTED_PROXY_IPS`` (exact IPs or
CIDR networks). Multi-hop ``X-Forwarded-For`` chains are unwound right-to-left
so an attacker cannot spoof an earlier hop.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from fastapi import Request

from app.core.config import Settings, get_settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_FORWARDED_HEADER_LEN = 512
MAX_FORWARDED_HOPS = 16


def parse_trusted_networks(entries: Iterable[str]) -> tuple[IPNetwork, ...]:
    """Parse exact IP addresses or CIDR ranges, ignoring invalid items."""
    networks: list[IPNetwork] = []
    for raw in entries:
        item = raw.strip()
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return tuple(networks)


def _parse_ip(raw: str) -> IPAddress | None:
    value = raw.strip()
    if not value or len(value) > 64 or any(ch in value for ch in ("\r", "\n", " ", "\t")):
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _is_trusted(addr: IPAddress, networks: tuple[IPNetwork, ...]) -> bool:
    return any(addr in network for network in networks)


def resolve_client_ip(
    peer_host: str | None,
    x_forwarded_for: str | None = None,
    x_real_ip: str | None = None,
    *,
    trusted_proxy_ips: Iterable[str] = (),
) -> str:
    """Resolve the real client IP using strict right-to-left proxy unwinding."""
    peer = (peer_host or "").strip()
    if not peer:
        return "unknown"
    trusted = parse_trusted_networks(trusted_proxy_ips)
    peer_addr = _parse_ip(peer)
    if not trusted or peer_addr is None or not _is_trusted(peer_addr, trusted):
        return peer[:64]

    if x_forwarded_for and len(x_forwarded_for) <= MAX_FORWARDED_HEADER_LEN:
        parts = x_forwarded_for.split(",")
        if len(parts) <= MAX_FORWARDED_HOPS:
            candidate: IPAddress | None = None
            for part in reversed(parts):
                addr = _parse_ip(part)
                if addr is None:
                    # Stop unwinding on malformed/injected entries.
                    break
                if _is_trusted(addr, trusted):
                    candidate = addr
                    continue
                return str(addr)[:64]
            if candidate is not None:
                return str(candidate)[:64]

    if x_real_ip and len(x_real_ip) <= 64:
        real_addr = _parse_ip(x_real_ip)
        if real_addr is not None:
            return str(real_addr)[:64]

    return str(peer_addr)[:64]


def get_client_ip(request: Request, settings: Settings | None = None) -> str:
    """Return the trusted client IP for a FastAPI request."""
    cfg = settings if settings is not None else get_settings()
    peer = request.client.host if request.client else None
    return resolve_client_ip(
        peer,
        request.headers.get("x-forwarded-for"),
        request.headers.get("x-real-ip"),
        trusted_proxy_ips=cfg.trusted_proxy_ips,
    )
