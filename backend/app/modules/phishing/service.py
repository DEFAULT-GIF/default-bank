"""Offline phishing analysis. Never fetches or visits a URL."""
from __future__ import annotations

import difflib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlsplit

from app.core.config import get_settings

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "work",
    "loan", "country", "stream", "download", "racing", "win", "bid", "review", "rest",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "t.ly",
}
CREDENTIAL_WORDS = {
    "login", "signin", "verify", "verification", "secure", "account", "update",
    "password", "wallet", "otp", "kyc", "banking", "confirm", "unlock", "billing",
}
URGENCY_WORDS = {
    "urgent", "immediately", "suspended", "blocked", "expire", "expires", "expired",
    "24 hours", "last warning", "final notice", "act now", "within 24",
}
ACTION_WORDS = {
    "otp", "password", "pin", "verify", "kyc", "click", "transfer", "prize",
    "refund", "update your", "confirm your", "login", "sign in", "re-enter",
}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


@dataclass
class UrlAnalysis:
    url: str
    host: str = ""
    scheme: str = ""
    verdict: str = "benign"
    risk_score: float = 0.0
    risk_level: str = "low"
    confidence: float = 0.0
    indicators: list[dict] = field(default_factory=list)
    explanation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _normalize_brand_text(host: str) -> str:
    return host.translate(HOMOGLYPHS).replace("rn", "m").replace("vv", "w")


def _matches_protected(host: str, protected_domains: list[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in protected_domains)


def _lookalike(host: str, protected_domains: list[str], brands: list[str]) -> str | None:
    labels = [label for label in host.split(".") if label and label not in ("www",)]
    normalized = _normalize_brand_text(host)
    joined = ".".join(labels)
    for domain in protected_domains:
        if host == domain or host.endswith("." + domain):
            return None
        base = domain.split(".")[0]
        norm_base = _normalize_brand_text(base)
        for label in labels:
            norm_label = _normalize_brand_text(label)
            if norm_label == norm_base and norm_label != base:
                return domain
            if len(norm_label) >= 4 and difflib.SequenceMatcher(None, norm_label, norm_base).ratio() >= 0.84:
                return domain
        if len(joined) >= 4 and difflib.SequenceMatcher(None, normalized, domain).ratio() >= 0.82:
            return domain
    return None


def analyze_url(url: str) -> UrlAnalysis:
    """Deterministic, explainable URL analysis using parsing rules only."""
    settings = get_settings()
    raw = url.strip()
    result = UrlAnalysis(url=raw)
    if not raw:
        return result

    candidates = [raw]
    decoded = unquote(raw)
    if decoded != raw:
        candidates.append(decoded)

    def add(code: str, label: str, weight: float, detail: str) -> None:
        result.indicators.append(
            {"code": code, "label": label, "weight": weight, "detail": detail}
        )
        result.explanation.append(f"{label}: {detail}")

    target = raw
    if "://" not in target:
        add("missing_scheme", "Missing URL scheme", 5, "The URL has no scheme, so it is assumed to be http.")
        target = "http://" + target
    try:
        parts = urlsplit(target)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        add("malformed_url", "Malformed URL", 15, "The URL could not be parsed correctly.")
        result.risk_score = 15
        result.risk_level = "low"
        result.verdict = "suspicious" if result.indicators else "benign"
        result.confidence = 0.5
        return result

    result.host = host
    result.scheme = parts.scheme.lower()
    if not host:
        add("empty_host", "Missing host", 20, "The URL has no host name.")
        result.risk_score = 20
        result.confidence = 0.6
        result.verdict = "suspicious"
        return result

    protected_domains = settings.protected_domains
    brands = settings.protected_brands
    trusted_host = _matches_protected(host, protected_domains)

    if result.scheme == "http":
        add("insecure_scheme", "Unencrypted connection", 10, "The URL uses http instead of https.")

    if _is_ip(host):
        add("ip_literal_host", "IP address as host", 30, f"The URL points directly to IP address {host}.")
    if any(label.startswith("xn--") for label in host.split(".")):
        add("punycode_host", "Punycode host", 20, "The host uses punycode, which can hide lookalike characters.")
    if host in SHORTENERS:
        add("url_shortener", "URL shortener", 15, f"The URL uses shortener {host}, which hides the destination.")
    if "@" in parts.netloc:
        add("userinfo_at_sign", "User info trick", 25, "The URL contains '@' before the host, which can hide the real destination.")
    if port is not None and port not in (80, 443):
        add("nonstandard_port", "Non-standard port", 10, f"The URL uses port {port}.")
    if result.scheme == "https" and port not in (None, 443):
        add("nonstandard_port", "Non-standard port", 10, f"The HTTPS URL uses port {port}.")
    labels = [label for label in host.split(".") if label]
    if len(labels) > 4:
        add("excessive_subdomains", "Many subdomains", 10, f"The host has {len(labels)} labels.")
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        add("suspicious_tld", "Suspicious top-level domain", 20, f"The '.{tld}' TLD is common in abuse campaigns.")

    if not trusted_host:
        for brand in brands:
            if len(brand) >= 4 and brand in _normalize_brand_text(host):
                add("brand_in_untrusted_domain", "Brand name on an untrusted domain", 40,
                    f"The host contains the protected brand '{brand}' but is not an approved domain.")
                break
        lookalike_of = _lookalike(host, protected_domains, brands)
        if lookalike_of:
            add("lookalike_domain", "Lookalike domain", 35, f"The host looks similar to protected domain {lookalike_of}.")

    lowered = f"{parts.path} {parts.query} {host}".lower()
    if not trusted_host and any(word in lowered for word in CREDENTIAL_WORDS):
        add("credential_keywords", "Credential keywords on an untrusted domain", 20,
            "The URL uses login or account words on a domain that is not approved.")

    if len(raw) > 160:
        add("very_long_url", "Very long URL", 5, f"The URL is {len(raw)} characters long.")
    if any(len(c) > len(raw) + 5 for c in candidates):
        add("encoded_url", "Encoded URL content", 5, "The URL contains percent-encoded content.")
    if "redirect" in lowered or "returnurl=" in lowered or "next=http" in lowered:
        add("redirect_parameter", "Redirect parameter", 10, "The URL contains a redirect parameter.")

    total = min(100.0, sum(item["weight"] for item in result.indicators))
    result.risk_score = round(total, 1)
    if total >= 60:
        result.risk_level = "high" if total < 80 else "critical"
        result.verdict = "likely_phishing"
    elif total >= 25:
        result.risk_level = "medium"
        result.verdict = "suspicious"
    else:
        result.risk_level = "low"
        result.verdict = "benign"
    result.confidence = round(min(0.95, 0.45 + 0.07 * len(result.indicators)), 2)
    if not result.indicators:
        result.explanation.append("No phishing indicators were found by the offline rules.")
    return result


def analyze_message(text: str, subject: str = "", url: str = "") -> dict:
    """Classify a reported message with keyword rules. Never clicks links."""
    combined = f"{subject} {text}".lower()
    urgency = sorted(word for word in URGENCY_WORDS if word in combined)
    actions = sorted(word for word in ACTION_WORDS if word in combined)
    url_result = analyze_url(url) if url.strip() else None
    score = 0.0
    factors: list[str] = []
    if urgency:
        score += 20
        factors.append("Urgency or threat language: " + ", ".join(urgency))
    if actions:
        score += 20
        factors.append("Requests a credential or financial action: " + ", ".join(actions))
    if urgency and actions:
        score += 15
        factors.append("Urgency is combined with a request for credentials or payment.")
    if url_result and url_result.risk_score >= 25:
        score += min(40.0, url_result.risk_score * 0.6)
        factors.append(f"Embedded URL risk score is {url_result.risk_score}.")
    score = min(100.0, round(score, 1))
    if score >= 60:
        verdict = "likely_phishing"
    elif score >= 25:
        verdict = "suspicious"
    else:
        verdict = "benign"
    return {
        "verdict": verdict,
        "risk_score": score,
        "factors": factors,
        "url_analysis": url_result.to_dict() if url_result else None,
    }


def summarize_indicators(analysis: UrlAnalysis) -> list[dict]:
    return [{"code": item["code"], "label": item["label"], "detail": item["detail"]} for item in analysis.indicators]
