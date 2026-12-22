"""Offline defensive inspection of suspicious text, messages and scripts.

Safety rules for this module:
- Content is never executed and never passed to a shell.
- No network connection is opened.
- No file is written to disk from the content.
- Only string and byte analysis is done, with a hard size limit.

The output is used to create a synthetic or real security event that feeds the
normal detection and risk pipeline.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from app.core.config import get_settings

URL_RE = re.compile(r"https?://[^\s\"'<>\]\)]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE
)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")

COMMAND_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("powershell_encoded", r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,120}\s-(?:e|en|enc|encodedcommand)\b", "Encoded PowerShell command"),
    ("powershell_download", r"(?i)(?:downloadstring|downloadfile|webclient|invoke-webrequest|start-bitstransfer|\biwr\b)", "PowerShell download behaviour"),
    ("powershell_exec", r"(?i)(?:\biex\b|invoke-expression|frombase64string)", "PowerShell dynamic execution"),
    ("certutil_decode", r"(?i)\bcertutil(?:\.exe)?\s+-(?:urlcache|decode)\b", "certutil download or decode"),
    ("bitsadmin_transfer", r"(?i)\bbitsadmin(?:\.exe)?\s+/transfer\b", "bitsadmin transfer"),
    ("shadow_copy_delete", r"(?i)\bvssadmin(?:\.exe)?\s+delete\s+shadows\b", "Shadow copy deletion"),
    ("registry_save", r"(?i)\breg(?:\.exe)?\s+save\s+hklm\b", "Registry hive export"),
    ("account_create", r"(?i)\bnet(?:\.exe)?\s+user\s+\S+\s+/add\b", "Local account creation"),
    ("scheduled_task", r"(?i)\bschtasks(?:\.exe)?\s+/create\b", "Scheduled task creation"),
    ("living_off_land", r"(?i)\b(?:mshta|rundll32|regsvr32)(?:\.exe)?\b", "Signed host binary abuse"),
    ("shell_pipe_download", r"(?i)\b(?:curl|wget)\b[^\r\n|]{0,200}\|\s*(?:ba)?sh\b", "Download piped to shell"),
    ("reverse_shell", r"(?i)(?:/dev/tcp/|\bnc(?:\.at)?\b[^\r\n]{0,80}\s-[a-z]*e\b|\bbash\s+-i\b)", "Possible shell/network bridge"),
    ("credential_dump_tool", r"(?i)\b(?:mimikatz|sekurlsa|lsass\.dmp|procdump)\b", "Credential dumping indicator"),
    ("sensitive_file_access", r"(?i)(?:/etc/shadow|/etc/passwd|SAM\\System|NTDS\.dit)", "Sensitive file reference"),
    ("base64_decode_pipe", r"(?i)\bbase64\s+(?:-d|--decode)\b[^\r\n]{0,80}\|\s*(?:ba)?sh\b", "Base64 decode piped to shell"),
    ("chmod_tmp_exec", r"(?i)\bchmod\s+\+x\s+/tmp/", "Executable dropped in temp folder"),
)

OBFUSCATION_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("base64_blob", r"[A-Za-z0-9+/]{80,}={0,2}", "Long base64-like blob"),
    ("hex_escapes", r"(?:\\x[0-9a-fA-F]{2}){4,}", "Escaped hex byte sequence"),
    ("char_codes", r"(?:chr\(\s*\d+\s*\)\s*\+?\s*){4,}|String\.fromCharCode\([^)]{4,}\)", "Character-code concatenation"),
    ("js_unescape", r"unescape\(\s*['\"]%[0-9a-fA-F]{2}", "Encoded JavaScript string"),
)

MACRO_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("macro_autoopen", r"(?i)\b(?:auto_?open|document_open|workbook_open|autoexec)\b", "Macro runs automatically on open"),
    ("macro_shell", r"(?i)(?:wscript\.shell|shell\.application|createobject\s*\(|powershell|cmd\.exe)", "Macro starts a shell or script host"),
)

CREDENTIAL_TERMS: tuple[str, ...] = (
    "password", "passcode", "otp", "one-time password", "verification code", "login code",
    "pin code", "cvv", "seed phrase", "private key", "2fa code", "card number",
)
REQUEST_TERMS: tuple[str, ...] = (
    "verify", "enter", "send", "share", "confirm", "update", "provide", "submit", "reset",
)
URGENCY_TERMS: tuple[str, ...] = (
    "urgent", "immediately", "right now", "within 24 hours", "within 1 hour", "account suspended",
    "account blocked", "final notice", "act now", "last warning", "expires today", "avoid closure",
)
PAYMENT_TERMS: tuple[str, ...] = (
    "wire transfer", "beneficiary", "gift card", "bitcoin", "crypto wallet", "prize", "lottery",
    "payment", "transfer funds", "bank details",
)
DOUBLE_EXTENSION_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip)\.(?:exe|scr|bat|cmd|com|js|vbs|ps1|jar|msi|lnk)$",
    re.IGNORECASE,
)


def _clip(value: Any, limit: int = 120) -> str:
    text = str(value).replace("\x00", " ").strip()
    return text[:limit]


def _dedupe(values: list[str], limit: int = 25) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        cleaned = _clip(value, 200)
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)
        if len(result) >= limit:
            break
    return result


def _detect_file_type(raw: bytes, filename: str) -> str:
    if raw.startswith(b"MZ"):
        return "windows_executable"
    if raw.startswith(b"\x7fELF"):
        return "elf_executable"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho_executable"
    if raw.startswith(b"PK\x03\x04"):
        return "zip_or_office_archive"
    if raw.startswith(b"\xd0\xcf\x11\xe0"):
        return "ole_document"
    if raw.startswith(b"%PDF"):
        return "pdf_document"
    if raw.startswith(b"#!"):
        return "script"
    if b"\x00" in raw[:4096]:
        return "binary"
    lower = filename.lower()
    if lower.endswith((".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".py")):
        return "script"
    return "text"


def _extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for match in URL_RE.findall(text):
        cleaned = match.rstrip(".,;:)]}'\"")
        if cleaned:
            urls.append(cleaned)
        if len(urls) >= 200:
            break
    return urls


def _extract_domains_and_ips(text: str, urls: list[str]) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    seen_ips: set[str] = set()
    for match in IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(match)
        except ValueError:
            continue
        key = str(ip)
        if key not in seen_ips:
            seen_ips.add(key)
            ips.append(key)
        if len(ips) >= 100:
            break
    for url in urls:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            host = ""
        if not host:
            continue
        try:
            ip = ipaddress.ip_address(host)
            key = str(ip)
            if key not in seen_ips:
                seen_ips.add(key)
                ips.append(key)
        except ValueError:
            if "." in host:
                domains.append(host)
    for match in DOMAIN_RE.findall(text):
        domains.append(match)
        if len(domains) >= 200:
            break
    return _dedupe(domains), _dedupe(ips)


def inspect_artifact(
    *,
    filename: str | None = None,
    content: str | None = None,
    content_base64: str | None = None,
    content_type: str = "auto",
) -> dict[str, Any]:
    """Analyze content offline and return hashes, indicators and extracted values."""
    settings = get_settings()
    limit = settings.inspector_max_bytes
    if content_base64 is not None and content_base64.strip():
        try:
            raw = base64.b64decode(content_base64, validate=False)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("content_base64 is not valid base64.") from exc
    elif content is not None:
        raw = content.encode("utf-8", errors="replace")
    else:
        raise ValueError("Provide content or content_base64.")
    if len(raw) > limit:
        raise ValueError(f"Artifact is larger than the {limit} byte inspection limit.")
    if len(raw) == 0:
        raise ValueError("Artifact content is empty.")

    text = raw.decode("utf-8", errors="replace")
    safe_name = ""
    if filename:
        safe_name = _clip(filename.replace("\\", "/").split("/")[-1], 200)
    file_type = _detect_file_type(raw, safe_name)
    indicators: list[dict[str, str]] = []

    def add(kind: str, value: str, detail: str) -> None:
        indicators.append(
            {"type": kind, "value": _clip(value, 140), "detail": _clip(detail, 180)}
        )

    # Suspicious commands in scripts, macros or messages.
    for name, pattern, detail in COMMAND_PATTERNS:
        match = re.search(pattern, text)
        if match:
            add("command", name, detail)
            indicators[-1]["value"] = _clip(match.group(0), 140)

    # Obfuscation signals.
    for name, pattern, detail in OBFUSCATION_PATTERNS:
        match = re.search(pattern, text)
        if match:
            value = match.group(0)
            if name == "base64_blob":
                value = f"base64 blob ({len(value)} chars)"
            add("obfuscation", name, detail)
            indicators[-1]["value"] = _clip(value, 140)

    # Macro signals.
    for name, pattern, detail in MACRO_PATTERNS:
        if re.search(pattern, text):
            add("macro", name, detail)

    # Executable or disguised file type.
    if file_type in ("windows_executable", "elf_executable", "macho_executable"):
        add("executable", file_type, f"File signature matches {file_type.replace('_', ' ')}.")
    if file_type == "ole_document" and any(item["type"] == "macro" for item in indicators):
        add("macro", "ole_macro_document", "Legacy Office document with macro indicators.")
    if safe_name and DOUBLE_EXTENSION_RE.search(safe_name):
        add("double_extension", safe_name, "File name uses a double extension.")

    # Social engineering, credential and payment signals in messages.
    lower = text.lower()
    credential_hits = [term for term in CREDENTIAL_TERMS if term in lower]
    request_hits = [term for term in REQUEST_TERMS if term in lower]
    urgency_hits = [term for term in URGENCY_TERMS if term in lower]
    payment_hits = [term for term in PAYMENT_TERMS if term in lower]
    if len(credential_hits) >= 2 or (credential_hits and request_hits):
        add(
            "credential_access",
            ", ".join(credential_hits[:4]),
            "Message asks for credential or verification data.",
        )
    if urgency_hits and (credential_hits or payment_hits or request_hits):
        matched = ", ".join((urgency_hits + payment_hits + request_hits)[:4])
        add("social_engineering", matched, "Urgency combined with a request for action, data or payment.")

    counts: dict[str, int] = {}
    for item in indicators:
        counts[item["type"]] = counts.get(item["type"], 0) + 1

    urls = _dedupe(_extract_urls(text), 25)
    domains, ips = _extract_domains_and_ips(text, urls)

    verdict = "suspicious" if indicators else "no_indicators"
    summary = (
        f"{len(indicators)} suspicious indicator(s): "
        + ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
        if indicators
        else "No suspicious indicators found by the offline rules."
    )
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(raw, usedforsecurity=False).hexdigest(),
        "size_bytes": len(raw),
        "filename": safe_name or None,
        "file_type": file_type,
        "content_type": content_type,
        "verdict": verdict,
        "summary": summary,
        "indicators": indicators[:60],
        "indicator_counts": counts,
        "extracted": {"urls": urls, "domains": domains, "ips": ips},
        "safe_handling": "Analyzed offline as text. Content was not executed and no network connection was made.",
    }
