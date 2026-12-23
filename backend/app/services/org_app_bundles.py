"""Safe handling of uploaded static bank app bundles.

A bundle is a ZIP of static web files. Server code is never accepted. The ZIP
is validated before extraction: sizes, entry count, paths, extensions, duplicate
names, symlinks, encryption and binary-in-text checks. Files are stored outside
the database under a per-app directory. Nothing is executed on the server.
"""
from __future__ import annotations

import hashlib
import io
import json
import mimetypes
import re
import shutil
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from app.core.config import get_settings

ALLOWED_EXTENSIONS = frozenset(
    {
        ".html",
        ".htm",
        ".css",
        ".js",
        ".mjs",
        ".json",
        ".txt",
        ".xml",
        ".svg",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
    }
)
TEXT_EXTENSIONS = frozenset({".html", ".htm", ".css", ".js", ".mjs", ".json", ".txt", ".xml", ".svg"})
MAX_FILES = 300
MAX_PATH_LENGTH = 180
MANIFEST_NAME = "defaultbank-release.json"

MEDIA_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
}


class BundleError(ValueError):
    """Raised when an uploaded app bundle fails validation."""


@dataclass(frozen=True)
class ParsedBundle:
    files: dict[str, bytes]
    sha256: str
    size_bytes: int
    file_count: int


_ALLOWED_COMPRESS_TYPES = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})


def _validate_member_path(name: str) -> None:
    if not name or len(name) > MAX_PATH_LENGTH:
        raise BundleError("Bundle contains a file path that is too long or empty.")
    if "\\" in name or "\x00" in name or name.startswith("/"):
        raise BundleError("Bundle contains an unsafe file path.")
    if any(
        ord(ch) < 32
        or ord(ch) == 127
        or 0x202A <= ord(ch) <= 0x202E
        or 0x2066 <= ord(ch) <= 0x2069
        or ord(ch) == 0xFEFF
        for ch in name
    ):
        raise BundleError("Bundle contains a file name with control characters.")
    for part in name.split("/"):
        if part in ("", ".", ".."):
            raise BundleError("Bundle contains an unsafe file path.")
        if part.startswith("."):
            raise BundleError("Hidden files are not allowed in app bundles.")
        if len(part) > 100:
            raise BundleError("Bundle contains a file name that is too long.")


def _validate_app_id(app_id: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", app_id or ""):
        raise BundleError("Invalid app identifier.")


def parse_bundle(
    raw: bytes,
    *,
    max_bytes: int | None = None,
    max_uncompressed: int | None = None,
) -> ParsedBundle:
    settings = get_settings()
    max_bytes = max_bytes if max_bytes is not None else settings.app_bundle_max_bytes
    max_uncompressed = (
        max_uncompressed
        if max_uncompressed is not None
        else settings.app_bundle_max_uncompressed_bytes
    )
    if not raw:
        raise BundleError("Upload a non-empty ZIP file.")
    if len(raw) > max_bytes:
        raise BundleError("ZIP file is larger than the configured limit.")
    if not raw.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        raise BundleError("File is not a ZIP archive.")
    files: dict[str, bytes] = {}
    seen: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            if not infos:
                raise BundleError("ZIP file is empty.")
            for info in infos:
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    raise BundleError("Encrypted ZIP entries are not accepted.")
                if info.compress_type not in _ALLOWED_COMPRESS_TYPES:
                    raise BundleError("Bundle uses an unsupported compression method.")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise BundleError("Symbolic links are not accepted in app bundles.")
                name = info.filename
                _validate_member_path(name)
                lower = name.lower()
                if lower in seen:
                    raise BundleError("Bundle contains duplicate file paths.")
                seen.add(lower)
                if lower == MANIFEST_NAME:
                    raise BundleError("Bundle uses a reserved file name.")
                extension = PurePosixPath(lower).suffix
                if extension not in ALLOWED_EXTENSIONS:
                    raise BundleError(
                        f"File type not allowed in app bundles: {name}. "
                        "Only static web files are accepted."
                    )
                if info.file_size < 0 or info.file_size > max_uncompressed:
                    raise BundleError("Bundle contains a file that is too large.")
                total += info.file_size
                if total > max_uncompressed:
                    raise BundleError("Bundle is too large after extraction.")
                remaining = max_uncompressed - (total - info.file_size)
                read_limit = min(info.file_size, remaining) + 1
                with archive.open(info) as handle:
                    data = handle.read(read_limit)
                if len(data) != info.file_size:
                    raise BundleError("ZIP entry size does not match its header.")
                if extension in TEXT_EXTENSIONS and b"\x00" in data:
                    raise BundleError("Text file contains binary data.")
                files[name] = data
                if len(files) > MAX_FILES:
                    raise BundleError(f"App bundle has more than {MAX_FILES} files.")
    except BundleError:
        raise
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        EOFError,
        RuntimeError,
        NotImplementedError,
        ValueError,
        OverflowError,
        KeyError,
        OSError,
    ) as exc:
        raise BundleError("Uploaded file is not a valid or supported ZIP archive.") from exc
    if "index.html" not in files:
        raise BundleError("App bundle must contain index.html at the top level.")
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(files[name])
        digest.update(b"\x00")
    return ParsedBundle(
        files=files,
        sha256=digest.hexdigest(),
        size_bytes=total,
        file_count=len(files),
    )


SCAN_BLOCK = "block"
SCAN_WARN = "warn"
SCANNER_VERSION = "static-pattern-v1"
MAX_FINDINGS = 40

_SCAN_RULES = (
    (
        "malware-signature",
        SCAN_BLOCK,
        re.compile(r"eicar-standard-antivirus-test-file", re.IGNORECASE),
        "Known antivirus test malware signature found.",
    ),
    (
        "crypto-mining",
        SCAN_BLOCK,
        re.compile(r"\b(?:xmrig|coinhive|cryptonight|webminepool|cryptoloot)\b", re.IGNORECASE),
        "Known crypto-mining code or service name found.",
    ),
    (
        "dynamic-code-execution",
        SCAN_BLOCK,
        re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*['\"`]"),
        "Dynamic code execution can hide malicious code.",
    ),
    (
        "external-form-action",
        SCAN_BLOCK,
        re.compile(
            r"(?is)<form\b[^>]{0,2048}?\baction\s*=\s*[\"']?\s*(?:https?:)?//|\baction\s*=\s*[\"']?\s*javascript:"
        ),
        "A form sends data to an external address or uses a script URL.",
    ),
    (
        "browser-storage",
        SCAN_WARN,
        re.compile(r"document\.cookie|\blocalStorage\b|\bsessionStorage\b|\bindexedDB\b", re.IGNORECASE),
        "The app reads or writes browser storage. The sandbox blocks access; review the code.",
    ),
    (
        "frame-escape-attempt",
        SCAN_WARN,
        re.compile(r"\bwindow\.(?:top|parent|opener)\b|\b(?:top|parent|opener)\.location\b", re.IGNORECASE),
        "The app tries to reach the parent window. The sandbox blocks this; review intent.",
    ),
    (
        "network-api",
        SCAN_WARN,
        re.compile(r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b"),
        "The app uses a network API. The sandbox CSP limits connections to its own files.",
    ),
    (
        "credential-input",
        SCAN_WARN,
        re.compile(r"type\s*=\s*[\"']?password\b|autocomplete\s*=\s*[\"']?cc-", re.IGNORECASE),
        "The app shows a password or card input. Confirm this is expected for your bank.",
    ),
    (
        "external-resource",
        SCAN_WARN,
        re.compile(r"(?:src|href)\s*=\s*[\"']\s*https?://|url\(\s*[\"']?\s*https?://", re.IGNORECASE),
        "The app references an external address. The sandbox CSP blocks external loads.",
    ),
    (
        "embedded-frame",
        SCAN_WARN,
        re.compile(r"<(?:iframe|object|embed)\b", re.IGNORECASE),
        "The app embeds another frame or object.",
    ),
    (
        "obfuscated-payload",
        SCAN_WARN,
        re.compile(r"[A-Za-z0-9+/]{200,}={0,2}|(?:\\x[0-9a-fA-F]{2}){16,}"),
        "Large encoded or escaped block found. Review the app source before publishing.",
    ),
)


def scan_bundle(parsed: ParsedBundle) -> dict[str, Any]:
    """Run static pattern checks on bundle text files without executing any code.

    High-risk rules block the upload. Warnings are stored with the bundle so the
    second administrator can review them before publishing. This is a pattern
    scanner, not a full antivirus engine.
    """
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    scanned_files = 0
    blocking = 0
    warnings = 0
    for name, data in sorted(parsed.files.items()):
        extension = PurePosixPath(name.lower()).suffix
        if extension not in TEXT_EXTENSIONS:
            continue
        scanned_files += 1
        text = data.decode("utf-8", errors="ignore")
        for rule, severity, pattern, detail in _SCAN_RULES:
            if (rule, name) in seen or pattern.search(text) is None:
                continue
            seen.add((rule, name))
            if severity == SCAN_BLOCK:
                blocking += 1
            else:
                warnings += 1
            if len(findings) < MAX_FINDINGS:
                findings.append(
                    {"rule": rule, "severity": severity, "file": name, "detail": detail}
                )
    status = "blocked" if blocking else ("warnings" if warnings else "passed")
    return {
        "scanner": SCANNER_VERSION,
        "status": status,
        "scanned_files": scanned_files,
        "blocking_count": blocking,
        "warning_count": warnings,
        "finding_count": blocking + warnings,
        "findings": findings,
        "truncated": (blocking + warnings) > len(findings),
        "note": "Static pattern scan only. No app code is executed; this is not a full antivirus engine.",
    }


def bundle_root() -> Path:
    return Path(get_settings().app_bundle_dir)


def _app_dir(app_id: str) -> Path:
    _validate_app_id(app_id)
    return bundle_root() / app_id


def bundle_exists(app_id: str) -> bool:
    try:
        return _app_dir(app_id).is_dir()
    except BundleError:
        return False


def store_bundle(app_id: str, parsed: ParsedBundle) -> None:
    root = bundle_root()
    root.mkdir(parents=True, exist_ok=True)
    target = _app_dir(app_id)
    temp_dir = Path(tempfile.mkdtemp(prefix=f".{app_id}-", dir=root))
    try:
        base = temp_dir.resolve()
        for name, data in parsed.files.items():
            destination = (temp_dir.joinpath(*name.split("/"))).resolve()
            if not destination.is_relative_to(base):
                raise BundleError("Bundle contains an unsafe file path.")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
        if target.exists():
            shutil.rmtree(target)
        temp_dir.replace(target)
    except Exception:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def remove_bundle(app_id: str) -> None:
    try:
        target = _app_dir(app_id)
    except BundleError:
        return
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)


def read_bundle_file(app_id: str, relative_path: str) -> bytes | None:
    if not relative_path or "\\" in relative_path or "\x00" in relative_path:
        return None
    parts = relative_path.split("/")
    if any(part in ("", ".", "..") or part.startswith(".") for part in parts):
        return None
    try:
        root = _app_dir(app_id).resolve()
    except BundleError:
        return None
    candidate = root.joinpath(*parts).resolve()
    if not candidate.is_relative_to(root) or not candidate.is_file():
        return None
    try:
        return candidate.read_bytes()
    except OSError:
        return None


def build_release_zip(app: Any, organization: Any) -> bytes:
    """Create a bank-branded release ZIP with a manifest and all app files."""
    root = _app_dir(str(app.id)).resolve()
    if not root.is_dir():
        raise BundleError("App bundle files are missing.")
    manifest = {
        "organization_name": organization.name,
        "organization_slug": organization.slug,
        "app_name": app.name,
        "app_slug": app.slug,
        "bundle_sha256": app.bundle_sha256,
        "file_count": app.bundle_file_count,
        "packaged_by": "DEFAULT BANK",
        "note": (
            "Static web app bundle packaged by DEFAULT BANK. "
            "The platform serves uploaded bundles in a sandboxed frame with signed, "
            "short-lived launch links."
        ),
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            archive.write(path, relative)
        archive.writestr(MANIFEST_NAME, json.dumps(manifest, indent=2, sort_keys=True))
    return buffer.getvalue()


def guess_media_type(relative_path: str) -> str:
    suffix = PurePosixPath(relative_path.lower()).suffix
    if suffix in MEDIA_TYPES:
        return MEDIA_TYPES[suffix]
    guessed, _ = mimetypes.guess_type(relative_path)
    return guessed or "application/octet-stream"


def portal_app_csp(settings: Any, origin: str = "") -> str:
    ancestors = " ".join(settings.cors_origins) if settings.cors_origins else "'none'"
    own = f" {origin}" if origin else ""
    return (
        "sandbox allow-scripts allow-forms allow-popups allow-downloads; "
        f"default-src 'self'{own} data: blob:; "
        f"script-src 'self'{own} 'unsafe-inline'; "
        f"style-src 'self'{own} 'unsafe-inline'; "
        f"img-src 'self'{own} data: blob:; "
        f"font-src 'self'{own} data:; "
        f"media-src 'self'{own} data: blob:; "
        f"connect-src 'self'{own}; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; "
        f"frame-ancestors {ancestors}"
    )
