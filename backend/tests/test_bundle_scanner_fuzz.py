"""Property-based fuzz tests for the static app bundle parser and scanner."""
from __future__ import annotations

import hashlib
import io
import random
import struct
import time
import zipfile

import pytest

from app.services.org_app_bundles import (
    MAX_FINDINGS,
    MAX_FILES,
    SCANNER_VERSION,
    BundleError,
    ParsedBundle,
    bundle_exists,
    parse_bundle,
    scan_bundle,
)
from tests.helpers import auth_headers

SEED = 20261223


def _build_zip(entries: dict[str, bytes], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _assert_scan_invariants(summary: dict) -> None:
    assert summary["scanner"] == SCANNER_VERSION
    assert summary["status"] in ("passed", "warnings", "blocked")
    assert isinstance(summary["scanned_files"], int) and summary["scanned_files"] >= 0
    blocking = summary["blocking_count"]
    warnings = summary["warning_count"]
    total = summary["finding_count"]
    assert blocking >= 0 and warnings >= 0
    assert total == blocking + warnings
    findings = summary["findings"]
    assert isinstance(findings, list)
    assert len(findings) <= MAX_FINDINGS
    assert summary["truncated"] is (total > len(findings))
    if blocking:
        assert summary["status"] == "blocked"
    elif warnings:
        assert summary["status"] == "warnings"
    else:
        assert summary["status"] == "passed"
    for item in findings:
        assert set(item.keys()) == {"rule", "severity", "file", "detail"}
        assert item["severity"] in ("block", "warn")
        assert item["rule"] and item["file"] and item["detail"]


def test_parse_bundle_survives_random_bytes():
    rng = random.Random(SEED)
    for _ in range(300):
        length = rng.randint(0, 512)
        payload = rng.randbytes(length)
        if rng.random() < 0.35:
            payload = rng.choice([b"PK\x03\x04", b"PK\x05\x06", b"PK\x01\x02"]) + payload
        try:
            parsed = parse_bundle(payload, max_bytes=4096, max_uncompressed=16384)
        except BundleError:
            continue
        assert "index.html" in parsed.files
        assert parsed.file_count == len(parsed.files)
        _assert_scan_invariants(scan_bundle(parsed))


def test_parse_bundle_survives_mutated_valid_zips():
    rng = random.Random(SEED + 1)
    base = _build_zip(
        {
            "index.html": b"<!doctype html><h1>Bank</h1>",
            "app.js": b"console.log('ready');",
            "style.css": b"body{color:#fff}",
        }
    )
    for _ in range(150):
        data = bytearray(base)
        mode = rng.choice(("flip", "truncate", "splice", "header_lie"))
        if mode == "flip":
            for _ in range(rng.randint(1, 5)):
                pos = rng.randrange(len(data))
                data[pos] ^= rng.randint(1, 255)
        elif mode == "truncate":
            cut = rng.randint(0, len(data) - 1)
            data = data[:cut]
        elif mode == "splice":
            pos = rng.randrange(len(data))
            data[pos:pos] = rng.randbytes(rng.randint(1, 32))
        else:
            # Corrupt local header uncompressed size field (offset 22..26).
            if len(data) > 26:
                data[22:26] = struct.pack("<I", rng.choice([0, 1, 999999, 0xFFFFFFFF]))
        try:
            parsed = parse_bundle(bytes(data), max_bytes=8192, max_uncompressed=16384)
        except BundleError:
            continue
        assert "index.html" in parsed.files
        _assert_scan_invariants(scan_bundle(parsed))


def test_parse_bundle_rejects_unsupported_compression_and_bidi_names():
    try:
        bzip_zip = _build_zip({"index.html": b"<h1>hi</h1>"}, compression=zipfile.ZIP_BZIP2)
    except (RuntimeError, NotImplementedError):
        bzip_zip = None
    if bzip_zip is not None:
        with pytest.raises(BundleError):
            parse_bundle(bzip_zip)

    bidi_zip = _build_zip({"index.html": b"<h1>hi</h1>", "app\u202esj.txt": b"spoof"})
    with pytest.raises(BundleError):
        parse_bundle(bidi_zip)

    # More than MAX_FILES entries must raise BundleError cleanly.
    too_many = {f"f{i}.txt": b"x" for i in range(MAX_FILES + 5)}
    too_many["index.html"] = b"<h1>ok</h1>"
    with pytest.raises(BundleError):
        parse_bundle(_build_zip(too_many))


def test_parse_bundle_rejects_corrupt_deflate_stream():
    raw = bytearray(_build_zip({"index.html": b"<html><body>hello world</body></html>"}))
    # Flip a byte inside the compressed payload right after the local header.
    name_len = struct.unpack_from("<H", raw, 26)[0]
    extra_len = struct.unpack_from("<H", raw, 28)[0]
    payload_offset = 30 + name_len + extra_len
    if payload_offset < len(raw):
        raw[payload_offset] ^= 0xFF
    with pytest.raises(BundleError):
        parse_bundle(bytes(raw))


def test_scan_bundle_survives_obfuscated_and_malformed_inputs():
    rng = random.Random(SEED + 2)
    alphabet_chunks = [
        b"eval(",
        b"EVAL (",
        b"new\t\nFunction(",
        b"<FORM action='//evil.test'>",
        b"<form action=javascript:void(0)>",
        b"<!-- comment -->",
        b"\\x41\\x42\\x43\\x44",
        b"localStorage.getItem('x')",
        b"document.cookie",
        b"window.top.location",
        b"fetch('/api')",
        b"type=password",
        b"<iframe src='https://x.test'>",
        b"url(https://evil.test/a.png)",
        b"\xff\xfe\xfd\x80\x81",
        b"A" * 240,
        b"xmrig",
        b"eicar-standard-antivirus-test-file",
        "\u202e\u200b\u0007\n\r\t".encode("utf-8"),
        b"function(){/* " + b"x" * 64 + b" */}",
    ]
    for i in range(200):
        files: dict[str, bytes] = {}
        file_count = rng.randint(1, 6)
        for j in range(file_count):
            ext = rng.choice([".html", ".js", ".mjs", ".css", ".json", ".svg", ".xml", ".txt", ".png"])
            name = "index.html" if j == 0 else f"dir{j}/file_{j}{ext}"
            if ext == ".png":
                files[name] = rng.randbytes(rng.randint(0, 128))
            else:
                chunks = [rng.choice(alphabet_chunks) for _ in range(rng.randint(0, 12))]
                if rng.random() < 0.4:
                    chunks.append(rng.randbytes(rng.randint(1, 64)))
                files[name] = b" ".join(chunks)
        parsed = ParsedBundle(
            files=files,
            sha256=hashlib.sha256(str(i).encode()).hexdigest(),
            size_bytes=sum(len(v) for v in files.values()),
            file_count=len(files),
        )
        summary = scan_bundle(parsed)
        _assert_scan_invariants(summary)


def test_scan_bundle_truncates_excess_findings_safely():
    files = {"index.html": b"<form action='https://evil.example'></form>"}
    for idx in range(MAX_FINDINGS + 10):
        files[f"mod{idx}.js"] = b"eval('1'); localStorage.setItem('a','b'); fetch('/');"
    parsed = ParsedBundle(
        files=files,
        sha256="0" * 64,
        size_bytes=sum(len(v) for v in files.values()),
        file_count=len(files),
    )
    summary = scan_bundle(parsed)
    _assert_scan_invariants(summary)
    assert summary["truncated"] is True
    assert len(summary["findings"]) == MAX_FINDINGS


def test_scan_bundle_resists_redos_inputs():
    adversarial = {
        "index.html": b"<form " + b"data-a='1' " * 5000 + b"class='end'>",
        "huge_b64.js": b"A" * 50000 + b"!",
        "huge_hex.js": b"\\x41" * 5000 + b"z",
        "huge_src.html": b"<img src='" + b" " * 20000 + b"foo'>",
    }
    parsed = ParsedBundle(
        files=adversarial,
        sha256="1" * 64,
        size_bytes=sum(len(v) for v in adversarial.values()),
        file_count=len(adversarial),
    )
    start = time.monotonic()
    summary = scan_bundle(parsed)
    elapsed = time.monotonic() - start
    _assert_scan_invariants(summary)
    assert elapsed < 1.0, f"scan_bundle took too long on adversarial input: {elapsed:.2f}s"


def test_blocked_bundle_is_never_written_to_disk(client, admin_headers):
    applied = client.post(
        "/api/v1/auth/register-organization",
        json={
            "organization_name": "Fuzz Bank",
            "contact_email": "contact@fuzz.test",
            "admin_full_name": "Fuzz Admin",
            "admin_email": "admin@fuzz.test",
            "admin_password": "BankAdmin!12345",
        },
    )
    assert applied.status_code == 201, applied.text
    org_id = applied.json()["organization"]["id"]
    assert client.patch(
        f"/api/v1/organizations/{org_id}",
        headers=admin_headers,
        json={"status": "active"},
    ).status_code == 200
    org_admin = auth_headers(client, "admin@fuzz.test", "BankAdmin!12345")
    app_id = client.post("/api/v1/org/apps", headers=org_admin, json={"name": "Safe App"}).json()["id"]

    blocked = _build_zip({"index.html": b"<h1>hi</h1>", "app.js": b"eval('alert(1)')"})
    resp = client.post(
        f"/api/v1/org/apps/{app_id}/bundle",
        headers={**org_admin, "Content-Type": "application/zip"},
        content=blocked,
    )
    assert resp.status_code == 422
    assert bundle_exists(app_id) is False
