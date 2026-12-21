# DEFAULT BANK — Defensive Reverse Engineering

This project uses two safe, defensive reverse-engineering features:

1. **Offline artifact inspector** — reads suspicious messages, scripts and small files as data.
2. **Attack-pattern replay** — replays synthetic lab scenarios mapped to known attacker techniques.

Both features are fully defensive. They do not execute submitted content, open network
connections, scan hosts, deliver payloads or touch any real system.

## 1. Offline artifact inspector

**Endpoints**

- `POST /api/v1/inspector/analyze` — roles: admin, analyst.
- UI: **Detection modules → Artifact inspector**.

**Input**

- `content` (text message or script) or `content_base64` (small file), not both.
- Optional `filename`, `content_type` (`auto`, `message`, `script`, `file`) and `is_synthetic`.
- Default size limit: `INSPECTOR_MAX_BYTES=32768` bytes. The HTTP body cap (`MAX_REQUEST_BYTES`)
  also applies.

**What it does**

- Computes SHA-256, SHA-1 and MD5 hashes and detects common file signatures
  (Windows PE, ELF, Mach-O, ZIP/Office archive, OLE document, PDF, script, text).
- Extracts URLs, domains and IP addresses with regular expressions.
- Finds suspicious command patterns (for example encoded PowerShell, certutil download,
  shadow-copy deletion, download piped to a shell, credential-dumping tool names, sensitive
  file paths).
- Finds obfuscation and macro signals (long base64 blobs, escaped hex, character-code
  concatenation, auto-open macros, macro shell spawning).
- Finds credential-harvesting and social-engineering wording.
- Flags disguised double file extensions.

**What it stores**

- A security event with `source_module="intelligence"`, `category="artifact_analysis"`.
- Metadata contains only hashes, counts, indicators and extracted values. Raw submitted content is
  **not stored**.
- The `INTL-ART` rule scores high-risk indicator types; the event then flows through the normal
  risk engine, correlation and incident pipeline.
- Each analysis is audited as `inspector.analyzed`.

**Safety limits**

- Content is decoded as text, never executed and never written to disk.
- Unit tests block `socket.create_connection` and `socket.getaddrinfo` during analysis.
- Heuristic rules can miss new obfuscation and can flag legitimate automation scripts. Treat the
  result as a triage signal for an analyst, not as proof.

## 2. Attack-pattern replay

**Endpoints**

- `GET /api/v1/simulation/attack-patterns` — roles: any platform user.
- `POST /api/v1/simulation/attack-patterns/{pattern_id}/replay` — roles: admin, analyst.
- `POST /api/v1/simulation/attack-patterns/replay-all` — roles: admin, analyst.
- UI: **Operations → Administration → Attack-pattern replay**.

**How it works**

`simulation/attack_patterns.json` maps ten patterns to the existing synthetic scenarios:

| Pattern | Scenario | Example techniques | Expected rules |
|---------|----------|--------------------|----------------|
| AP-01 | `suspicious_login` | T1078, T1110 | ID-002, ID-003 |
| AP-02 | `unusual_device_registration` | T1556.006, T1098 | ID-004, ID-006 |
| AP-03 | `phishing_brand` | T1566.002, T1583.001 | PH-001 |
| AP-04 | `domain_impersonation` | T1583.001, T1566.002 | PH-002 |
| AP-05 | `transaction_drain` | T1657, T1078 | TX-003, TX-006 |
| AP-06 | `api_burst` | T1110, T1595 | AP-001, AP-002, AP-004 |
| AP-07 | `config_change` | T1562.001, T1565.001, T1195.002 | IN-001, IN-002, IN-003 |
| AP-08 | `endpoint_malware` | T1003, T1059.001, T1562.001 | EP-001, EP-003, EP-004 |
| AP-09 | `network_exfil` | T1041, T1071.004 | NW-001, NW-005 |
| AP-10 | `correlated_campaign` | T1566.002, T1110, T1657 | INTL-CORR, PH-001, TX-003 |

A replay runs the local synthetic scenario only. It compares the expected rule list with the
rules that actually fired and returns:

- `coverage` — percentage of expected rules that fired.
- `detected_rules`, `missed_rules`, `unexpected_rules` and `gaps`.
- the synthetic event summary, correlated events and incidents.

`replay-all` runs every pattern and returns an overall coverage value and a combined gap list.
Each replay is audited as `attack_pattern.replay` (or `attack_pattern.replay_all`).

**Using replay to strengthen defense**

1. Run **Replay all patterns**.
2. If a rule is listed as a gap, check whether the rule was disabled, its weight was changed, or
   the scenario or rule logic regressed.
3. Add a new pattern or scenario for a newly observed attack path, then tune detection until the
   replay reports full coverage again.
4. Keep all scenario events marked `is_synthetic=true`.

## 3. Tests

`backend/tests/test_inspector_replay.py` covers:

- indicator extraction, risk scoring and incident creation for a suspicious script;
- no network calls during analysis and no raw content stored in the event;
- benign text and a disguised executable file sent as base64;
- size, encoding and role checks;
- attack-pattern catalogue, single replay, replay-all, gaps, 404 and role checks;
- comparison logic for missed and unexpected rules.

The TOTP replay and production secret checks are also covered in that file.
