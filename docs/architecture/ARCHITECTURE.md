# DEFAULT BANK — Architecture

## 1. Goals and constraints

DEFAULT BANK is a defensive banking cybersecurity platform. The architecture is driven by:

- **Security by design and defence in depth**: every request passes validation, authentication,
  authorisation, rate limiting and audit.
- **Explainable detection**: no black-box scoring. Each rule returns named factors with weights
  and confidences; the risk engine keeps the full list on the event and assessment.
- **AI optional / not required**: the essential detection engine is deterministic and fully
  offline. No AI model, paid API or external service is used.
- **Privacy first**: no real account numbers, card numbers, PINs, OTPs or customer data.
  Entities are synthetic IDs. Phishing analysis parses strings only and never fetches URLs.
- **Human-supervised consequential actions**: response actions need explicit approval by a
  different administrator and are simulated.
- **Honest reporting**: synthetic events are always flagged; unsupported features (for example
  PostgreSQL automatic backup) report that they are unsupported rather than faking success.

## 2. Technology stack

| Layer | Choice |
|-------|--------|
| Language | Python 3.12 |
| API | FastAPI, Pydantic v2 |
| Persistence | SQLAlchemy 2.x, SQLite (local development), PostgreSQL (production-oriented through `DATABASE_URL`) |
| Migrations | Alembic |
| Auth | Stdlib scrypt password hashing (PBKDF2 legacy upgrade), AES-256-GCM encrypted MFA secrets, HMAC-SHA256 JWT, RFC 6238 TOTP, HttpOnly cookie sessions with CSRF token |
| Frontend | React 19 + TypeScript + Vite 8, React Router |
| Testing | Pytest, FastAPI TestClient (httpx) |
| Containers | Docker Compose (PostgreSQL, backend, nginx-served frontend) |

## 3. Runtime components

```
+----------------------------- Browser ------------------------------+
|  React + TypeScript Security Operations Console (15 sections)     |
|  Ring: HttpOnly session cookie + X-CSRF-Token (API: Bearer); UI   |
+-------------------------------+-----------------------------------+
                                | HTTPS (TLS terminates at proxy)
+-------------------------------v-----------------------------------+
|                        FastAPI application                         |
|  middlewares: CORS -> security headers -> rate limit              |
|  deps: cookie/Bearer -> session+CSRF check -> RBAC require_roles()|
|                                                                    |
|  Routes  /api/v1/auth /users /events /dashboard /phishing         |
|          /identity /transactions /integrity /intelligence /risk   |
|          /incidents /audit /recovery /simulation /modules/:m      |
|                                                                    |
|  Services                                                          |
|   events.pipeline.ingest_event                                    |
|     -> detection.engine.evaluate_rules (36 deterministic rules)   |
|     -> modules.risk.service.assess_event                          |
|     -> modules.intelligence.service.build_correlation_event       |
|     -> modules.response.service.handle_event_incident             |
|   modules.audit.service (hash chain)                               |
|   modules.integrity.service (file hashing)                         |
|   modules.recovery.service (SQLite backup/restore test/health)     |
|   modules.phishing.service (offline URL/message analysis)          |
|   services.simulation (scenario loader/runner)                     |
+-------------------------------+-----------------------------------+
                                | SQLAlchemy
+-------------------------------v-----------------------------------+
|  SQLite file (development)  |  PostgreSQL (docker compose)        |
+--------------------------------------------------------------------+
```

## 4. Module dependency rules

- `core` depends on nothing internal except configuration.
- `models` depends on `core`.
- `detection` depends on `models`, `core`, and the pure phishing analyzer.
- `modules.risk` depends on `detection` and `models`.
- `modules.intelligence` depends on `models`, `detection.base`, `models`.
- `modules.response` depends on `models` and `core`.
- `events.pipeline` orchestrates detection, risk, intelligence and response. It is the only
  place that calls all four in order.
- Module services (identity, transaction, integrity, recovery) call `events.pipeline` to emit
  events; the pipeline never imports those services (no cycle).
- Route modules depend on `api.deps`, `api.serializers`, services and schemas.

There is no duplicated rule logic: URL and message analysis exist once in
`app/modules/phishing/service.py`; the PH-* rules call that analyzer.

## 5. Central event architecture

### 5.1 Event schema (`SecurityEvent`)

| Field | Meaning |
|-------|---------|
| `id` | Unique event ID (UUID string, caller may supply a stable ID) |
| `timestamp` | Event time (naive UTC internally, serialized with `Z`) |
| `received_at` | Server receive time |
| `source_module` | One of the 12 registered modules |
| `category` | Module-specific slug, validated against `EVENT_CATEGORIES` |
| `severity` | `low`, `medium`, `high`, `critical` (may be raised by detection) |
| `entity_id` | Synthetic subject (account, user, device, host, IP bucket) |
| `title`, `description` | Human summary |
| `metadata` | Structured JSON, size limited (16 KiB default) |
| `rule_id` | Highest scoring rule ID after assessment |
| `risk_score`, `confidence` | From the risk engine |
| `investigation_status` | `new`, `triaging`, `investigating`, `escalated`, `closed` |
| `is_synthetic` | True for simulation/demo data, False for real platform activity |
| `detection_factors` | Full explanation list copied from the risk assessment |
| `created_by` | Actor (user email or service name) |

### 5.2 Pipeline stages

1. **Validation**: `EventIn` Pydantic schema checks module, category, severity, entity charset,
   lengths and metadata size. Unknown combinations return HTTP 422.
2. **Normalisation**: timestamps converted to naive UTC, defaults applied.
3. **Storage**: event row inserted and flushed before detection.
4. **Detection**: rules for the event's module and category run against read-only database
   context (recent events for the same entity, active threat indicators).
5. **Risk**: hits are multiplied by stored weights (disabled rules ignored), combined with a
   probabilistic OR, and saved as a `RiskAssessment` with all factors.
6. **Incident**: events at or above the threshold (default 70) open an incident or join an open
   incident for the same entity from the last 30 minutes. Evidence and recommendations are
   attached.
7. **Correlation**: for non-intelligence events, events for the same entity in the last
   `CORRELATION_WINDOW_MINUTES` (default 15) are counted. If there are at least
   `CORRELATION_MIN_EVENTS` (default 3) across at least two modules and no correlation event
   exists for that window, a `correlation` event is created and scored with `INTL-CORR` (80).
8. **Commit**: single transaction; any error rolls back.

## 6. Detection rules and risk formula

- Rules live in `app/detection/rules.py`, registered in the `RULES` list with metadata used
  for weight seeding and the API.
- A rule returns at most one `RuleHit(rule_id, title, description, score, confidence, factors)`
  or `None`.
- Time-window rules use the event timestamp as the reference point so historical replay and
  scenario tests behave deterministically.
- Score combination: `100 * (1 - Π(1 - min(100, base_score * weight) / 100))`.
- Confidence: score-weighted average of hit confidences.
- Levels: low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.
- Rule weights and enabled flags are stored in `rule_weights` and editable by admins; every
  change is audited.

## 7. Data model

| Table | Purpose |
|-------|---------|
| `users` | Account, role, scrypt password hash, encrypted MFA secret, lockout state, token version |
| `sessions` | JWT session records (`jti`), expiry, revocation |
| `security_events` | Normalised events |
| `risk_assessments` | Score, level, confidence, factors, analyst feedback |
| `rule_weights` | Configurable rule weight and enabled flag |
| `incidents` | Incident workflow, evidence, recommendations |
| `incident_actions` | Action requests with approval/execution state |
| `threat_indicators` | Threat intelligence records |
| `audit_logs` | Hash-chained audit trail |
| `integrity_baselines` | SHA-256 baseline per watched file |
| `devices` | Registered devices |
| `backup_records` | Backup metadata, checksums, restore results |
| `dr_test_records` | Disaster-recovery test records |

Alembic revision `e8cd85ea5813` creates this schema.

## 8. Security architecture

- **Authentication**: login checks lockout, password hash, optional TOTP, then issues a signed
  access token bound to a session row (`jti`). Each request verifies signature, expiry,
  account state, token version, and that the session is not revoked or expired.
- **Authorisation**: `require_admin`, `require_analyst`, `require_auditor`, `require_any`
  dependencies. Default deny on write routes.
- **Audit**: every security-relevant route appends an entry. The entry hash covers timestamp,
  actor, role, action, resource, details, IP and previous hash.
- **Secrets**: environment only (`JWT_SECRET`, `SEED_ADMIN_PASSWORD`, DB credentials).
- **Transport**: CORS allow-list; TLS expected at the reverse proxy; HSTS when
  `DB_ENV=production`.

## 9. Failure modes and trade-offs

- Detection is deterministic and explainable, which limits zero-day coverage compared with
  behavioural ML. This is a deliberate choice for a banking research platform.
- Windowing on event timestamps enables replay but trusts the sender's clock; production
  ingestion should window on `received_at`.
- In-memory rate limiting and single-process audit chaining are suitable for the demonstration
  scale; distributed deployments need shared state and a transactional audit sink.
- SQLite is the zero-dependency default; PostgreSQL is the target for concurrent use.
