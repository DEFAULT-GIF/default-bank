# DEFAULT BANK — API Reference

Base URL: `http://127.0.0.1:8000/api/v1`
Interactive docs: `/api/docs` (OpenAPI at `/api/openapi.json`)
Health: `GET /health` and `GET /api/v1/health` (no authentication)

All endpoints except `/health`, `/auth/login` and registration need a session.

The browser console authenticates with an HttpOnly, SameSite=Strict cookie (`db_session`) set
by `/auth/login`. State-changing cookie requests must also send `X-CSRF-Token` with the value
of the readable `db_csrf` cookie. API clients can instead send
`Authorization: Bearer <access_token>`; Bearer requests do not need a CSRF header. CORS allows
only `CORS_ORIGINS` and sends credentials.

Platform roles: **A** = admin, **N** = analyst, **U** = auditor, **V** = viewer.
Organization portal roles: **OA** = org_admin, **ON** = org_analyst, **OV** = org_viewer.
Organization accounts can only use `/api/v1/org/*` and `/auth/*`; all platform routes return `403`.
Platform accounts cannot use `/api/v1/org/*`.
Write access is always checked on the server.

## Authentication

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| POST | `/auth/login` | public | Email, password, optional `totp_code`. Creates a session, sets HttpOnly `db_session` and readable `db_csrf` cookies (SameSite=Strict, Secure in production), and returns a bearer token for API clients. Passwords use scrypt; legacy PBKDF2 hashes upgrade at login. Locks after 5 failures. Inactive accounts get `403`. TOTP codes are single-use: a code already used for a login returns `401`. |
| POST | `/auth/register` | public | Self-sign-up (`email`, `full_name`, `password`). Creates an **inactive viewer** account; a platform admin must activate it. Returns `201` with `status: pending_approval`. Rate limit: `REGISTER_RATE_LIMIT_PER_MINUTE` per IP (default 5/min). |
| POST | `/auth/register-organization` | public | Bank/office application (`organization_name`, `contact_email`, `admin_full_name`, `admin_email`, `admin_password`, optional `notes`). Creates a pending organization and an inactive `org_admin` user. Returns `201`. Same registration rate limit. |
| POST | `/auth/logout` | any | Revokes the current session and clears the session and CSRF cookies. |
| GET | `/auth/me` | any | Current user profile. |
| GET | `/auth/sessions` | any | Own recent sessions. |
| DELETE | `/auth/sessions/{id}` | any (own) | Revoke an own session. |
| POST | `/auth/mfa/setup` | any | Start TOTP enrolment; returns secret and otpauth URI once. The database stores only the AES-256-GCM encrypted secret. |
| POST | `/auth/mfa/enable` | any | Enable MFA with a valid 6-digit code. |
| POST | `/auth/mfa/disable` | any | Disable MFA (requires password). Emits a high-severity identity event. Returns `403` when the role requires MFA. |

Login response includes `mfa_required` and `mfa_enrollment_required`. When the user's role is
listed in `MFA_REQUIRED_ROLES` (default `admin,analyst` when `DB_ENV=production`) and MFA is not
yet enabled, the returned token is a restricted enrolment session: it can call `/auth/me`,
`/auth/mfa/setup`, `/auth/mfa/enable` and `/auth/logout` only, and other routes return `403`.
`/auth/mfa/enable` then returns a new full-scope `access_token`, updates the session cookies
for browser sessions, and revokes the restricted session. `GET /auth/me` includes
`mfa_enrollment_required`.

Cookie-session requests to `POST`, `PATCH`, `DELETE` and `PUT` without the correct
`X-CSRF-Token` header return `403` with `CSRF check failed.`

Example:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@defaultbank.local","password":"ChangeMe!DefaultBank1"}'
```

## Users (admin)

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/users` | A | List users. |
| POST | `/users` | A | Create user (`email`, `full_name`, `password`, `role`). |
| PATCH | `/users/{id}` | A | Change role, active flag or name. Role changes emit a `privilege_change` event; sessions invalidated. Use this to activate self-registered accounts. |

## Organizations (platform admin)

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/organizations` | A | List organizations; optional `status` filter (`pending`, `active`, `suspended`, `rejected`). |
| GET | `/organizations/{id}` | A | Organization details plus its users. |
| PATCH | `/organizations/{id}` | A | Set `status` and/or `notes`. `active` activates waiting organization administrators and records `approved_by`/`approved_at`. `suspended` or `rejected` disables all organization users and revokes their sessions. Audited as `organization.updated`. |

## Organization portal

All routes require an active organization and full session scope. Every query is limited to the
caller's `organization_id`; other organizations' records return `404` or are not listed.

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/org/me` | OA, ON, OV | Organization profile, own counts, latest events and incidents. |
| GET | `/org/events` | OA, ON, OV | Own events; filters `module`, `min_risk`, `page`, `page_size`. |
| POST | `/org/events/ingest` | OA, ON | Ingest an event through the same pipeline, tagged with the caller's organization. Audited as `org.event.ingested`. |
| GET | `/org/incidents` | OA, ON, OV | Own incidents; filters `status`, `severity`, pagination. |
| GET | `/org/incidents/{id}` | OA, ON, OV | Own incident with actions and own evidence events; other organizations get `404`. |
| GET | `/org/users` | OA | Own organization users. |
| POST | `/org/users` | OA | Create staff account in the same organization (`role`: `org_admin`, `org_analyst`, `org_viewer`). Audited as `org.user.created`. |
| PATCH | `/org/users/{id}` | OA | Change role, active flag or name inside the same organization. Cannot change own role or disable self; at least one active `org_admin` is required. Audited as `org.user.updated`. |
| GET | `/org/apps` | OA, ON, OV | Own organization apps. `org_admin` sees all apps and bundle review fields (`is_demo`, `bundle_status`, scan summary); other roles see only launchable apps (active apps with an approved bundle, or active link-only apps). |
| GET | `/org/demo-apps` | OA | List the built-in demo apps: `mobile-banking`, `transfer-desk`, `spending-insights`. Each is static, fake data only, and marked no real money. |
| POST | `/org/demo-apps/{demo_id}/import` | OA | Create an organization app from a built-in demo app. Builds the ZIP in memory and runs the same validation, security scan, storage and audit as `POST /org/apps/{id}/bundle`. Result has `is_demo: true` and `bundle_status: pending`, so a different `org_admin` must approve it before launch or download. Returns `201`; unknown id `404`; duplicate name or 20-app limit `409`. |
| POST | `/org/apps` | OA | Add an app (`name`, `embed_url`, optional `description`, `is_active`). `embed_url` must be a public HTTPS URL without credentials and on the standard port. Local/private hosts, IP addresses, other schemes and links back to this platform are rejected (`422`). Limit 20 apps per organization (`409`). Audited as `org.app.created`. |
| PATCH | `/org/apps/{id}` | OA | Change name, `embed_url`, description or active flag of an own organization app. Other organizations get `404`. Audited as `org.app.updated`. |
| DELETE | `/org/apps/{id}` | OA | Remove an own organization app and its stored bundle files. Other organizations get `404`. Returns `204`. Audited as `org.app.deleted`. |
| POST | `/org/apps/{id}/bundle` | OA | Upload the whole static app as raw ZIP body (`Content-Type: application/zip`, `Content-Length` required; chunked bodies get `411`). Max `APP_BUNDLE_MAX_BYTES` (default 5 MiB), max `APP_BUNDLE_MAX_UNCOMPRESSED_BYTES` (default 20 MiB), max 300 files. Requires `index.html` at the top level. Only static web files are accepted; server code, hidden files, symlinks, encrypted entries, duplicate names and unsafe paths are rejected (`422`). The bundle is then scanned without execution: malware signatures, crypto-mining names, `eval`/`new Function`, and external or script form actions are rejected (`422`); browser storage, frame escape attempts, network APIs, credential inputs, external resources, embedded frames and obfuscated payloads are stored as review warnings. Files are stored on disk, never executed. Every new or replacement bundle starts with `bundle_status: pending`. Audited as `org.app.bundle_uploaded`. |
| POST | `/org/apps/{id}/bundle/approve` | OA | Publish a pending bundle. The approver must be a different organization admin from `bundle_uploaded_by` (`403` otherwise). Sets `bundle_status: approved`, records approver and time. Audited as `org.app.bundle_approved`. |
| POST | `/org/apps/{id}/bundle/reject` | OA | Reject a pending bundle with an optional `{"note": "..."}`. Must be a different organization admin from the uploader. Sets `bundle_status: rejected`. Audited as `org.app.bundle_rejected`. |
| DELETE | `/org/apps/{id}/bundle` | OA | Remove the uploaded bundle, its files and review metadata. Audited as `org.app.bundle_deleted`. |
| POST | `/org/apps/{id}/launch` | OA, ON, OV | Return a launch target. For an uploaded bundle: `{"mode": "bundle", "url": "/api/v1/portal-apps/<signed-token>/", "expires_in_seconds": 600}`. A pending or rejected bundle returns `409`. For an external link: `{"mode": "link", "url": "https://..."}`. Disabled apps or apps with no link/bundle return `409`. |
| GET | `/org/apps/{id}/download` | OA, ON | Download a bank-branded ZIP of the approved bundle (`<organization-slug>-<app-slug>.zip`) with a `defaultbank-release.json` manifest and SHA-256. Returns `404` when no bundle exists and `409` while the bundle is pending, rejected or otherwise not approved. Audited as `org.app.downloaded`. |

Organization apps are shown in the portal inside an iframe with `sandbox="allow-scripts allow-forms allow-popups allow-downloads"` (no `allow-same-origin`), `referrerpolicy="no-referrer"` and no platform permissions. Uploaded bundles are served under `/api/v1/portal-apps/{signed-token}/{path}` only while the app, organization and bundle approval are active (`bundle_status: approved`). Build bundles with relative asset paths (for example Vite `base: './'`) so assets stay under the signed token path. The token expires after `PORTAL_APP_TOKEN_MINUTES` (default 10); relaunch to get a new link. Those responses carry a sandboxing CSP without `allow-same-origin`, `frame-ancestors` restricted to `CORS_ORIGINS`, and no server execution. The backend never requests external app URLs.

## Events

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| POST | `/events/ingest` | A, N | Validate, normalise, store, detect, assess, correlate and open incidents. |
| GET | `/events` | any | Filters: `module`, `category`, `severity`, `status`, `entity_id`, `synthetic`, `min_risk`, `q`, `start`, `end`, `page`, `page_size`. |
| GET | `/events/{id}` | any | Event + latest assessment + linked incidents. |
| PATCH | `/events/{id}/status` | A, N | Set investigation status. |
| GET | `/modules/{module}/summary` | any | Aggregated module summary and 24h timeline. |

Event payload example:

```json
{
  "source_module": "identity",
  "category": "login_failure",
  "severity": "low",
  "entity_id": "user:acct-1001",
  "title": "Failed login",
  "metadata": {"reason": "bad_password", "ip": "198.51.100.10"},
  "is_synthetic": true
}
```

## Dashboard

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/dashboard/overview` | any | Counts, severity/module distributions, risk levels, 24h timeline, top entities, latest events/incidents, feedback summary. |

## Phishing

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| POST | `/phishing/analyze-url` | A, N | Offline URL analysis; creates a `url_analysis` event. Never fetches. |
| POST | `/phishing/reports` | A, N | Message report; creates a `message_report` event. |

## Offline artifact inspector

Defensive, offline analysis of suspicious text, messages, scripts and small files. Content is
never executed and no network connection is made. Raw content is not stored; only hashes,
indicators and extracted values are saved. See `docs/security/DEFENSIVE_REVERSE_ENGINEERING.md`.

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| POST | `/inspector/analyze` | A, N | Body: `content` or `content_base64` (not both), optional `filename`, `content_type` (`auto`, `message`, `script`, `file`) and `is_synthetic` (default `true`). Size limit `INSPECTOR_MAX_BYTES` (default 32768). Creates an `intelligence` / `artifact_analysis` event scored by rule `INTL-ART`; audited as `inspector.analyzed`. |

## Identity

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/identity/devices` | any | List devices (optional `entity_id`). |
| POST | `/identity/devices` | A, N | Register/update a device; emits `device_registration`. |
| GET | `/identity/sessions` | A | All recent sessions. |
| POST | `/identity/sessions/{id}/revoke` | A | Revoke any session. |

## Transactions

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| POST | `/transactions/simulate` | A, N | Synthetic transaction only; never moves funds. |

## Integrity

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/integrity/status` | any | Baselines, open findings, dependency report. |
| POST | `/integrity/baselines` | A | Build/refresh baseline for `paths` (inside watch root). |
| POST | `/integrity/check` | A, N | Compare watched files with baselines; emits `file_change` events. |
| GET | `/integrity/dependency-report` | any | Last local audit report or `available: false`. |

## Intelligence

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/intelligence/indicators` | any | Filters `indicator_type`, `status`, `q`, pagination. |
| POST | `/intelligence/indicators` | A, N | Add threat indicator (duplicates return 409). |
| DELETE | `/intelligence/indicators/{id}` | A, N | Retire indicator. |
| GET | `/intelligence/entities/{entity_id}/timeline` | any | All events for one entity across modules. |

## Risk

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/risk/overview` | any | Distribution, metrics, top rules, recent assessments. |
| GET | `/risk/assessments` | any | Filters `level`, `false_positive`, pagination. |
| POST | `/risk/assessments/{id}/feedback` | A, N | Record true/false positive label and note. |
| GET | `/risk/rules` | any | Rule catalogue with weight and enabled flag. |
| PATCH | `/risk/rules/{rule_id}` | A | Change weight (0–3) or enabled flag. Audited. |
| GET | `/risk/metrics` | any | Analyst-labeled metrics. |

## Incidents (response)

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/incidents` | any | Filters `status`, `severity`, `q`, pagination. |
| POST | `/incidents` | A, N | Create manual incident. |
| GET | `/incidents/{id}` | any | Incident with actions and evidence events. |
| PATCH | `/incidents/{id}` | A, N | Status, severity, assignee (must be an active user email), description. |
| POST | `/incidents/{id}/actions` | A, N | Request a response action (pending approval). |
| POST | `/incidents/{id}/actions/{action_id}/decision` | A | Approve or reject. Requester cannot decide own request. |
| POST | `/incidents/{id}/actions/{action_id}/execute` | A | Execute an approved action (simulated; audited). |

## Audit

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/audit` | A, U | Filters `actor`, `action`, `q`, `start`, `end`, pagination. |
| GET | `/audit/verify` | A, U | Verify the hash chain. Returns `valid`, `entries`, `broken_at`, head hash. |
| GET | `/audit/export?format=csv\|json` | A, U | Export up to 10,000 entries. The export itself is audited. |

## Export (SIEM)

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/export/events` | A, U | Export stored events as `jsonl` (default) or `cef`. Query: `format`, `limit` (1–1000, default 100), `module`, `min_risk`, `forward`. Every export is audited as `export.events`. `forward=true` sends CEF lines over UDP syslog only when `SYSLOG_HOST` is set; otherwise returns `409`. See `docs/operations/EXPORT.md`. |

## Recovery

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/recovery/status` | any | Backup health, last backup, last restore test, DR tests, health. |
| GET | `/recovery/health` | any | Live system health. |
| GET | `/recovery/backups` | any | Backup records. |
| POST | `/recovery/backups` | A | Run backup (SQLite dev database; reports failure honestly otherwise). |
| POST | `/recovery/backups/{id}/restore-test` | A | Verify checksum and SQLite integrity; creates a recovery event. |
| GET | `/recovery/dr-tests` | any | DR test records. |
| POST | `/recovery/dr-tests` | A | Record a DR test. |

## Admin security controls

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/admin/security/access-review` | A | Account review: roles, active state, MFA, live session count and risk flags (`privileged_without_mfa`, `disabled_privileged`, `session_on_disabled_account`, `privileged_never_signed_in`) with summary counts. |
| POST | `/admin/security/emergency/revoke-sessions` | A | Kill switch. Body `{ "reason": "...", "organization_id": null }`. Bumps `token_version` and revokes sessions for all users, or only users of one active/pending organization when `organization_id` is given (`404` if not found). All old tokens stop working. Audited as `security.emergency.revoke_all`. |
| GET/POST | `/_canary/admin/export-keys`, `/_canary/db-dump` | none | Decoy paths. Always `404`; writes `security.honeytoken.tripped` to the audit log. No data exists here. |

Auth notes: a successful login from a new IP and browser pair returns `new_device: true`, writes `auth.login_new_device` and ingests a high-severity identity event. Emails listed in `HONEYTOKEN_EMAILS` always get the generic `401` and write `security.honeytoken.tripped` (`details.kind = "login"`).

## Simulation

| Method | Path | Roles | Description |
|--------|------|-------|-------------|
| GET | `/simulation/scenarios` | any | Scenario catalogue with event counts. |
| POST | `/simulation/run` | A, N | Run a scenario; returns ingested events, detections, correlation and incidents. |
| GET | `/simulation/attack-patterns` | any | List defensive attack patterns mapped to scenarios, techniques and expected rules. |
| POST | `/simulation/attack-patterns/{pattern_id}/replay` | A, N | Replay one synthetic scenario locally and compare expected with detected rules. Optional body `{ "entity_id": "..." }`. Returns coverage, detected/missed/unexpected rules and gaps. Audited as `attack_pattern.replay`. |
| POST | `/simulation/attack-patterns/replay-all` | A, N | Replay all patterns and return overall coverage, gaps and per-pattern results. Audited as `attack_pattern.replay_all`. |

## Error responses and rate limits

- `400` bad request (for example syslog forwarding with a non-CEF format)
- `411` chunked (`Transfer-Encoding`) request body is rejected
- `413` request body is larger than `MAX_REQUEST_BYTES` (default 65536 bytes)
- `401` invalid credentials / expired or revoked token
- `403` role not allowed / four-eyes violation
- `404` not found
- `409` state conflict (duplicate indicator, action already decided)
- `422` validation error
- `423` account temporarily locked
- `429` rate limit exceeded (with `Retry-After`; default 20/min auth, 5/min registration, 240/min API per IP; set `RATE_LIMIT_STORE=database` to share counters across instances)

## Security notes

- Tokens are stateless-signed but checked against the `sessions` table on each request.
- Request bodies are validated before any handler runs.
- With `DB_ENV=production`, the app refuses to start if `JWT_SECRET` is under 32 characters or is a default/test value, if `SEED_ADMIN_PASSWORD` is the default, if `DATABASE_URL` is not PostgreSQL, if `MFA_REQUIRED_ROLES` lacks `admin` or `org_admin`, or if `APPS_PUBLIC_ORIGIN` is not HTTPS.
- Uploaded app launch links use `APPS_PUBLIC_ORIGIN` when set (separate cookieless app host), otherwise the API origin.
- TOTP codes are single-use per user (replay counter checked at login).
- Never put real customer data, credentials or card numbers in this demonstration environment.
