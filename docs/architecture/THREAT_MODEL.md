# DEFAULT BANK — Threat Model

Method: STRIDE-style analysis per trust boundary, with abuse cases specific to a defensive
banking security platform. This model describes the research demonstration; production
deployments need their own assessment with institutional context.

## 1. Assets

| Asset | Why it matters |
|-------|----------------|
| Analyst and administrator sessions/tokens | Full visibility and workflow control |
| Audit trail and its integrity | Evidence, accountability, regulatory need |
| Detection rules and weights | Tampering weakens detection |
| Incident evidence and response decisions | Integrity of investigations |
| Threat indicator records | False indicators cause false blocks; missing ones hide attacks |
| Configuration and code on disk | Baseline for integrity monitoring |
| Backup files and credentials | Recovery and confidentiality |
| Database credentials and `JWT_SECRET` | Full compromise if leaked |

## 2. Actors and trust boundaries

| Actor | Trust |
|-------|-------|
| Anonymous internet user | Untrusted |
| Authenticated viewer / auditor | Low privilege, read-only |
| Analyst | Medium privilege: ingest, triage, request actions |
| Administrator | High privilege: users, weights, approvals |
| Telemetry sender (trusted internal source) | Semi-trusted; events are validated, never executed |
| External attacker (phisher, fraudster, insider abuser) | Hostile |
| Third-party libraries | Supply-chain risk |

Trust boundaries: browser ↔ API; API ↔ database; API ↔ watched file system; API ↔ backup
directory; telemetry source ↔ ingestion API; human approver ↔ executed action.

## 3. Threats and mitigations

### 3.1 Spoofing

| Threat | Mitigation |
|--------|------------|
| Credential stuffing / brute force | Lockout after 5 failures for 15 minutes, auth rate limit (20/min per IP default), failed-login events and ID-001 burst detection |
| Stolen password without MFA | Optional TOTP MFA; admins can require enrolment operationally; scrypt hashing makes stolen password hashes expensive to crack |
| Forged or replayed token | HMAC-SHA256 signature, expiry, `jti` session lookup, per-user token version, revocation |
| Forged telemetry events | Authentication and role check on ingestion, strict schema validation, synthetic/real labelling; integrity of sources is an operational control |

### 3.2 Tampering

| Threat | Mitigation |
|--------|------------|
| Editing audit history to hide activity | SHA-256 hash chain; `/audit/verify` detects edits or reordering; export for off-system retention |
| Changing detection weights to blind the platform | Admin-only, audited (`risk.rule_updated`) |
| Modifying watched files | SHA-256 baseline comparison, IN-002 mismatch events |
| Path traversal through the integrity API | Resolve path and enforce `is_relative_to(watch_root)`; tested |
| Altering backups | Checksum recorded and re-checked during restore test |
| Publishing a malicious or tampered bank app | Static pattern scan blocks malware signatures, crypto-mining code, dynamic code execution and external/script form actions; every upload starts pending and a different organization administrator must approve it; sandbox CSP has no same-origin and no external connections; release manifest stores SHA-256 |

### 3.3 Repudiation

| Threat | Mitigation |
|--------|------------|
| Denying a response decision | Action request, approval/rejection, execution all audited with actor, role, IP and timestamp |
| Denying an admin change | User updates, role changes and rule updates audited; role changes also emit identity events |

### 3.4 Information disclosure

| Threat | Mitigation |
|--------|------------|
| Secrets in frontend bundle or logs | Secrets are environment-only; the frontend receives only the user profile. The session token is in an HttpOnly cookie that page scripts cannot read. |
| Database dump or backup leak | Password hashes use memory-hard scrypt; TOTP secrets are encrypted at rest with AES-256-GCM using a key derived from `JWT_SECRET`; database files and backups still need access controls and encrypted storage. |
| Real customer data exposure | Demo has no real customer/financial data; entities are synthetic IDs; report text is user-provided and kept in the metadata JSON |
| XSS stealing the session token | CSP on console HTML; React escapes output; the session token is in an HttpOnly, SameSite=Strict cookie (nothing in `localStorage`); unsafe cookie requests need a per-session `X-CSRF-Token` header. Residual risk: XSS can still act inside the open page. |
| Cross-site request forgery | Session cookie is SameSite=Strict; state-changing cookie requests require the per-session CSRF header; CORS allows only configured origins with credentials; API clients using `Authorization: Bearer` are not cookie-authenticated. |
| Over-broad queries / IDOR | Every non-public route requires a valid session; object lookups scope by user or role (own sessions vs admin) |
| Backup exposure | Backup directory configurable; file permissions are an operational control |

### 3.5 Denial of service

| Threat | Mitigation |
|--------|------------|
| Login or API flooding | Sliding-window rate limit; stricter auth limit; AP-002 flood detection after authentication |
| Oversized payloads | Pydantic length limits and 16 KiB metadata limit |
| Expensive integrity scans | Watch root limited; baseline paths validated; scans are admin/analyst-triggered |
| Database exhaustion via event ingestion | Requires analyst/admin role, so external untrusted users cannot ingest without credentials |

### 3.6 Elevation of privilege

| Threat | Mitigation |
|--------|------------|
| Viewer/auditor performing actions | Server-side RBAC on every write route; tested |
| Analyst self-approving an action | Four-eyes rule: requester cannot decide their own action; approval requires admin |
| Analyst escalating own role | User administration is admin-only; self role change blocked; token version bump invalidates old sessions |
| Removing the last admin | Update handler refuses to demote or disable the last active admin |
| Admin approving an action they requested | Explicitly blocked and tested |

## 4. Abuse of the platform itself

- **Retaliation or counter-attack**: not present. There is no scanning, exploitation, credential
  theft, phishing delivery, malware or attack feature in the codebase.
- **Phishing URL fetching / SSRF**: the analyzer uses `urllib.parse` only. Tests block socket
  creation to prove no network call occurs.
- **Real transactions**: `TransactionSimulationIn` only creates synthetic events with
  `simulated: true`; no payment interface exists.
- **Endpoint control**: endpoint telemetry is data-only; no remote command or surveillance
  capability exists.
- **Response execution**: action execution changes only the internal action record. The API
  returns an explicit "Simulation only" note.
- **False positives as a weapon**: rule weights and feedback are audited; false-positive rate is
  measured from analyst labels.

## 5. Out of scope

- SWIFT, core banking, card rails, payment switches, mobile banking apps and real customer data.
- Network-level protections (WAF, DDoS scrubbing, IDS/IPS) — assumed to be provided by the
  hosting environment.
- Endpoint agents and EDR — telemetry is assumed to be produced by authorised internal agents.
- Legal and regulatory certification (Bangladesh Bank, PCI DSS, ISO 27001) — requires an
  institutional programme.

## 6. Privacy

- Entities are synthetic identifiers; no real account or customer records are required.
- Phishing reports may contain message text; operators should avoid entering real personal data
  into demonstration environments.
- Audit logs store actor email, IP address and action details; retention is an institutional
  policy decision.
