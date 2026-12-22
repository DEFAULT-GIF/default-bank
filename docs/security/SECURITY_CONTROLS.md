# DEFAULT BANK — Security Controls

This table maps platform controls to where they are implemented and how they are verified.

| Control | Implementation | Verification |
|---------|----------------|--------------|
| Password hashing with salt and high cost | `app/core/security.py` `hash_password` uses memory-hard scrypt (N=32768, r=8, p=1, 16-byte salt). Legacy PBKDF2-SHA256 hashes still verify and are upgraded to scrypt on the next successful login (`password_needs_rehash`) | `test_auth.py` login tests, `test_scrypt_hashing_and_legacy_upgrade` |
| Password policy (12+, upper, lower, digit) | `password_policy_errors` + user creation route | `test_password_policy_and_unique_email` |
| Account lockout | `User.failed_attempts`, `locked_until`, `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES` | `test_lockout_after_repeated_failures` |
| MFA (TOTP, RFC 6238) | `generate_totp_secret`, `totp_code`, `verify_totp_counter`, `/auth/mfa/*`; `User.totp_last_counter` blocks replay of an already-used code. TOTP secrets are encrypted at rest with AES-256-GCM (`encrypt_totp_secret`, key derived from `JWT_SECRET` via HKDF); legacy plaintext secrets upgrade at login | `test_mfa_lifecycle`, `test_totp_code_cannot_be_replayed`, `test_totp_secret_is_encrypted_at_rest_and_legacy_secret_upgrades` |
| Mandatory MFA policy for privileged roles | `MFA_REQUIRED_ROLES`; restricted `mfa_setup` token scope; `require_roles` rejects restricted sessions; MFA disable blocked for required roles | `test_mfa_required_policy_for_privileged_roles` |
| Safe self-sign-up | `/auth/register` creates an inactive viewer; platform admin activation required; password policy; audited as `auth.register` | `test_self_signup_requires_admin_approval` |
| Organization tenant isolation | `organization_id` on users, events and incidents; org accounts blocked from platform routes (`require_roles`); portal queries scoped (`require_org_roles`, `/org/*`); cross-org IDs return `404` | `test_organization_apply_approval_and_tenant_isolation` |
| Organization lifecycle control | Platform admin approval/suspension/rejection; approved org admins activated; suspended org users deactivated and `token_version` bumped; audited | Same organization test |
| Bank apps in the organization portal | `OrganizationApp` scoped by `organization_id`; add/change/remove by `org_admin` only; HTTPS-only public hosts, no credentials, no IP address, standard port, no local/internal host, no link to this platform; max 20 per organization; audited as `org.app.*`; no server-side fetch | `test_org_apps_crud_roles_isolation_and_audit`, `test_org_app_url_and_input_validation`, `test_org_app_limit` |
| Whole static app bundles loaded into the platform | `POST /org/apps/{id}/bundle` stores a ZIP only after `app/services/org_app_bundles.py` checks raw size, expanded size, file count, allowed static extensions, `index.html`, duplicates, hidden files, symlinks, encrypted entries, NUL/control characters and path traversal. Server code is rejected. Files are written to a per-app directory with a resolve/`is_relative_to` check and are never executed. Upload, replace, delete and app delete remove old files. Audited as `org.app.bundle_uploaded` / `org.app.bundle_deleted` | `test_app_bundle_upload_launch_download_and_audit`, `test_app_bundle_rejects_unsafe_archives`, `test_bundle_upload_limits` |
| Signed launch links for hosted apps | `create_portal_app_token` / `verify_portal_app_token`: HS256 over the platform secret, `scope=portal_app`, app ID, expiry (default 10 minutes via `PORTAL_APP_TOKEN_MINUTES`). Static route checks token, active app, active organization, stored bundle and `bundle_status == "approved"`; missing/invalid/tampered tokens get `404`. Relative assets keep the token prefix | Same bundle tests; invalid and tampered token tests |
| Hosted app delivery sandbox | `/portal-apps/*` responses get CSP `sandbox allow-scripts allow-forms allow-popups allow-downloads` (no `allow-same-origin`), `default-src 'self' data: blob:`, no external connect, `object-src 'none'`, `frame-ancestors` limited to `CORS_ORIGINS`; no `X-Frame-Options: DENY` on this route. Client-side routes fall back to `index.html`; missing assets stay `404` | Bundle test checks CSP, headers, fallback and 404 |
| Bank-branded release download | `GET /org/apps/{id}/download` (OA/ON only) returns a ZIP named `<organization-slug>-<app-slug>.zip` with a `defaultbank-release.json` manifest (organization, app, bundle SHA-256, file count, `packaged_by`) and all files. Only an approved bundle can be downloaded (`409` while pending/rejected). Cross-organization access is `404`; audited as `org.app.downloaded` | Same bundle test |
| Static bundle malware and unsafe-code scan | `scan_bundle` in `app/services/org_app_bundles.py` reads text files without executing them. Blocks (`422`) malware signatures (EICAR), crypto-mining names, `eval`/`new Function`, and external or `javascript:` form actions. Stores review warnings for browser storage, frame-escape attempts, network APIs, credential inputs, external resources, embedded frames and obfuscated payloads. Findings limited to rule/file names, never raw code | `test_security_scan_blocks_malware_and_unsafe_code` |
| Two-person bank app publishing gate | Upload/replace sets `bundle_status = pending`. `POST /org/apps/{id}/bundle/approve` and `/reject` require `org_admin`; the uploader cannot approve or reject their own bundle (`403`). Only approved bundles appear to non-admin members, launch, download or serve from `/portal-apps`. Migration `f7a1b3c5d6e8` marks existing uploads pending. Audited as `org.app.bundle_approved` / `org.app.bundle_rejected` | `test_app_bundle_upload_launch_download_and_audit`, `test_bundle_two_person_approval_and_rejection` |
| Built-in demo app import | `GET /org/demo-apps`, `POST /org/demo-apps/{demo_id}/import` (OA only). Demo files are static sample HTML/CSS/JS with fake data and a **Demo · No real money** banner; they contain no network calls, storage access, credential inputs or external links. The server builds the ZIP in memory and sends it through the same `parse_bundle`, `scan_bundle`, `store_bundle`, pending status and two-admin approval flow as an upload. Marked with `is_demo`; migration `a1b2c3d4e5f6`; audited as `org.app.created` and `org.app.bundle_uploaded` (`demo_id`) | `test_demo_catalog_and_import_roles`, `test_demo_apps_follow_scan_and_two_admin_approval` |
| HttpOnly cookie sessions and CSRF protection | Browser login sets `db_session` (HttpOnly, SameSite=Strict, Secure when `DB_ENV=production`) and readable `db_csrf` (derived per session with HMAC). `get_token_claims` reads cookie or Bearer; unsafe cookie requests need matching `X-CSRF-Token` (`403`). Logout clears cookies. Console code uses `credentials: include` and no longer stores tokens in `localStorage` | `test_cookie_login_csrf_and_logout`; browser check at 390px and 1280px |
| Per-path upload cap | Middleware allows `APP_BUNDLE_MAX_BYTES` only for `POST /api/v1/org/apps/{id}/bundle`; all other API bodies stay capped at `MAX_REQUEST_BYTES` (64 KiB). Chunked bodies are still rejected with `411` | `test_bundle_upload_limits`, existing body-cap tests |
| Sandboxed app frames | Portal iframe uses `sandbox` without `allow-same-origin`, `referrerpolicy="no-referrer"`, no platform permissions; frontend CSP allows frames from `https:` and local dev API origins | Frontend build and browser check at 390px and 1280px |
| Session lifecycle and revocation | `sessions` table, `jti` claim, expiry, `revoked_at`, `token_version` | `test_logout_revokes_session` |
| Signed tokens with expiry | HS256 JWT created/validated with stdlib HMAC; issuer and alg checked | `test_unauthenticated_and_bad_token` |
| Role-based access control | `app/api/deps.py` `require_admin/analyst/auditor/any` | `test_rbac_permissions`, admin-only tests |
| Least privilege defaults | Read-only default role `viewer`; write routes require analyst/admin | RBAC tests |
| Strict input validation | Pydantic schemas; module/category registry; metadata size; entity allow-list | `test_event_validation_rules` |
| Rate limiting | Sliding window middleware; auth limit 20/min, registration 5/min, API limit 240/min per IP; optional shared database store (`RATE_LIMIT_STORE=database`) with in-memory fallback | `test_database_rate_limiter_is_shared_across_instances`, `test_database_rate_limiter_limits_http_requests`, `test_registration_rate_limit_and_closed_option`, fallback test; not load-tested |
| Request body size cap | Middleware rejects `Content-Length` above `MAX_REQUEST_BYTES` (default 65536) with `413`; requests with `Transfer-Encoding` (chunked) are rejected with `411` | `test_oversized_request_body_is_rejected`, `test_chunked_request_bodies_are_rejected` |
| Registration switch | `REGISTRATION_ENABLED=0` closes sign-up and organization applications (`403`) | `test_registration_rate_limit_and_closed_option` |
| Outbound export controls | Admin/auditor only; every export audited; CEF escaping; syslog off by default and opt-in per request | `test_platform_export.py` |
| Secure HTTP headers | Middleware: nosniff, DENY frame, no-referrer, CSP, permissions policy, no-store, HSTS in production; non-app routes also send `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none`; `/portal-apps/*` sends `Cross-Origin-Resource-Policy: cross-origin` | `test_login_me_and_security_headers`, `test_isolation_headers_and_portal_app_headers` |
| Separate cookieless app origin | `APPS_PUBLIC_ORIGIN` makes launch links point to a separate HTTPS app host; production startup rejects a non-HTTPS origin; proxy template in `infrastructure/edge/nginx-edge.conf.example` | `test_apps_public_origin_is_used_for_launch_links` |
| New-device login alert | On successful login, IP and hashed user agent are compared with the last 50 `auth.login_success` audits for the account. A new pair writes `auth.login_new_device` and a high-severity `identity` event even when password and MFA were valid; login audit stores `ua_hash` and `new_device` | `test_new_device_or_network_login_is_flagged` |
| Admin access review | `GET /admin/security/access-review` (admin only) lists roles, active state, MFA, live session count and flags: `privileged_without_mfa`, `disabled_privileged`, `session_on_disabled_account`, `privileged_never_signed_in` | `test_access_review_and_emergency_revoke` |
| Emergency kill switch | `POST /admin/security/emergency/revoke-sessions` (admin only, reason required) bumps `token_version` and revokes sessions for one organization or all users; audited as `security.emergency.revoke_all` | `test_access_review_and_emergency_revoke` |
| Honeytokens and canary routes | `HONEYTOKEN_EMAILS` decoy accounts always fail login and write `security.honeytoken.tripped`; `/api/v1/_canary/admin/export-keys` and `/api/v1/_canary/db-dump` always return `404` and write the same audit action. No data exists at these paths; the login response stays generic | `test_honeytoken_login_and_canary_routes` |
| Production startup policy | `DB_ENV=production` refuses weak/default `JWT_SECRET`, default `SEED_ADMIN_PASSWORD`, non-PostgreSQL `DATABASE_URL`, missing `admin`/`org_admin` in `MFA_REQUIRED_ROLES`, and non-HTTPS `APPS_PUBLIC_ORIGIN` | `test_production_startup_rejects_weak_secrets` |
| Supply-chain and CI security | `.github/workflows/security.yml` (CodeQL, Gitleaks, blocking `pip-audit`, Bandit, blocking `npm audit --omit=dev`, SBOM artifacts, Trivy HIGH/CRITICAL) and blocking `audit` job in `ci.yml`; docs in `docs/operations/RELEASE_AND_SUPPLY_CHAIN.md` | Workflow definitions; GitHub run not yet checked from this session |
| Backup restore drill and runbooks | `scripts/restore_drill.py` (temp backup, SHA-256, `PRAGMA integrity_check`, required tables, row counts); `docs/operations/BACKUP_RESTORE_DRILL.md`; `docs/operations/EDGE_PROTECTION.md`; `docs/security/DATABASE_ISOLATION.md`; `docs/security/SECURITY_PROGRAM.md`; `infrastructure/postgres/rls_hardening.sql` template | `scripts/restore_drill.py --source backend/default_bank.db` passed on 2026-12-22; RLS and edge config are templates not applied |
| CORS allow-list | `CORSMiddleware` with `CORS_ORIGINS` | Configuration |
| CSRF mitigation | API clients use `Authorization: Bearer` (not automatically attached by browsers). Browser sessions use SameSite=Strict cookies plus a per-session `X-CSRF-Token` header checked on POST/PUT/PATCH/DELETE; CORS allows only configured origins with credentials | `test_cookie_login_csrf_and_logout` |
| Secret management | Environment variables only; no defaults for production compose (`JWT_SECRET`, `SEED_ADMIN_PASSWORD` required); with `DB_ENV=production` the app refuses to start with a weak/default `JWT_SECRET` (min 32 chars) or default `SEED_ADMIN_PASSWORD` | `docker-compose.yml`, `.env.example`, `test_production_startup_rejects_weak_secrets` |
| Audit logging | Hash-chained `audit_logs`; written by auth, users, events, risk, incidents, audit export, recovery, simulation, `inspector.analyzed`, `attack_pattern.replay`, `attack_pattern.replay_all`, `org.app.created/updated/deleted`, `org.app.bundle_uploaded/bundle_approved/bundle_rejected/bundle_deleted`, `org.app.downloaded`, `auth.login_new_device`, `security.emergency.revoke_all`, `security.honeytoken.tripped` | `test_audit_chain_valid_and_tamper_evident`, inspector/replay tests, app tests, `test_security_program.py` |
| Audit tamper evidence | SHA-256 over canonical fields including `prev_hash`; verify endpoint | Tamper test detects modified row |
| Explainable detection | Every rule returns factors; assessment stores full list | Rule tests and drawer UI |
| Deterministic risk scoring | Weighted probabilistic OR; configurable weights; disabled rules ignored | `test_rule_weights_change_risk_and_are_audited` |
| False-positive measurement | Analyst feedback on assessments; `/risk/metrics` | `test_feedback_metrics` |
| Human approval for consequential actions | Request → admin decision → execute; requester cannot decide; admin cannot approve own request | Incident workflow tests |
| Evidence preservation | Incident `evidence` and `event_ids`; audit trail; export | Incident tests, audit export test |
| Phishing analysis without network access | Pure URL/message parsing; test blocks sockets | `test_analyzer_never_fetches` |
| Offline artifact inspection without execution or network | `app/services/artifact_inspector.py`; regex and signature analysis only; size-limited; raw content not stored; creates `INTL-ART` event; analyst/admin only | `test_offline_inspector_finds_indicators_without_network_or_raw_storage`, `test_offline_inspector_handles_benign_text_and_disguised_file` |
| Attack-pattern replay (defensive lab only) | `simulation/attack_patterns.json` + `app/services/attack_replay.py`; replays synthetic scenarios, compares expected and actual rules, reports gaps; audited; analyst/admin only | `test_attack_pattern_catalog_and_replay`, `test_replay_comparison_reports_missing_rules` |
| Integrity monitoring with path confinement | SHA-256 baselines; `is_relative_to` check | Integrity and traversal tests |
| Backup and restore verification | SQLite online backup API; checksum; read-only `PRAGMA integrity_check` | `test_backup_restore_test_and_recovery_status` |
| Database migrations | Alembic initial schema | `test_alembic_upgrade_head_creates_schema` |
| Synthetic/real separation | `is_synthetic` flag on events; dashboard and console show both | Scenario tests assert synthetic; login events assert real |
| Dependency vulnerability check | Scripts `dependency_audit.sh` and `supply_chain_check.sh` (`pip-audit`, `npm audit`); non-blocking CI audit job | Not run in dev environment (`pip-audit` not installed); reported as "not run" |
| Health endpoints | `/health`, `/api/v1/health`, `/recovery/health` | `test_login_me_and_security_headers` |
| Frontend bundle checks | `tsc --noEmit` and `vite build`; CSP meta tag in `index.html` | Build command |

## Recommended next controls (public FBI/CISA guidance)

The platform already uses MFA, least privilege, audit trails, input validation, rate limits and
sandboxed app delivery. To move closer to public FBI/CISA recommendations for a production
bank deployment, add these controls at the infrastructure and process level:

- **Phishing-resistant MFA** (FIDO2/WebAuthn security keys or passkeys) for administrators,
  organization administrators and other high-value accounts. Keep TOTP as a fallback only.
- **Separate origin and edge protection**: host uploaded apps on a separate domain, put TLS,
  a reverse proxy, a web application firewall and DDoS protection in front of the API, and use
  default-deny firewall rules between services. The application layer is not a network firewall.
- **Central logging and monitoring**: forward audit and application logs to a SIEM, alert on
  high-risk events, keep off-site or immutable copies, and test log integrity. Test backups and
  restore regularly.
- **Network segmentation**: separate the database, app storage and web tier. Limit outbound
  traffic to required destinations only.
- **Vulnerability and patch management**: run dependency audits, image scanning, patching and
  configuration checks on a schedule. Do not expose the development defaults.
- **Access review and third-party risk**: review admin, auditor and organization accounts
  regularly, remove unused accounts, require strong authentication from vendors and keep an
  owner for each third party.
- **Code signing and release process**: the platform's ZIP filename and manifest are not an
  operating-system signature. Banks must sign their own installers or release packages with
  their own certificate and follow their legal and branding review.
- **Incident response and testing**: write and practice an incident response plan, preserve
  evidence, and run a penetration test before handling real customer or financial data.

## Residual risks

- Browser sessions use HttpOnly, SameSite=Strict cookies, so scripts cannot read the session token. XSS can still act inside an open page; CSP and output escaping reduce that risk. Console and API must be on the same site; a cross-site split needs `SameSite=None; Secure` with a reviewed CSRF design.
- The default in-memory rate limiter is per process. `RATE_LIMIT_STORE=database` shares it across instances, but delete-count-insert is not fully atomic (small overshoot possible under simultaneous requests).
- Registration and organization approval are manual; there is no email verification. Self-registered accounts stay inactive until activated.
- Organization isolation is row-level scoping in the API and a shared database. Threat indicators are platform-wide. There is no separate database or PostgreSQL row-level security per organization.
- Bank apps are external sites or uploaded static bundles embedded in a sandboxed frame. The platform does not control their content, quality or security. The sandbox blocks access to the console session, but an app can still show content to the user and can load same-origin static files. Use only apps that the organization trusts. Some external apps may refuse to load in a frame; check the app's frame policy.
- Uploaded app bundles are static files. They can contain JavaScript that runs inside the app's own sandboxed frame and requires `'unsafe-inline'` scripts/styles. The CSP blocks external connections and same-origin access. The upload scanner is a static pattern check, not a full antivirus engine or detonation sandbox; it can miss new obfuscation and flag legitimate code. Two-person approval and manual review are still required.
- Rotating `JWT_SECRET` changes the key used to encrypt TOTP secrets, so existing MFA enrolments become unreadable and users must enrol again. Plan key rotation with account recovery steps.
- The download package filename and manifest use the bank's name, but the platform cannot code-sign an OS installer or verify the bank's legal identity. Real software distribution still needs the bank's own signing certificate, release process and legal review.
- The platform provides application-layer controls (rate limits, body caps, sandbox CSP, path checks, audit). It is not a network firewall or a full web application firewall. Use a reverse proxy, TLS, network firewall/WAF, DDoS protection and separate domain for hosted apps in production.
- Chunked request bodies are rejected and `Content-Length` is capped, but a reverse proxy or API gateway is still recommended for protocol-level limits and DoS protection.
- The offline artifact inspector uses heuristic patterns. It can miss new obfuscation and can flag legitimate scripts; analyst review is required before acting on a result.
- Production secret checks fail fast at startup, but there is no automatic key rotation.
- UDP syslog forwarding has no delivery guarantee and no TLS; use a local relay when reliability or encryption is required.
- No email/pager alerting; incident visibility requires the console.
- Detection quality depends on the rules and thresholds; institution-specific tuning and
  validation on real (consented, protected) telemetry are required before operational use.
