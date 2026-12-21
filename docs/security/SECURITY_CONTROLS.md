# DEFAULT BANK — Security Controls

This table maps platform controls to where they are implemented and how they are verified.

| Control | Implementation | Verification |
|---------|----------------|--------------|
| Password hashing with salt and high cost | `app/core/security.py` `hash_password` (PBKDF2-HMAC-SHA256, 600k default, 16-byte salt) | `test_auth.py` login tests |
| Password policy (12+, upper, lower, digit) | `password_policy_errors` + user creation route | `test_password_policy_and_unique_email` |
| Account lockout | `User.failed_attempts`, `locked_until`, `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES` | `test_lockout_after_repeated_failures` |
| MFA (TOTP, RFC 6238) | `generate_totp_secret`, `totp_code`, `verify_totp_counter`, `/auth/mfa/*`; `User.totp_last_counter` blocks replay of an already-used code | `test_mfa_lifecycle`, `test_totp_code_cannot_be_replayed` |
| Mandatory MFA policy for privileged roles | `MFA_REQUIRED_ROLES`; restricted `mfa_setup` token scope; `require_roles` rejects restricted sessions; MFA disable blocked for required roles | `test_mfa_required_policy_for_privileged_roles` |
| Safe self-sign-up | `/auth/register` creates an inactive viewer; platform admin activation required; password policy; audited as `auth.register` | `test_self_signup_requires_admin_approval` |
| Organization tenant isolation | `organization_id` on users, events and incidents; org accounts blocked from platform routes (`require_roles`); portal queries scoped (`require_org_roles`, `/org/*`); cross-org IDs return `404` | `test_organization_apply_approval_and_tenant_isolation` |
| Organization lifecycle control | Platform admin approval/suspension/rejection; approved org admins activated; suspended org users deactivated and `token_version` bumped; audited | Same organization test |
| Bank apps in the organization portal | `OrganizationApp` scoped by `organization_id`; add/change/remove by `org_admin` only; HTTPS-only public hosts, no credentials, no IP address, standard port, no local/internal host, no link to this platform; max 20 per organization; audited as `org.app.*`; no server-side fetch | `test_org_apps_crud_roles_isolation_and_audit`, `test_org_app_url_and_input_validation`, `test_org_app_limit` |
| Sandboxed app frames | Portal iframe uses `sandbox` without `allow-same-origin`, `referrerpolicy="no-referrer"`, no platform permissions; frontend CSP allows frames only from `https:` | Frontend build; not viewed in a browser |
| Session lifecycle and revocation | `sessions` table, `jti` claim, expiry, `revoked_at`, `token_version` | `test_logout_revokes_session` |
| Signed tokens with expiry | HS256 JWT created/validated with stdlib HMAC; issuer and alg checked | `test_unauthenticated_and_bad_token` |
| Role-based access control | `app/api/deps.py` `require_admin/analyst/auditor/any` | `test_rbac_permissions`, admin-only tests |
| Least privilege defaults | Read-only default role `viewer`; write routes require analyst/admin | RBAC tests |
| Strict input validation | Pydantic schemas; module/category registry; metadata size; entity allow-list | `test_event_validation_rules` |
| Rate limiting | Sliding window middleware; auth limit 20/min, registration 5/min, API limit 240/min per IP; optional shared database store (`RATE_LIMIT_STORE=database`) with in-memory fallback | `test_database_rate_limiter_is_shared_across_instances`, `test_database_rate_limiter_limits_http_requests`, `test_registration_rate_limit_and_closed_option`, fallback test; not load-tested |
| Request body size cap | Middleware rejects `Content-Length` above `MAX_REQUEST_BYTES` (default 65536) with `413`; requests with `Transfer-Encoding` (chunked) are rejected with `411` | `test_oversized_request_body_is_rejected`, `test_chunked_request_bodies_are_rejected` |
| Registration switch | `REGISTRATION_ENABLED=0` closes sign-up and organization applications (`403`) | `test_registration_rate_limit_and_closed_option` |
| Outbound export controls | Admin/auditor only; every export audited; CEF escaping; syslog off by default and opt-in per request | `test_platform_export.py` |
| Secure HTTP headers | Middleware: nosniff, DENY frame, no-referrer, CSP, permissions policy, no-store, HSTS in production | `test_login_me_and_security_headers` |
| CORS allow-list | `CORSMiddleware` with `CORS_ORIGINS` | Configuration |
| CSRF mitigation | Bearer token in `Authorization` header (no cookie-based session) | Design; see limitation about localStorage |
| Secret management | Environment variables only; no defaults for production compose (`JWT_SECRET`, `SEED_ADMIN_PASSWORD` required); with `DB_ENV=production` the app refuses to start with a weak/default `JWT_SECRET` (min 32 chars) or default `SEED_ADMIN_PASSWORD` | `docker-compose.yml`, `.env.example`, `test_production_startup_rejects_weak_secrets` |
| Audit logging | Hash-chained `audit_logs`; written by auth, users, events, risk, incidents, audit export, recovery, simulation, `inspector.analyzed`, `attack_pattern.replay`, `attack_pattern.replay_all` | `test_audit_chain_valid_and_tamper_evident`, inspector/replay tests |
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

## Residual risks

- Tokens in browser local storage can be stolen if an XSS bug exists.
- The default in-memory rate limiter is per process. `RATE_LIMIT_STORE=database` shares it across instances, but delete-count-insert is not fully atomic (small overshoot possible under simultaneous requests).
- Registration and organization approval are manual; there is no email verification. Self-registered accounts stay inactive until activated.
- Organization isolation is row-level scoping in the API and a shared database. Threat indicators are platform-wide. There is no separate database or PostgreSQL row-level security per organization.
- Bank apps are external sites embedded in a sandboxed frame. The platform does not control their content, availability or security. The sandbox blocks access to the console session, but the app can still show content to the user and can load its own resources. Use only apps that the organization trusts. Some apps may refuse to load in a frame; check the app's frame policy.
- Chunked request bodies are rejected and `Content-Length` is capped, but a reverse proxy or API gateway is still recommended for protocol-level limits and DoS protection.
- The offline artifact inspector uses heuristic patterns. It can miss new obfuscation and can flag legitimate scripts; analyst review is required before acting on a result.
- Production secret checks fail fast at startup, but there is no automatic key rotation.
- UDP syslog forwarding has no delivery guarantee and no TLS; use a local relay when reliability or encryption is required.
- No email/pager alerting; incident visibility requires the console.
- Detection quality depends on the rules and thresholds; institution-specific tuning and
  validation on real (consented, protected) telemetry are required before operational use.
