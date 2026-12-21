# DEFAULT BANK — Security Controls

This table maps platform controls to where they are implemented and how they are verified.

| Control | Implementation | Verification |
|---------|----------------|--------------|
| Password hashing with salt and high cost | `app/core/security.py` `hash_password` (PBKDF2-HMAC-SHA256, 600k default, 16-byte salt) | `test_auth.py` login tests |
| Password policy (12+, upper, lower, digit) | `password_policy_errors` + user creation route | `test_password_policy_and_unique_email` |
| Account lockout | `User.failed_attempts`, `locked_until`, `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_MINUTES` | `test_lockout_after_repeated_failures` |
| MFA (TOTP, RFC 6238) | `generate_totp_secret`, `totp_code`, `verify_totp`, `/auth/mfa/*` | `test_mfa_lifecycle` |
| Mandatory MFA policy for privileged roles | `MFA_REQUIRED_ROLES`; restricted `mfa_setup` token scope; `require_roles` rejects restricted sessions; MFA disable blocked for required roles | `test_mfa_required_policy_for_privileged_roles` |
| Session lifecycle and revocation | `sessions` table, `jti` claim, expiry, `revoked_at`, `token_version` | `test_logout_revokes_session` |
| Signed tokens with expiry | HS256 JWT created/validated with stdlib HMAC; issuer and alg checked | `test_unauthenticated_and_bad_token` |
| Role-based access control | `app/api/deps.py` `require_admin/analyst/auditor/any` | `test_rbac_permissions`, admin-only tests |
| Least privilege defaults | Read-only default role `viewer`; write routes require analyst/admin | RBAC tests |
| Strict input validation | Pydantic schemas; module/category registry; metadata size; entity allow-list | `test_event_validation_rules` |
| Rate limiting | Sliding window middleware; auth limit 20/min, API limit 240/min per IP; optional shared database store (`RATE_LIMIT_STORE=database`) with in-memory fallback | `test_database_rate_limiter_is_shared_across_instances`, `test_database_rate_limiter_limits_http_requests`, fallback test; not load-tested |
| Outbound export controls | Admin/auditor only; every export audited; CEF escaping; syslog off by default and opt-in per request | `test_platform_export.py` |
| Secure HTTP headers | Middleware: nosniff, DENY frame, no-referrer, CSP, permissions policy, no-store, HSTS in production | `test_login_me_and_security_headers` |
| CORS allow-list | `CORSMiddleware` with `CORS_ORIGINS` | Configuration |
| CSRF mitigation | Bearer token in `Authorization` header (no cookie-based session) | Design; see limitation about localStorage |
| Secret management | Environment variables only; no defaults for production compose (`JWT_SECRET`, `SEED_ADMIN_PASSWORD` required) | `docker-compose.yml`, `.env.example` |
| Audit logging | Hash-chained `audit_logs`; written by auth, users, events, risk, incidents, audit export, recovery, simulation | `test_audit_chain_valid_and_tamper_evident` |
| Audit tamper evidence | SHA-256 over canonical fields including `prev_hash`; verify endpoint | Tamper test detects modified row |
| Explainable detection | Every rule returns factors; assessment stores full list | Rule tests and drawer UI |
| Deterministic risk scoring | Weighted probabilistic OR; configurable weights; disabled rules ignored | `test_rule_weights_change_risk_and_are_audited` |
| False-positive measurement | Analyst feedback on assessments; `/risk/metrics` | `test_feedback_metrics` |
| Human approval for consequential actions | Request → admin decision → execute; requester cannot decide; admin cannot approve own request | Incident workflow tests |
| Evidence preservation | Incident `evidence` and `event_ids`; audit trail; export | Incident tests, audit export test |
| Phishing analysis without network access | Pure URL/message parsing; test blocks sockets | `test_analyzer_never_fetches` |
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
- UDP syslog forwarding has no delivery guarantee and no TLS; use a local relay when reliability or encryption is required.
- No email/pager alerting; incident visibility requires the console.
- Detection quality depends on the rules and thresholds; institution-specific tuning and
  validation on real (consented, protected) telemetry are required before operational use.
