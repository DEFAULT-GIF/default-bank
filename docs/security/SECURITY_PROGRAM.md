# DEFAULT BANK — Security Program and Hardening Plan

This document covers the controls behind the 13-point hardening plan. It is honest about
what is implemented in the repository and what still needs people, external providers,
accounts or legal agreements. No system is unhackable.

Status key: **Done in repo**, **Needs external action**, **Planned**.

## 1. Phishing-resistant admin sign-in

- **Done in repo:** TOTP MFA enrolment is mandatory for privileged roles in production
  (`MFA_REQUIRED_ROLES=admin,analyst,org_admin,org_analyst`). Production startup now refuses
  to start unless `admin` and `org_admin` are in `MFA_REQUIRED_ROLES`. Restricted
  `mfa_setup` sessions cannot use normal routes; TOTP codes are single-use; secrets are
  encrypted at rest with AES-256-GCM.
- **Needs external action / Planned:** Passkeys (WebAuthn/FIDO2) and hardware security keys
  are not built yet. A safe implementation needs a reviewed WebAuthn library, a credential
  table with migration, registration/assertion endpoints, and real browser testing with a
  hardware key and platform authenticator. Do not enable password-only login for privileged
  roles; use TOTP until passkeys are delivered and tested.

## 2. Independent testing

- **Done in repo:** `SECURITY.md`, `.well-known/security.txt`, private vulnerability
  reporting through GitHub advisories, and a reusable scope/rules template below.
- **Needs external action:** Commission an independent penetration test and start a bug
  bounty (for example HackerOne, Bugcrowd or YesWeHack) before real bank or customer use.
  This cannot be bought or run from the repository.

Suggested pen-test scope:
- Console, API, cookie sessions/CSRF, RBAC, organization portal isolation.
- Bundle upload, scanner bypass ideas, sandbox escape, signed launch tokens.
- Authentication, MFA, password reset (none yet), rate limits, audit chain.
- Deployment, secrets, TLS, headers, backup access.
- Rules: no social engineering of staff, no denial-of-service against production, no real
  customer data, stop and report on discovery of a serious issue, test window agreed in
  writing.

Bug bounty minimum rules:
- Only in-scope hosts (list exact host names in the program).
- Rewards by severity; no payment for theoretical issues without impact.
- 90-day coordinated disclosure; safe harbour for good-faith research.
- Triage within 2 business days, fix targets by severity, retest before closure.

## 3. Edge and browser isolation

- **Done in repo:** API middleware now sends `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`, `X-Permitted-Cross-Domain-Policies: none` on
  non-app routes. Uploaded apps keep the opaque sandbox CSP and get
  `Cross-Origin-Resource-Policy: cross-origin` so they work from a separate app origin.
  `APPS_PUBLIC_ORIGIN` makes launch links point to a separate HTTPS app host.
  `infrastructure/edge/nginx-edge.conf.example` shows separate console, API and app hosts
  with TLS, HSTS, rate limits and body limits. See `docs/operations/EDGE_PROTECTION.md`.
- **Needs external action:** Put a real WAF, DDoS protection and TLS certificates in front
  of the servers (Cloudflare, AWS WAF/CloudFront, Fastly or an equivalent), configure DNS
  for the separate hosts, and enable monitoring. Trusted Types and full COEP need browser
  regression testing before enabling.

## 4. Database isolation

- **Done in repo:** Production startup now refuses SQLite and requires a PostgreSQL URL.
  `infrastructure/postgres/rls_hardening.sql` is a tested-by-review template for row-level
  security and separate database roles. `docs/security/DATABASE_ISOLATION.md` explains the
  options.
- **Needs external action:** Choose one database or schema per bank (preferred), create
  separate owner/runtime/reporting roles, add the request-level `app.current_org_id`
  setting before enabling RLS, and configure storage encryption plus a KMS/vault for key
  management and rotation. RLS is a template only; it was not applied to production data.

## 5. Tamper-evident and off-site audit trail

- **Done in repo:** Every audit row stores `prev_hash` and `entry_hash` (SHA-256 chain);
  `GET /api/v1/audit/verify` checks the chain; export supports JSON/CSV; security events
  export to SIEM as CEF/JSON Lines; optional UDP syslog forwarding exists.
- **Needs external action:** Ship audit exports (or the database audit table) to
  append-only/WORM storage off-site and into a SIEM. Alert on `security.honeytoken.tripped`,
  `security.emergency.revoke_all`, `auth.login_new_device`, failed MFA bursts, role changes,
  bundle approvals and audit verify failures. Use a TLS syslog relay or collector; UDP
  syslog has no delivery guarantee.

## 6. Supply chain and release controls

- **Done in repo:** `.github/workflows/security.yml` adds CodeQL, Gitleaks secret scanning,
  blocking `pip-audit`, Bandit, blocking `npm audit --omit=dev`, SBOM artifacts and a
  blocking Trivy filesystem scan. The `audit` job in `ci.yml` is now blocking. Dependabot
  alerts are enabled. `docs/operations/RELEASE_AND_SUPPLY_CHAIN.md` defines the release
  policy.
- **Needs external action:** Enable protected `main` (require pull requests, reviews,
  status checks and no direct pushes), restrict who can approve workflow runs, generate and
  store a release-signing key outside the repo, and sign releases/SBOMs. The new workflow
  has not been run on GitHub yet; check the first run before making it required.

## 7. Backups you have restored

- **Done in repo:** SQLite backup/restore test API and UI; `scripts/pg_backup.sh` for
  PostgreSQL dumps with checksum; new `scripts/restore_drill.py` performs a temp backup,
  checksum, `PRAGMA integrity_check` and table counts. See
  `docs/operations/BACKUP_RESTORE_DRILL.md`.
- **Needs external action:** Store backups off-site with immutable/versioned retention,
  run a real PostgreSQL restore into a temporary database every week, and record the
  drill. RPO target 24 hours, RTO target 4 hours (change to match policy).

## 8. Least privilege and break-glass

- **Done in repo:** `GET /api/v1/admin/security/access-review` lists all accounts, roles,
  MFA state, live session counts and flags privileged-without-MFA, disabled privileged and
  sessions on disabled accounts. Organization suspension already disables users and revokes
  sessions. `SECURITY.md` and this document require named accounts and no shared logins.
- **Needs external action:** Run the access review monthly; remove stale accounts; use a
  documented break-glass procedure (sealed credential in a safe, two-person approval,
  immediate alert on use, rotate after use). Just-in-time admin elevation is a process
  control until a workflow exists.

## 9. Session and behavior monitoring

- **Done in repo:** New IP threshold or browser fingerprint on a successful login now
  creates `auth.login_new_device` and a high-severity `identity` event, even when the
  password and MFA were correct. Login audits store an IP and hashed user agent. All
  sessions are server-side records with expiry/revocation and token versioning. Emergency
  session revocation is the kill switch (section 11).
- **Needs external action:** Geo/velocity alerts need an IP intelligence feed or external
  identity provider (country jump, impossible travel). Add device fingerprint and alert
  routing in the SIEM. Admins should also enable shorter `ACCESS_TOKEN_MINUTES` if policy
  requires it.

## 10. Stricter app serving

- **Done in repo:** Static pattern scanner (blocks high-risk code, warns on risky
  patterns), two-admin approval, opaque sandbox CSP without same-origin, short-lived signed
  links, `APPS_PUBLIC_ORIGIN` for a separate cookieless app host, CORP header, and the
  download manifest. The scan remains a review aid, not proof of safety.
- **Needs external action:** Set the separate app host and route it in the proxy; add a
  human review checklist step in the bank's process; keep untrusted apps away from the
  console and API host. Consider a stronger analyzer (browser sandbox detonation) later.

## 11. Incident response and kill switch

- **Done in repo:** `POST /api/v1/admin/security/emergency/revoke-sessions` bumps token
  versions and revokes sessions for one organization (`organization_id`) or the whole
  platform. It is admin-only, requires a reason and is audited as
  `security.emergency.revoke_all`. Organization suspension also disables users.
- **Needs external action:** Fill in the contact tree, run a tabletop exercise every six
  months, keep out-of-band communication (phone/pager) ready, and make sure someone can
  reach the admin console during an outage. See `docs/security/INCIDENT_PLAYBOOK.md` Part 3.

## 12. Honeytokens and canaries

- **Done in repo:** `HONEYTOKEN_EMAILS` decoy accounts always fail login and create
  `security.honeytoken.tripped`. Two decoy API paths (`/api/v1/_canary/admin/export-keys`
  and `/api/v1/_canary/db-dump`) always return 404 and create the same audit alert. The
  honeytokens contain no real data.
- **Needs external action:** Add SIEM alerts for `security.honeytoken.tripped`; sprinkle
  decoy files/credentials in the real deployment, never commit real decoys, and review
  trips as a possible intrusion.

## 13. People and process

- **Needs external action (cannot be completed from code):**
  - Security training for all staff at onboarding and yearly; secure coding for developers.
  - Phishing simulation at least twice a year; track clicks and report rates, not blame.
  - Phishing report button and a simple "report to security" process.
  - Monthly access review using the new endpoint; quarterly privileged access review.
  - Yearly external security audit; annual penetration test; tabletop incident exercise
    every six months.
  - On-call rota, escalation contacts and a written communication plan.
  - Review this document and security controls after every major change.

## Security contact

Do not open public issues for vulnerabilities. Use GitHub private vulnerability reporting
on this repository or the contact in `.well-known/security.txt`.
