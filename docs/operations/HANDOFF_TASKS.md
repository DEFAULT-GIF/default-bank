# Hardening Handoff — Remaining Tasks

Defensive work only. Never attack back, never probe hosts you do not own, never
handle real customer data without a written scope. The platform is a defensive
research build; it cannot stop a real bank transfer or freeze a real account.

## If a real account was drained (do this first, outside the repo)

1. Call the bank's official hotline and ask to block the account, cards and
   digital banking. Write down the complaint reference.
2. Preserve screenshots, SMS/OTP texts, call logs and transaction IDs. Do not
   delete anything.
3. Report to the bank, then to police (Bangladesh: Cyber Police Centre / CID
   Cyber Support Team). Follow the bank complaint process to the regulator.
4. Change email and banking passwords from a clean device. Lock the SIM if the
   phone may be compromised.
5. Do not pay anyone who promises to recover the money. That is usually a
   second scam.

## Tasks in the repository (can be done with an AI coding agent)

Do each task on a branch and open a pull request. All 10 required checks on
`main` must pass. Never push to `main` directly.

1. **Passkeys (WebAuthn) for privileged roles.** Add credential table and
   migration, registration and assertion endpoints, and browser tests with a
   hardware key and platform authenticator. Keep TOTP as fallback until this is
   tested.
2. **Trusted proxy client IP.** Add a `TRUSTED_PROXY_IPS` setting so rate limits
   and audits see the real client IP behind the HTTPS proxy, and reject
   forwarded headers from untrusted peers.
3. **Tighter session binding.** Reject a cookie session when the stored
   user-agent hash changes, and add an idle timeout setting.
4. **Step-up re-authentication.** Require the current password (or a fresh TOTP
   code) for the emergency kill switch and for admin role changes.
5. **Security.txt and disclosure page.** Add a real `security.txt` served at
   `/.well-known/security.txt` with a monitored contact and expiry date.
6. **PostgreSQL isolation proof.** Run the RLS template against a real
   PostgreSQL instance in the CI job and show one organization cannot read
   another organization's rows.
7. **Restore drill with real PostgreSQL.** Extend `scripts/restore_drill.py` to
   use `pg_dump` and `pg_restore` in a temporary database every week.
8. **Bundle scanner fuzz tests.** Add property tests for the static scanner so
   obfuscated or malformed uploads cannot crash it.

## Tasks that need people or accounts (not code)

- Independent penetration test with written scope and a test window.
- WAF, DDoS protection and TLS in front of the API and app hosts.
- Separate HTTPS app host and DNS records.
- Off-site immutable (WORM) audit storage and SIEM alerts.
- KMS or vault for secrets and key rotation.
- Staff phishing drills and an incident tabletop exercise.
- Monthly access review using `/api/v1/admin/security/access-review`.
