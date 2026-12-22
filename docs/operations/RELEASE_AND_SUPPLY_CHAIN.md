# Release and Supply-Chain Security

## Automated checks

| Workflow | Checks | Blocking |
|----------|--------|----------|
| `.github/workflows/ci.yml` | Backend pytest, SQLite migration, phishing evaluation, frontend build, PostgreSQL migration test, `pip-audit`, `npm audit --omit=dev` | Yes (audit job is now blocking) |
| `.github/workflows/security.yml` | CodeQL (Python, JavaScript/TypeScript), Gitleaks history scan, `pip-audit`, Bandit (medium+), Python and Node SBOM artifacts, Trivy filesystem scan (HIGH/CRITICAL) | Yes |
| Dependency alerts | Dependabot alerts for backend and frontend manifests | Alerts only |

**Not verified here:** the new `security.yml` workflow and the blocking audit job were not
run on GitHub from this session. Check the first run; fix any tool version or false
positive before marking the checks required. If a real advisory appears, fix or pin the
dependency rather than disabling the check.

## Repository protections (apply in GitHub Settings)

1. Protect `main`: require pull requests, at least one independent approval, code-owner
   review for `.github/workflows/**`, `backend/app/core/**`, `backend/migrations/**` and
   `infrastructure/**`.
2. Require status checks: CI jobs, Security workflow jobs and Dependabot.
3. Block force pushes and branch deletion. Do not allow direct pushes by admins except
   through a documented break-glass procedure.
4. Limit who can approve and run workflows; require approval for first-time contributors.
5. Enable secret scanning and push protection, private vulnerability reporting, and
   Dependabot security updates.
6. Use short-lived environments and least-privilege tokens for deployment. Never store
   production secrets in repository variables visible to pull requests.

## Release process

1. All changes go through a pull request with green CI and Security checks.
2. Build release artifacts from a tagged commit (`vX.Y.Z`) in CI, not from a laptop.
3. Generate an SBOM for the release and store it with the artifact.
4. Sign the tag or artifacts with a key stored outside the repository (for example
   Sigstore cosign keyless signing or a hardware-backed key). Publish the verification
   command with the release.
5. Deploy by digest/commit, run migrations with a backup taken first, and verify `/health`,
   login, MFA, audit chain and a demo app launch after deploy.
6. Keep a rollback plan: previous image/commit, database backup and migration downgrade
   review. Do not roll back a database migration blindly.

## Local checks

```bash
cd backend && ../.venv/Scripts/python.exe -m pytest -q
cd frontend && npm run build
scripts/supply_chain_check.sh        # needs pip-audit; reports in backend/reports/
.venv/Scripts/python.exe scripts/restore_drill.py
```

## Secret handling

- Never commit `.env`, database dumps, private keys or real customer data.
- `infrastructure/configuration/.env.example` holds placeholders only.
- If a secret is committed, rotate it first, then remove it from history; a history rewrite
  alone does not protect a leaked key.
