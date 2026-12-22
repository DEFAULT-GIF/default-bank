# Incident Playbook — Victim Guidance and Defensive Response

This document has two parts:

1. What to do **right now** if money was stolen from a bank account (for example through
   phishing, OTP theft, SIM swap, malware or unauthorised transfers).
2. How defenders use DEFAULT BANK to detect, investigate and coordinate an incident.

DEFAULT BANK is not a bank, cannot freeze accounts and cannot recover money. It is a defensive
monitoring research platform.

---

## Part 1 — If you are a fraud victim

Act fast. The first hours matter most.

### Step 1: Stop the loss (minutes)

- Call your bank's official hotline and ask to **block the account, cards and mobile/internet
  banking** immediately. Ask for the transaction IDs and the beneficiary details in writing.
- If your SIM or phone may be compromised, contact your mobile operator and lock the SIM.
- Change the password of your email and banking accounts **from a different, clean device**.
- If you used a suspicious link or installed an app, disconnect that device from the internet.

### Step 2: Preserve evidence (do not delete anything)

- Screenshots of SMS/OTP messages, emails, WhatsApp/Messenger chats, call logs and the
  transaction history.
- The suspicious URL or app name. Do **not** click links again.
- Your bank complaint reference number and the exact times of the transfers.

### Step 3: Report to the authorities

- File a complaint with your bank (with the transaction IDs and written dispute).
- Report to the police: in Bangladesh contact the **Cyber Police Centre / CID Cyber Support
  Team** or your local police station, with the bank's complaint reference.
- Report to the banking regulator: **Bangladesh Bank, Financial Crime Prevention Department**
  (through your bank's complaint process).
- If the attacker is overseas or a cross-border crime is involved, national cybercrime units
  cooperate through international channels such as the FBI's IC3 (for US-based victims or
  infrastructure) and Interpol.

### Step 4: What NOT to do

- **Do not attack back.** Do not hack the attacker, do not try to "recover" money through
  hackers, do not install "recovery" software from someone who contacts you. These are usually
  second-stage scams and are crimes in most countries.
- Do not pay "fees" or "customs charges" to get money back.
- Do not share OTPs, PINs, passwords or remote-access codes with anyone who calls you, even if
  they claim to be bank staff or police.
- Do not delete messages or apps that may be evidence.

### Realistic expectations

- Banks can sometimes reverse or block a transfer while it is still pending or held. Once money
  is moved through multiple mule accounts, full recovery is rare.
- Keep the written complaint references. Follow up in writing.

---

## Part 2 — How DEFAULT BANK supports defenders

### Detection

- **Identity**: failed-login bursts, high-risk or changed country login, new device, MFA
  disabled, privilege escalation, unknown device registrations.
- **Phishing**: brand impersonation, lookalike domains, suspicious TLDs, raw IP URLs,
  obfuscation, credential keywords, social-engineering messages.
- **Transaction**: high value, velocity, new beneficiary, off-hours, structuring and rapid
  account drain (`TX-006`, total outflow at or above 1,000,000 within 5 minutes).
- **Integrity / API / Network / Endpoint**: configuration tampering, file hash mismatch,
  dependency advisories, auth failure bursts, request floods, probe patterns, large outbound
  transfers, restricted ports, indicator matches and suspicious process metadata.
- **Intelligence**: cross-module correlation (`INTL-CORR`) for one entity across modules.

### Triage

1. Open the incident from the Incident Management page or the dashboard.
2. Review the evidence events and the factor-by-factor risk explanation.
3. Confirm or dismiss events as true positive or false positive; false-positive labels feed the
   metrics.
4. Update status (`triaged`, `investigating`, `contained`, `resolved`, `closed`) and assign an
   analyst.

### Response (human-supervised)

- Request an action from the incident (`preserve_evidence`, `block_account`,
  `reset_credentials`, `block_indicator`, `freeze_beneficiary`, `notify_customer`, and so on).
- A **different administrator** approves or rejects it. The requester cannot approve their own
  action.
- Execution is recorded as a simulation in this research build. In a real institution, execute
  the approved action in the relevant banking system under the institution's policy, then
  record the real-world result in the incident.
- Add the confirmed malicious domain or IP as a threat indicator so network rules match it.

### Recovery and closure

- Preserve evidence (event IDs, evidence list, audit export) before closing.
- Close the incident with the resolution recorded in the audit trail.
- After any change to detection rules, weights or data, verify the audit chain and confirm the
  backup restore-test status in Recovery Readiness.

---

## Defensive principles used in this project

These mirror how professional incident-response teams, including law-enforcement cyber units,
approach protective work:

1. **Prevent and prepare**: least privilege, MFA, patching, baselines, backups with restore
   tests.
2. **Detect early**: layered telemetry, explainable rules with confidence, correlation across
   sources.
3. **Preserve evidence properly**: tamper-evident audit, immutable event IDs, exportable
   records, chain-of-custody thinking.
4. **Contain and coordinate with law enforcement**: report through official channels, follow
   legal process, never take retaliatory action.
5. **Recover and learn**: documented procedures, DR tests, false-positive measurement, rule
   tuning, disclosure of limitations.

DEFAULT BANK deliberately contains **no offensive capability**. Retaliating against attackers
is illegal in most jurisdictions, risks wrong targets, and destroys evidence.

---

## Part 3 — Platform incident response and kill switch

### Roles (fill names and out-of-band contacts before go-live)

| Role | Responsibility | Name | Phone / backup channel |
|------|----------------|------|------------------------|
| Incident lead | Declares severity, coordinates, owns communications | | |
| Security engineer | Investigates logs, runs containment, preserves evidence | | |
| Platform admin | Uses admin console for suspension/kill switch | | |
| Legal / compliance | Notification duties, regulator contact | | |
| Communications | Customer and staff messages | | |

### First 15 minutes

1. Keep calm and record times in UTC. Do not delete logs, sessions or audit rows.
2. If account or session compromise is likely: sign in as a platform admin and call
   `POST /api/v1/admin/security/emergency/revoke-sessions` with a short reason (all users, or
   `organization_id` for one bank). All sessions end and tokens become invalid.
3. For a bad bank app: an org admin disables or removes the app. Suspending the organization
   (`PATCH /api/v1/organizations/{id}` with `status: suspended`) disables its users and
   revokes sessions.
4. Rotate `JWT_SECRET` only with a plan: rotating it makes existing TOTP enrolments
   unreadable and ends all sessions. Tell users to re-enrol MFA. Rotate DB/provider keys too.
5. Snapshots: run a database backup and export audit JSON/CSV before changing data. Store
   them in a separate incident bucket.
6. Check `GET /api/v1/audit/verify`. A broken chain is a critical finding; preserve the DB
   host and follow the backup recovery plan.
7. Review `security.honeytoken.tripped`, `auth.login_new_device`,
   `security.emergency.revoke_all` and admin actions in the audit log and SIEM.

### Recovery checklist

- Root cause identified and fixed; affected credentials rotated; sessions revoked.
- Audit chain valid; evidence exported and retained.
- Users notified as required by policy and law; regulator reporting checked with legal.
- Post-incident review within 5 business days; actions tracked with owners and dates.
- Update detection rules, runbooks and this playbook.

### Tabletop exercise (every 6 months)

Pick one scenario: stolen admin session, malicious uploaded app, database leak, leaked
`JWT_SECRET`, or lost backup. Walk through detection, kill switch, evidence, communication
and recovery with the people who hold the roles. Record gaps and owners. Tabletop exercises
are not security theater; they show which phone numbers are wrong and who can actually log in
when the normal console is down.

