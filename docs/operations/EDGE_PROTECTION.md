# Edge Protection and Separate Hosts

The repository cannot create a cloud WAF, DDoS service or TLS certificate. This runbook
lists the exact deployment steps and the example configuration to copy.

## Host layout

Use three HTTPS names on the same site (for example `example.com`):

| Host | Purpose | Cookie use |
|------|---------|------------|
| `console.example.com` | Built console (`frontend/dist`) | `db_session` cookie is set only on the console/API path |
| `api.example.com` | Backend API and login | HttpOnly session cookie (SameSite=Strict) |
| `apps.example.com` | Uploaded static bank apps | No cookies. Never send console cookies here |

`infrastructure/edge/nginx-edge.conf.example` shows server blocks for all three, with TLS
1.2/1.3, HSTS, security headers, `limit_req` and request body caps. It is an example, not
active config.

Set:
```text
CORS_ORIGINS=https://console.example.com
APPS_PUBLIC_ORIGIN=https://apps.example.com
```
The console CSP in `frontend/index.html` must allow the API origin in `connect-src` and
the app origin in `frame-src`. Add those exact origins for production.

Note: cookies are currently host-only (no `Domain` attribute). For the console to call
`https://api.example.com` with the HttpOnly cookie, either proxy `/api` from the console
host to the API on the same host so cookies stay first-party, or set the cookie domain
deliberately. SameSite=Strict requires the console and API to stay on the same site. Keep
the simplest same-host reverse proxy for `/api` if you do not need a separate API name.

## Steps with a provider (Cloudflare, AWS WAF/CloudFront, Fastly or similar)

1. Create the DNS records and certificates for the console, API and app hosts.
2. Put the WAF/DDoS proxy in front. Enable managed rules (OWASP core rules), bot protection
   and a rate rule for `/api/v1/auth/*` (for example 10 requests per minute per IP) and
   login failures.
3. Block request paths that do not belong: only `/api/v1/portal-apps/*` on the app host;
   only the API paths on the API host; no database port exposed.
4. Set request body limits at the edge (for example 6 MB API, 1 MB app host) and timeouts.
5. Keep TLS 1.2/1.3 only, enable HSTS with preload after testing, and redirect HTTP to HTTPS.
6. Enable access logs to the SIEM and alert on 5xx spikes, WAF blocks, login floods and
   canary route hits (`/api/v1/_canary/*`).
7. Test with `curl -I` that headers are present and that an uploaded demo app loads from the
   app host while the console cookie is not sent to it.

## Browser hardening

- API responses send `X-Content-Type-Options`, `X-Frame-Options`, CSP, `Referrer-Policy`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  `X-Permitted-Cross-Domain-Policies` and HSTS in production.
- Uploaded apps are served with `Content-Security-Policy: sandbox ...` (no
  `allow-same-origin`), no external connections and `frame-ancestors` limited to
  `CORS_ORIGINS`.
- Do not add `allow-same-origin` to the app sandbox.
- Trusted Types (`require-trusted-types-for 'script'`) is not enabled because React and
  third-party bundles need separate testing first. Add it in report-only mode at the edge
  and test before enforcing.

## Not verified here

The WAF, DDoS provider, DNS and real certificates are outside this repository and were
not configured or tested. The example nginx file is a template only.
