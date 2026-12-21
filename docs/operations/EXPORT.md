# DEFAULT BANK — Outbound SIEM Export

DEFAULT BANK can export stored security events for an authorised SIEM or log platform in two
formats: **CEF** (Common Event Format) and **JSON Lines**. Export is outbound only. It never
imports or executes external content and never contacts a third party unless syslog forwarding
is explicitly configured and requested.

## 1. Endpoint

`GET /api/v1/export/events`

Roles: **admin** and **auditor** only (`require_auditor`). Viewer and analyst requests get `403`.

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `format` | `cef` or `jsonl` | `jsonl` | Output format. Other values return `422`. |
| `limit` | integer 1–1000 | `100` | Maximum records. Values outside 1–1000 return `422`. |
| `module` | module name | all | Filter by `source_module`. Unknown names return `422`. |
| `min_risk` | number 0–100 | all | Only events with `risk_score >= min_risk`. |
| `forward` | boolean | `false` | Also send the CEF lines to syslog over UDP. Requires `format=cef` and `SYSLOG_HOST`. |

Records are ordered by event timestamp descending (newest first).

Every export writes an audit entry with action `export.events`, actor, role, IP and details:
`format`, `rows`, `limit`, `module`, `min_risk`, `forward` and `syslog`
(`configured`, `sent`, `host`, `port`, optional `error`).

### Examples

```bash
# JSON Lines export (newest 100 events)
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/export/events?format=jsonl"

# CEF export of high-risk transaction events
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/export/events?format=cef&module=transaction&min_risk=70&limit=500"

# CEF export and explicit syslog forwarding (only when SYSLOG_HOST is configured)
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://127.0.0.1:8000/api/v1/export/events?format=cef&forward=true"
```

The response is an attachment (`default-bank-events-YYYY-MM-DD.cef` or `.jsonl`) with
`X-Export-Rows` and `X-Syslog-Forwarded` headers.

Error responses:

- `400` — `forward=true` was requested without `format=cef`.
- `403` — role not allowed.
- `409` — `forward=true` was requested but `SYSLOG_HOST` is not configured.
- `422` — invalid parameter.

## 2. CEF format

Each event becomes one line:

```
CEF:0|DEFAULT BANK|DEFAULT BANK Security Platform|1.0.0|<signatureId>|<name>|<severity>|<extension>
```

- `signatureId`: `rule_id` if present, otherwise `category`.
- `name`: event `title`.
- `severity`: `low` = 3, `medium` = 5, `high` = 7, `critical` = 10.
- Header values escape backslash (`\\`), pipe (`\|`), equals (`\=`) and line breaks (`\n`, `\r`).
- Extension values escape backslash, equals and line breaks.

Extension keys:

| Key | Meaning |
|-----|---------|
| `rt` | Event timestamp as epoch milliseconds |
| `externalId` | Event ID |
| `cat` | Event category |
| `entity_id` | Entity identifier |
| `module` | Source module |
| `risk_score` | Risk score, two decimals |
| `confidence` | Confidence, two decimals |
| `is_synthetic` | `true` for simulation/demo data, `false` for real platform events |
| `investigation_status` | Investigation status |
| `msg` | Event description (truncated to 1024 characters) |

## 3. JSON Lines format

One JSON object per line, keys sorted, no metadata is dropped:

```json
{"category":"login_failure","confidence":0.0,"description":"","entity_id":"user:demo-1","event_id":"...","investigation_status":"new","is_synthetic":true,"metadata":{},"module":"identity","received_at":"...","risk_score":0.0,"rule_id":null,"severity":"low","timestamp":"...","title":"Failed login"}
```

## 4. Opt-in syslog forwarding

Syslog forwarding is **off by default**. Nothing is sent on import or startup. Lines are sent
only when all of these are true:

1. `SYSLOG_HOST` is set (and optionally `SYSLOG_PORT`, default `514`).
2. A caller requests the export with `format=cef&forward=true`.
3. The caller has the admin or auditor role.

Each CEF line is sent as one UDP datagram prefixed with syslog priority `<134>` (facility
`local0`, severity `informational`). The sender uses UDP only; delivery is not acknowledged.
For reliable or encrypted transport, use a local syslog relay that forwards with TLS.

```bash
export SYSLOG_HOST=siem.internal.example
export SYSLOG_PORT=514
```

## 5. Limitations

- UDP syslog has no delivery guarantee and no TLS. Use a relay for reliable or encrypted delivery.
- The `forward` path sends at most `limit` lines (maximum 1000) per request.
- Extension keys are custom readable names rather than a full vendor-specific CEF mapping;
  adjust the SIEM parser mapping if your platform expects different keys.
- Export content includes synthetic demo events when present; `is_synthetic` lets the SIEM
  separate them.
- There is no scheduled push or retry queue; exports happen on request by an authorised user.
