# Derived indicators

Aperture extracts normalized, defanged indicators from redacted action events
and exposes them as local record-stream entries and as a server-derived table
with API, export, and dashboard views.

## Types and normalization

| Type | Normalized/defanged example |
|---|---|
| `domain` | `example[.]com` |
| `url` | `hxxps://example[.]com/path` |
| `ipv4` | `8[.]8[.]8[.]8` |
| `ipv6` | `2001:4860:4860::8888` |
| `email` | `alice[@]example[.]com` |
| `hash` | lowercase 32/40/64/128-char hex digest |

Privacy and noise controls:

- URLs have userinfo (`user:password@`) removed, queries and fragments dropped,
  default ports removed, schemes defanged (`http` → `hxxp`, `https` → `hxxps`),
  and paths bounded/redacted. URL spans are removed before scanning other
  observable types so credentials in userinfo or queries cannot leak as
  emails/hashes.
- Loopback, RFC1918/private, link-local, shared CGNAT, multicast, unspecified,
  and broadcast addresses are suppressed. Local-only domains (`.local`,
  `.localhost`, `.internal`, `.home.arpa`, `.lan`, `.corp`) and file-like TLDs
  are ignored.
- Each action event deduplicates values across input, target host/path, and
  diff hash; event inputs are already redacted and capped on device.
- Extraction caps cardinality at **500 indicators per run** and sample pivots
  at **5 per indicator** (both sensor records and server persistence).
- No raw prompt text, log bodies, URL userinfo/query strings, or raw secrets
  are persisted.

## Sensor CLI and records

```bash
aperture-sensor scan --emit indicators
aperture-sensor scan --emit indicators --output indicators.ndjson
aperture-sensor scan --emit all --output records.ndjson
```

`indicator` is a versioned record type in the local record stream (see
`docs/RECORDS.md`). Each record payload carries `type`, `value`, `count`,
`firstSeen`, `lastSeen`, and bounded `pivots` (`eventId`, `sessionId`,
`agentId`, `subAgentId`, `toolSlug`, `machineId`). `scan --emit all` includes
indicator records; `case build` ignores indicator/summary/enforcement metadata
and retains session/event/finding records. Spool shipping sends normalized
session/event records; the server derives its indicator table from those
actions.

## Server-derived index

During sealed batch persistence, the server runs the same normalization rules
over newly inserted action events (replays/duplicate event ids do not inflate
counts) and upserts into the `indicators` table:

- deterministic id from machine + owner email + type + value
- `count`, `firstSeenAt`, `lastSeenAt`
- bounded `samplePivots` (event/session/agent/tool/machine references)
- owner email/machine columns for viewer row-scoping

### API and export

`GET /api/v1/indicators` (bearer auth; viewers pinned to their own rows):

- filters: `type`, `value` (literal substring), `machine`, `session`, `agent`,
  `user`, `from`/`to` (UTC days)
- keyset pagination: `?limit=1..500&after=<cursor>` (returns `nextCursor`)
- returns `{ indicators: [...], nextCursor? }`

The export registry includes the `indicators` dataset (`format=csv|json`),
row-scoped to the viewer's email; the dashboard **Indicators** page shows the
same table with filters, pivot samples, and CSV/JSON export buttons.

### Pivots

Sample pivots let analysts pivot from an indicator to the source actions,
sessions, agents, and machines without storing full inputs:

```json
{
  "type": "domain",
  "value": "example[.]com",
  "count": 2,
  "firstSeen": "2026-12-20T10:00:01Z",
  "lastSeen": "2026-12-20T10:00:02Z",
  "pivots": [
    {
      "eventId": "evt_…",
      "sessionId": "sess_…",
      "agentId": "claude-code:default",
      "toolSlug": "claude-code",
      "machineId": "m_…"
    }
  ]
}
```
