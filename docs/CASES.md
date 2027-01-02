# Server investigation cases

The server can create scoped investigation cases from existing server records,
inspect them in the dashboard/API, and export or import signed, metadata-only
portable case bundles compatible with the sensor's `case verify` layout.

## RBAC and scoping

- All case endpoints require bearer authentication.
- Creating or importing cases requires a **human analyst+** principal; sensor
  tokens and viewers are denied.
- Viewers can read/export only cases whose `ownerEmail` matches their own
  email; analysts/admins can see all cases. Requests for another owner return
  404 to avoid existence leakage.
- Case scope is an explicit, bounded set of session IDs (max 200). Creation
  accepts either `sessionIds` or filters (`machine`, `user`, `tool`,
  `from`/`to`), never both. If all selected sessions share one user email,
  that user becomes the case owner; mixed scopes are owned by the creator.
- A case stores metadata/counts and its session scope — not raw prompts,
  transcripts, capture blobs, or signing seeds.

## API

### Create / list

```http
POST /api/v1/cases
Authorization: Bearer <analyst-token>
Content-Type: application/json

{
  "caseId": "case-2026-001",
  "title": "Suspicious shell pipeline",
  "description": "Investigate session tree",
  "sessionIds": ["sess_...", "sess_..."]
}
```

Filters can be used instead of `sessionIds`:

```json
{ "title": "Machine review", "machine": "m_...", "from": "2026-12-01", "to": "2026-12-20" }
```

- `caseId` is optional; `case-YYYYMMDD-<hex>` is generated when omitted.
- `GET /api/v1/cases?status=open|closed&user=...&limit=...&after=...` returns
  keyset-paginated cases (`{ cases, nextCursor? }`).

### Investigation view

- `GET /api/v1/cases/{caseId}` returns the case, `sessionTree` (lineage fields
  `parentSessionId`, `sessionTreeId`, `subAgentId`, action counts), matching
  `findings`, and matching normalized/defanged `indicators`.
- `GET /api/v1/cases/{caseId}/events?limit=...&after=...&session=...` returns
  keyset-paginated action events with `eventType` request/result/permission
  metadata, tool-call IDs, decisions/outcomes, and evidence references
  (`sourcePath`, `sourceRecordIndex`, `sourceRecordSha256`). `session` must be
  part of the case scope. For one event, supply `session` and `eventId`
  together without `after`. A mismatched pair returns an empty events list.

### Signed export

```http
GET /api/v1/cases/{caseId}/export?format=tar.gz   # or format=json
```

Exports require the operational ML-DSA-65 signing seed from the existing
audit/policy key hierarchy (`APERTURE_AUDIT_SIGNING_SEED` or
`APERTURE_POLICY_SIGNING_SEED`); without it exports fail closed with 503.
Every export appends a `case.export` audit-chain entry and updates case export
metadata.

The bundle uses the same directory layout as the sensor case format:

```text
manifest.json          SHA-512 index, case metadata, evidenceMode: none
manifest.json.sig      raw ML-DSA-65 signature over manifest.json bytes
signing.pub            raw ML-DSA-65 public key (listed in manifest)
case.json              case title/description/scope/counts metadata
sessions.ndjson        session headers (no actions)
events.ndjson          normalized action events (redacted/capped inputs)
findings.ndjson        server findings for the scoped sessions/machines
indicators.ndjson      indicators pivoting on scoped sessions
audit.ndjson           case/finding-related audit-chain entries
```

- `evidenceMode` is always `none`; raw/redacted evidence files are never
  copied or accepted from server export.
- `format=json` returns `{ format, caseId, manifest, signature, publicKey,
  files }` with base64 file contents (including exact manifest/signature
  bytes). `format=tar.gz` returns a gzipped tar archive of the same files.
- Extract a tar.gz bundle and verify it offline with the configured public
  key:

```bash
aperture-sensor case verify ./case-export \
  --public-key ./case-signing.pub --require-signature
```

### Import

```http
POST /api/v1/cases/import
Authorization: Bearer <analyst-token>
Content-Type: application/json

{ "files": { "manifest.json": "<base64>", "events.ndjson": "<base64>", ... } }
```

Imports a signed JSON export bundle from the same trust key:

- Requires signing configuration (503 when absent).
- Verifies the manifest schema/tool identity, evidence mode `none`, safe file
  allowlist, SHA-512 digests, byte sizes, NDJSON record counts, public key
  match, and ML-DSA-65 signature before writing anything.
- Rejects tampered files, missing signatures/files, unlisted files, evidence
  files, and invalid record schemas with 422/409.
- Persists imported sessions/actions through the normal dedup persister and
  creates a case with `source: "imported"` owned by the importing analyst;
  imported audit entries are not written into the global audit chain (the
  import itself appends `case.import`).

## Dashboard

The React **Cases** page provides:

- case list with status/owner/counts and keyset "load more"
- analyst/admin case creation form from session IDs or machine/user/tool
  filters (viewers get the read-only list)
- investigation view with hierarchical session tree, request/result/permission
  event timeline, evidence references, indicators, findings, and signed
  `.tar.gz`/`.json` export buttons

### Cross-agent preview

Select **Preview cross-agent activity** to sample the latest 500 case events.
The browser checks a five-minute window by default. Choose 1, 5, 10 or 30
minutes to recheck the sample. A warning indicates older events were omitted.

Each match pairs a child write-class action with the nearest earlier
`untrusted_content` signal from a different agent or subagent in its reported
parent session. Both sessions must share the same owner and machine.
Tied parent candidates and unresolved or cyclic links are skipped.

The preview cites both sessions and events, the elapsed time and any
recorded outcome. A write classification can include a shell command.
Approval alone leaves the outcome unknown. The preview runs on demand
and creates no findings, alerts, holds or policy changes.

### Sessions and events

The timeline shows each event ID and its reported agent and subagent.
Session links stay within the case and require the same owner and machine.
Parent links use the reported `parentSessionId`. A shared tree ID alone
does not establish a parent. Missing parents and cycles are labeled in the
tree and timeline.

Select a signal under **Cited events** to focus its timeline row. An event
outside the loaded pages appears above them until its page loads. Older
findings without citations still appear. Findings tied to a session must
match that session, owner and machine in the case.

## Privacy and verification

- Case bundles include only metadata and existing redacted/capped action
  inputs; no raw prompts, transcripts, log bodies, capture locators, evidence
  files, or signing seeds are included.
- All case metadata mutations (create/import) and signed exports append
  tamper-evident audit-chain entries (`case.create`, `case.import`,
  `case.export`).
- Server signatures use the same PQC hierarchy as policy/audit bundles; no
  classical crypto or HMAC is introduced.
- The sensor verifier accepts both `aperture-sensor` and `aperture-server`
  signed manifests and validates the optional `indicators.ndjson`,
  `audit.ndjson`, and `case.json` entries with the same SHA-512/record-count/
  signature checks.
