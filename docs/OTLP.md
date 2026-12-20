# Local OTLP/HTTP logs collector

Aperture includes a loopback OTLP/HTTP logs collector that maps standard
GenAI/tool telemetry into schema v2 sessions/actions and appends redacted
records to the same private local spool used by `ship`.

## Run

```bash
# Creates ~/.aperture/otlp.token (mode 0600) if absent; prints no token value.
aperture-sensor collect

# Defaults: --bind 127.0.0.1 --port 4318
# Token file override: --token-file PATH or APERTURE_OTLP_TOKEN_FILE
# Spool directory: --spool-dir DIR (default ~/.aperture/spool)
```

Endpoint for OTLP/HTTP log exporters:

```text
http://127.0.0.1:4318/v1/logs
```

Requests must carry the local bearer token in `Authorization`:

```text
Authorization: Bearer <contents of ~/.aperture/otlp.token>
```

`GET /healthz` is an unauthenticated loopback liveness check only. The
collector refuses non-loopback bind addresses and never logs or returns the
token. Missing, symlinked, or insecure token files fail closed (503 for an
unusable token file; 401 for missing/wrong bearer auth).

Then drain normalized records through the existing sealed ingest endpoint:

```bash
export APERTURE_SERVER_URL=http://127.0.0.1:8788
export APERTURE_TOKEN=<sensor-token>
export APERTURE_INGEST_PUBLIC_KEY=<public-key>
aperture-sensor ship
```

## Wire formats

- `Content-Type: application/json` — OTLP/JSON logs (`resourceLogs` →
  `scopeLogs` → `logRecords` with camelCase AnyValue fields).
- `Content-Type: application/x-protobuf` (or `application/protobuf`) —
  minimal bounded OTLP ExportLogsServiceRequest decoder for the logs subset.
- `Content-Encoding: gzip` (or `x-gzip`) is supported for both formats.
- Other content types/encodings are rejected with 415.

### Bounds

- 4 MiB compressed request body and 4 MiB decompressed payload
- 50 `resourceLogs`, 50 `scopeLogs` per resource, 500 log records per scope,
  2000 mapped log records per request
- 50 attributes per resource/scope/record, 50 array/kvlist values,
  AnyValue nesting depth 6, JSON nesting depth 64
- Oversized bodies return 413; malformed/over-limit payloads return 422.

## Standard telemetry mapping

Recognized telemetry is mapped into the same closed schema v2 vocabulary used
by artifact and hook sources. Unknown/unrecognized log records are skipped and
reported via OTLP `partialSuccess.rejectedLogRecords`.

| Telemetry signal | Schema v2 mapping |
|---|---|
| resource `service.name` / `gen_ai.system` / `gen_ai.provider.name` | session `toolSlug` (slugified, fallback `otlp`) |
| `gen_ai.agent.id` / `gen_ai.agent.name` / `aperture.actor.id` | session `agentId` + event `subAgentId` |
| `gen_ai.conversation.id` / `session.id` / `gen_ai.session.id` | session `externalSessionId` |
| `traceId` fallback | `trace-<hex>` external session ID when no conversation ID exists |
| `gen_ai.parent.conversation.id` / `parent.session.id` | session `parentSessionId` lineage |
| `gen_ai.operation.name = execute_tool` or `gen_ai.tool.name` | tool event: Bash→`command.exec`, Read→`file.read`, Edit/Write→`file.write`, fetch→`network.indicator`, MCP/agents→`tool.call`; result records map to `command.result` / `tool.result` |
| `gen_ai.tool.call.arguments` / `tool.arguments` / `command` | redacted, capped event `input` (bounded lexical classification) |
| `file.path` / `server.address` / `url` attributes | `targetPath` / `targetHost` when present |
| `gen_ai.tool.call.id` / `gen_ai.tool.call.decision` / exit code / duration | `toolCallId` / `decision` / `exitCode` / `durationMs` |
| `gen_ai.operation.name` = `chat`, `text_completion`, `generate_content`, `embeddings`, or inference event names | metadata-only `prompt.user` action with `gen_ai.<operation>` tool name |
| `gen_ai.provider.name` / `gen_ai.system`, request/response model, `gen_ai.usage.input_tokens` / `output_tokens` / cache tokens | session `Turn` (provider/model/usage; no prompt content) |
| `gen_ai.operation.name` = `invoke_agent` / `create_agent` or agent event names | kind `agent`, `tool.call`/`tool.result` |

Event names come from the log record `eventName`, an `event.name` attribute,
or a body string only when it is identifier-like and matches a known event
pattern. Bodies are parsed in memory only and never stored; prompts,
messages, tool argument bodies outside redacted/capped `input`, and raw log
records never enter the spool or server payloads.

## Server-side OTLP ingest bounds

The server endpoint (`POST /api/v1/otlp/v1/logs`) accepts OTLP/JSON only for
the documented `aperture.*` attribute vocabulary, with a 4 MiB body cap and a
total log-record cap (`APERTURE_OTLP_MAX_RECORDS`, default 2,000, max 5,000)
enforced before any database writes; oversized payloads return `413`.
Repeated actor/parent/lineage records in one request aggregate to one
agent/edge upsert. Log bodies are accepted but never stored. See
`docs/VOLUME.md` for all retention/volume controls.

## Storage and privacy

- Normalized session/event records are appended to the private spool
  (`0700` directory, `0600` immutable NDJSON segments) and shipped later via
  `aperture-sensor ship` using the existing ML-KEM-1024 sealed ingest contract.
- Local findings/indicators are not generated by the collector in this slice;
  event records can also be used by `scan --emit` and `case build`.
- Request bodies, log bodies, and unrecognized attributes are never written to
  the spool, state DB, or logs. On-device redaction and 500-char caps apply to
  mapped tool inputs exactly as in artifact/hook scans.
- The collector is loopback-only and requires the per-user mode-0600 token file;
  it does not accept a raw token on the command line.
