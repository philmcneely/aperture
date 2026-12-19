# Detection rules

Aperture detection rules use a strict declarative YAML format compiled into a
canonical JSON intermediate representation. The same canonical rule is
evaluated by the Go sensor and TypeScript server; shared fixtures in
`contract/rules/parity.json` keep the semantics aligned.

Rules are observation/detection definitions. `enforce: false` is the default;
an enforce-enabled rule only becomes a blocking input when a signed policy and
a supported synchronous pre-action hook select it.

## Rule file

One file contains one YAML document:

```yaml
id: acme.protected_path_write
version: "1.0"
title: Protected path write
description: A write to a protected account file was requested.
severity: high
tags: [persistence]
enabled: true
enforce: false
match:
  all:
    - field: eventType
      op: eq
      value: file.write
    - field: targetPath
      op: endsWith
      value: /etc/sudoers
```

Required fields:

- `id` — lowercase dot-separated segments (`acme.protected_path_write`)
- `version` — `1..32` characters from `[A-Za-z0-9._-]`; bump when logic changes
- `title`, `severity` (`info|low|medium|high|critical`)
- exactly one of `match` or `sequence`

Optional fields:

- `description` (max 1000 characters)
- `tags` (max 20)
- `enabled` (default `true`; disabled rules are still validated)
- `enforce` (default `false`)
- `denyMessage` — optional single control-free line, max 512 bytes

Unknown fields, duplicate IDs, invalid operators/types, unknown event fields,
invalid regexes, and unbounded sequences fail validation.

## Match conditions

A condition is exactly one of:

- `all: [condition, ...]`
- `any: [condition, ...]`
- `not: condition`
- leaf `{ field, op, value }`

Limits: nesting depth 8, 128 nodes per condition tree, and 32 children per
`all`/`any`.

### Fields

Rule-visible event fields:

`eventId`, `sessionId`, `turnId`, `seq`, `ts`, `toolName`, `kind`,
`toolClass`, `input`, `targetHost`, `targetPath`, `riskSignals`, `eventType`,
`toolCallId`, `subAgentId`, `sourceType`, `sourceRef.sourcePath`,
`sourceRef.recordIndex`, `sourceRef.recordSha256`, `confidence`,
`commandDialect`, `decision`, `exitCode`, `durationMs`, `diffSha256`,
`diffBytes`, `machineId`, `agentId`, `userEmail`.

Missing and null fields behave the same: `exists` is false, and other
operators do not match.

### Operators

| Operator | Value | Behavior |
|---|---|---|
| `eq`, `ne` | matching scalar | scalar equality; missing field never matches |
| `in` | 1–64 matching scalars | field equals any listed value |
| `contains` | string | substring for string fields; membership for string arrays |
| `startsWith`, `endsWith` | non-empty string | string field prefix/suffix |
| `matches` | regex string | RE2/JavaScript shared subset; lookaround, backreferences, inline flags, and possessive quantifiers are rejected |
| `hasAny` | 1–64 strings | string-array field intersects listed values |
| `exists` | boolean | field is present and non-null, or absent |
| `gt`, `gte`, `lt`, `lte` | number | numeric field comparison |

## Sequences

A sequence rule declares 2–8 ordered steps:

```yaml
id: acme.read_then_upload
version: "1.0"
title: Credential read followed by data-bearing network action
severity: critical
tags: [exfiltration, sequence]
enabled: true
enforce: false
sequence:
  withinEvents: 64
  within: 10m
  maxMatches: 1
  steps:
    - field: eventType
      op: eq
      value: file.read
    - field: targetHost
      op: exists
      value: true
```

- Set `withinEvents`, `within` (such as `30s`, `10m`, `2h`), or both.
- `withinEvents` includes the first matching event and must be at least the
  number of steps (maximum 4096).
- Steps match only in order within one supplied event stream/partition.
- `maxMatches` defaults to 1 and is capped at 16.
- Findings cite the ordered event indexes. Enforcement, when supported later,
  can apply only to the final step.

## Companion tests

Place `<rule>_tests.yaml` next to a rule file:

```yaml
ruleId: acme.protected_path_write
cases:
  - name: match-etc-sudoers
    expect: match
    events:
      - eventType: file.write
        targetPath: /etc/sudoers
  - name: ignore-readme
    expect: no_match
    events:
      - eventType: file.read
        targetPath: /etc/sudoers
```

`rules check` loads embedded and operator rules/tests, validates everything,
and runs every companion suite. Operator rules with the same ID as a built-in
replace the built-in and its companion test completely.

## CLI

```bash
# Validate built-ins and operator directories; run companion tests
aperture-sensor rules check
aperture-sensor rules check --rules-dir ./team-rules --json

# List effective enabled rules
aperture-sensor rules list
aperture-sensor rules list --rules-dir ./team-rules --json

# Replay an NDJSON event fixture against the effective catalog
aperture-sensor rules test \
  --fixture events.ndjson \
  --expect acme.protected_path_write

aperture-sensor rules test \
  --fixture benign.ndjson \
  --expect-none
```

`--rules-dir` is repeatable. Directories are walked recursively in path
order; hidden paths and symlinks are skipped. Duplicate rule IDs across
different operator files fail loading. `--no-builtin-rules` evaluates only
operator rules and requires at least one `--rules-dir`.
