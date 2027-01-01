#!/usr/bin/env python3
"""Manual GUI/IDE verification kit capture + evidence importer.

Two modes:
  collect  Run the sensor against an isolated lab profile, validate that the
           expected bundle resolved and at least one session/event row parsed,
           and write a small sanitized lab-evidence JSON (counts, slugs,
           versions, hashes only; never raw scan output or paths).
  import   Validate a lab-evidence JSON (schema, hash, privacy redaction) and
           update sensor/capabilities/verification_evidence.json with
           --write. Never edits generated files; run gen-coverage afterwards.

The manifest generator remains the final validation gate; this script refuses
private absolute paths, emails, tokens, raw prompts, or unknown fields.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent
REPO_ROOT = KIT_DIR.parents[1]
DEFAULT_MANIFEST = REPO_ROOT / "sensor" / "capabilities" / "verification_evidence.json"
CHECKLISTS = KIT_DIR / "checklists.json"

ALLOWED_DOC_KEYS = {
    "schemaVersion", "surface", "os", "status", "evidenceKind", "appVersion",
    "observedAt", "source", "observedPaths", "notes", "eligibleForVerified",
    "capability", "parse", "evidenceSha256",
}
PAYLOAD_KEYS = sorted(ALLOWED_DOC_KEYS - {"evidenceSha256"})

APP_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+()/-]{0,63}$")
PATH_TEMPLATE_RE = re.compile(r"^[A-Za-z0-9~%$./_{}<>:*,+|\\ -]+$")
DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
PRIVATE_UNIX_RE = re.compile(r"(^|[^a-zA-Z0-9])/(?:Users|home|private/(?:var|tmp|etc))/", re.I)
PRIVATE_WIN_RE = re.compile(r"[a-zA-Z]:\\Users\\", re.I)
FILE_URL_RE = re.compile(r"\bfile://", re.I)
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.I)
TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[a-z0-9]{20,}\b|\bgithub_pat_[a-z0-9_]{20,}\b|"
    r"\bAKIA[0-9A-Z]{16}\b|\bsk-[a-z0-9_-]{20,}\b|\bxox[abprs]-[a-z0-9-]{10,}\b|"
    r"\bAIza[0-9A-Za-z_-]{20,}\b",
    re.I,
)
BEARER_RE = re.compile(r"\bBearer\s+[a-z0-9._~+/-]{16,}", re.I)
SECRET_ASSIGN_RE = re.compile(r"\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*[\"']?[a-z0-9._~+/-]{12,}", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")

MAX_NOTES = 600
MAX_PATHS = 16


def fail(msg: str) -> "None":
    raise ValueError(msg)


def check_privacy(field: str, value: str) -> None:
    if any(ch in value for ch in "\r\n\t"):
        fail(f"{field} contains control characters")
    if EMAIL_RE.search(value):
        fail(f"{field} contains an email address")
    if PRIVATE_UNIX_RE.search(value) or PRIVATE_WIN_RE.search(value) or FILE_URL_RE.search(value):
        fail(f"{field} contains a private absolute path or file URL")
    if PEM_RE.search(value):
        fail(f"{field} contains a private key marker")
    if TOKEN_RE.search(value) or BEARER_RE.search(value) or SECRET_ASSIGN_RE.search(value) or JWT_RE.search(value):
        fail(f"{field} contains secret-shaped material")


def validate_observed_path(path: str) -> None:
    if not path or len(path) > 256:
        fail("path template must be 1..256 chars")
    if ".." in path:
        fail(f"path template {path!r} contains traversal")
    if path.startswith("/") or path.startswith("\\") or DRIVE_ABS_RE.match(path):
        fail(f"path template {path!r} must be relative or home/env-rooted")
    if not PATH_TEMPLATE_RE.match(path):
        fail(f"path template {path!r} contains disallowed characters")
    if not (path.startswith("~") or path.startswith("$") or path.startswith("%") or
            path.startswith("<") or path.startswith("{")):
        fail(f"path template {path!r} must begin with a redacted root placeholder")
    check_privacy("observedPaths", path)


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def payload_hash(doc: dict) -> str:
    payload = {key: doc.get(key) for key in PAYLOAD_KEYS}
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def sensor_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
        "XAI_API_KEY", "MISTRAL_API_KEY", "META_API_KEY", "MODEL_API_KEY",
        "DEEPSEEK_API_KEY", "GITHUB_TOKEN", "GH_TOKEN",
    ):
        env.pop(key, None)
    home_str = str(home)
    env["HOME"] = home_str
    env["USERPROFILE"] = home_str
    env["APPDATA"] = str(home / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    return env


def run_sensor(sensor: Path, args: list[str], env: dict[str, str], timeout: int = 120) -> object:
    proc = subprocess.run(
        [str(sensor), *args],
        cwd=env["HOME"],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise ValueError(f"sensor {' '.join(args)} exited {proc.returncode}")
    return json.loads((proc.stdout or b"{}").decode("utf-8", "replace"))


def load_capabilities(sensor: Path, env: dict[str, str]) -> dict[str, dict]:
    caps = run_sensor(sensor, ["capabilities", "--json"], env)
    out: dict[str, dict] = {}
    if isinstance(caps, list):
        for cap in caps:
            if isinstance(cap, dict) and isinstance(cap.get("agent"), str):
                out[cap["agent"]] = cap
    return out


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def collect(args: argparse.Namespace) -> int:
    sensor = Path(args.sensor).resolve()
    home = Path(args.home).resolve()
    if not sensor.exists():
        raise ValueError(f"sensor binary not found: {sensor}")
    if not home.is_dir():
        raise ValueError(f"lab HOME directory not found: {home}")
    env = sensor_env(home)
    caps = load_capabilities(sensor, env)
    cap = caps.get(args.surface)
    if not cap:
        raise ValueError(f"unknown surface {args.surface!r}; see scripts/verification-kit/checklists.json")
    adapters = set(cap.get("adapters") or [args.surface])
    expected_bundles = set(cap.get("pathBundles") or [])
    paths = run_sensor(sensor, ["paths", "--json"], env)
    discovered = sorted({row.get("slug", "") for row in paths if isinstance(row, dict) and row.get("slug")})
    expected_found = bool(expected_bundles.intersection(discovered))
    batch = run_sensor(sensor, ["scan", "--json"], env, timeout=180)
    parsed_sessions = parsed_turns = parsed_actions = 0
    for session in (batch.get("sessions") or []) if isinstance(batch, dict) else []:
        slug = (session.get("attribution") or {}).get("toolSlug", "")
        if adapters and slug not in adapters:
            continue
        parsed_sessions += 1
        parsed_turns += len(session.get("turns") or [])
        parsed_actions += len(session.get("actions") or [])
    timeline = run_sensor(sensor, ["timeline", "--path", str(home), "--format", "json"], env, timeout=180)
    timeline_sessions = timeline.get("sessions") if isinstance(timeline, dict) else []
    timeline_sessions = timeline_sessions if isinstance(timeline_sessions, list) else []
    timeline_events = 0
    for item in timeline_sessions:
        if isinstance(item, dict) and isinstance(item.get("events"), list):
            timeline_events += len(item["events"])

    observed_paths = list(args.observed_path or [])
    if not observed_paths:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8")) if Path(args.manifest).exists() else {}
        existing = next((e for e in manifest.get("entries", [])
                         if e.get("surface") == args.surface and e.get("os") == args.os), None)
        if existing:
            observed_paths = list(existing.get("observedPaths") or [])
    if not observed_paths:
        raise ValueError("pass --observed-path with at least one redacted path template")
    for path in observed_paths:
        validate_observed_path(path)
    if len(observed_paths) > MAX_PATHS:
        raise ValueError(f"at most {MAX_PATHS} observed paths allowed")

    blockers = []
    if not expected_found:
        blockers.append(f"expected bundle not discovered (expected one of {sorted(expected_bundles)})")
    if parsed_sessions < 1 or (parsed_turns + parsed_actions) < 1:
        blockers.append("no parsed session/event row in sensor scan")
    if args.surface == "windsurf" and not any(bundle.startswith("windsurf") for bundle in discovered):
        blockers.append("windsurf transcript root not discovered; install the Cascade transcript hook first")
    if blockers:
        for blocker in blockers:
            print(f"::warning::manual lab capture blocked: {args.surface}: {blocker}", file=sys.stderr)
        return 1

    app_version = args.app_version.strip() if args.app_version else "unrecorded"
    if not APP_VERSION_RE.match(app_version):
        raise ValueError("--app-version must match version/placeholder syntax (1..64 chars)")
    observed_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    notes = (
        f"Manual verification lab captured on a real {args.os} host with an isolated profile "
        f"(checklist scripts/verification-kit/checklists.json#{args.surface}); sensor discovered "
        f"{len(set(discovered) & expected_bundles)}/{len(expected_bundles)} expected bundle(s) and "
        f"parsed {parsed_sessions} session(s)/{parsed_turns} turn(s)/{parsed_actions} action(s). "
        "Raw scan/timeline output, prompts, transcripts, and absolute paths were not persisted."
    )
    if len(notes) > MAX_NOTES:
        notes = notes[:MAX_NOTES]
    check_privacy("notes", notes)
    doc = {
        "schemaVersion": 2,
        "surface": args.surface,
        "os": args.os,
        "status": "verified",
        "evidenceKind": "real-host-session",
        "appVersion": app_version,
        "observedAt": observed_at,
        "source": "manual-lab",
        "observedPaths": observed_paths,
        "notes": notes,
        "eligibleForVerified": True,
        "capability": {
            "expectedBundles": sorted(expected_bundles),
            "discoveredBundles": sorted(set(discovered) & expected_bundles),
        },
        "parse": {
            "parsedSessions": parsed_sessions,
            "parsedTurns": parsed_turns,
            "parsedActions": parsed_actions,
            "timelineSessions": len(timeline_sessions),
            "timelineEvents": timeline_events,
        },
    }
    doc["evidenceSha256"] = payload_hash(doc)
    out_path = Path(args.output) if args.output else Path(f"lab-evidence-{args.surface}-{args.os}.json")
    write_private(out_path, json.dumps(doc, indent=2, sort_keys=True) + "\n")
    print(f"captured sanitized manual-lab evidence: {out_path} sha256={doc['evidenceSha256'][:16]} eligible=true")
    return 0


def validate_document(doc: object) -> dict:
    if not isinstance(doc, dict):
        fail("evidence document must be a JSON object")
    unknown = set(doc) - ALLOWED_DOC_KEYS
    if unknown:
        fail(f"evidence document has unknown/raw fields: {sorted(unknown)}")
    missing = set(PAYLOAD_KEYS) - set(doc)
    if missing:
        fail(f"evidence document missing fields: {sorted(missing)}")
    if doc["schemaVersion"] != 2:
        fail("evidence schemaVersion must be 2")
    if doc["eligibleForVerified"] is not True:
        fail("evidence document is not eligible for verified status")
    if doc["status"] != "verified" or doc["evidenceKind"] != "real-host-session" or doc["source"] != "manual-lab":
        fail("manual evidence must be status=verified, evidenceKind=real-host-session, source=manual-lab")
    if doc["os"] not in ("darwin", "linux", "windows"):
        fail("evidence OS must be darwin, linux, or windows")
    if not isinstance(doc["surface"], str) or not doc["surface"]:
        fail("evidence surface required")
    if not isinstance(doc["appVersion"], str) or not APP_VERSION_RE.match(doc["appVersion"]):
        fail("invalid appVersion")
    try:
        dt.datetime.fromisoformat(doc["observedAt"].replace("Z", "+00:00"))
    except Exception:
        fail("observedAt must be RFC3339")
    if not isinstance(doc["observedPaths"], list) or not doc["observedPaths"] or len(doc["observedPaths"]) > MAX_PATHS:
        fail("observedPaths must contain 1..16 templates")
    for path in doc["observedPaths"]:
        validate_observed_path(str(path))
    if not isinstance(doc["notes"], str) or len(doc["notes"]) > MAX_NOTES:
        fail("notes must be <= 600 chars")
    check_privacy("notes", doc["notes"])
    parse = doc["parse"]
    if not isinstance(parse, dict) or not isinstance(parse.get("parsedSessions"), int) or parse["parsedSessions"] < 1:
        fail("parse.parsedSessions must be at least 1")
    if not isinstance(parse.get("parsedTurns"), int) or not isinstance(parse.get("parsedActions"), int) or \
            parse["parsedTurns"] + parse["parsedActions"] < 1:
        fail("parse must include at least one parsed turn or action")
    expected = payload_hash(doc)
    if doc.get("evidenceSha256") != expected:
        fail("evidenceSha256 mismatch (document was modified after capture)")
    return doc


def do_import(args: argparse.Namespace) -> int:
    doc = validate_document(json.loads(Path(args.evidence).read_text(encoding="utf-8")))
    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        fail("manifest entries missing")
    entry = next((e for e in entries if e.get("surface") == doc["surface"] and e.get("os") == doc["os"]), None)
    if entry is None:
        fail(f"manifest has no entry for {doc['surface']}/{doc['os']}")
    artifact_ref = f"manual-lab:{doc['evidenceSha256'][:16]}"
    run_id = "manual-lab-" + re.sub(r"[^0-9A-Za-z]", "", doc["observedAt"])[:20]
    updated = dict(entry)
    updated.update({
        "status": "verified",
        "evidenceKind": "real-host-session",
        "appVersion": doc["appVersion"],
        "observedAt": doc["observedAt"],
        "source": "manual-lab",
        "artifactRef": artifact_ref,
        "runId": run_id,
        "observedPaths": doc["observedPaths"],
        "notes": doc["notes"],
    })
    updated.pop("bundleJustification", None)
    if not args.write:
        print(json.dumps({"surface": doc["surface"], "os": doc["os"], "wouldUpdate": {
            "status": updated["status"], "artifactRef": artifact_ref, "runId": run_id,
            "observedPaths": updated["observedPaths"],
        }}, indent=2))
        print("dry-run: pass --write to update the manifest")
        return 0
    entry.clear()
    entry.update(updated)
    write_private(manifest_path, json.dumps(manifest, indent=2) + "\n")
    print(f"updated {doc['surface']}/{doc['os']} -> verified (manual-lab:{doc['evidenceSha256'][:16]})")
    print("next: cd sensor && go run ./cmd/gen-coverage -write")
    return 0


def list_checklists() -> int:
    data = json.loads(CHECKLISTS.read_text(encoding="utf-8"))
    for item in data.get("surfaces", []):
        print(f"{item['surface']:18} {item['title']} [{', '.join(item.get('os', []))}]")
    return 0


def self_test() -> int:
    good = {
        "schemaVersion": 2,
        "surface": "vscode",
        "os": "darwin",
        "status": "verified",
        "evidenceKind": "real-host-session",
        "appVersion": "1.99.0",
        "observedAt": "2027-01-01T00:00:00Z",
        "source": "manual-lab",
        "observedPaths": ["~/Library/Application Support/Code/User/workspaceStorage"],
        "notes": "Synthetic self-test fixture only.",
        "eligibleForVerified": True,
        "capability": {"expectedBundles": ["vscode.workspaceStorage"], "discoveredBundles": ["vscode.workspaceStorage"]},
        "parse": {"parsedSessions": 1, "parsedTurns": 1, "parsedActions": 0, "timelineSessions": 1, "timelineEvents": 1},
    }
    good["evidenceSha256"] = payload_hash(good)
    validate_document(good)
    tampered = dict(good, notes="tampered")
    try:
        validate_document(tampered)
        raise AssertionError("tampered document must fail")
    except ValueError:
        pass
    for bad in (
        dict(good, observedPaths=["/Users/alice/.config/Code"]),
        dict(good, notes="contact alice@example.com"),
        dict(good, notes="token ghp_" + "a" * 36),
    ):
        bad["evidenceSha256"] = payload_hash(bad)
        try:
            validate_document(bad)
            raise AssertionError("privacy violation must fail")
        except ValueError:
            pass
    try:
        validate_document(dict(good, rawScanOutput="secret"))
        raise AssertionError("unknown field must fail")
    except ValueError:
        pass
    print("ok: verification-kit importer self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    collect_p = sub.add_parser("collect", help="capture sanitized lab evidence from an isolated profile")
    collect_p.add_argument("--surface", required=True)
    collect_p.add_argument("--os", required=True, choices=["darwin", "linux", "windows"])
    collect_p.add_argument("--home", required=True)
    collect_p.add_argument("--sensor", required=True)
    collect_p.add_argument("--app-version", default="unrecorded")
    collect_p.add_argument("--observed-path", action="append", default=[])
    collect_p.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    collect_p.add_argument("--output", default="")
    import_p = sub.add_parser("import", help="validate and optionally apply a lab-evidence JSON to the manifest")
    import_p.add_argument("--evidence", required=True)
    import_p.add_argument("--manifest", default=str(DEFAULT_MANIFEST))
    import_p.add_argument("--write", action="store_true")
    sub.add_parser("list", help="print available surface checklists")
    sub.add_parser("self-test", help="run importer validation/privacy self-test")
    args = parser.parse_args(argv)
    if args.command == "collect":
        return collect(args)
    if args.command == "import":
        return do_import(args)
    if args.command == "list":
        return list_checklists()
    if args.command == "self-test":
        return self_test()
    parser.print_help()
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
