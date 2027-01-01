#!/usr/bin/env python3
"""Windsurf Cascade post_cascade_response_with_transcript hook recorder.

Installed by scripts/verification-kit/setup-windsurf-transcript-hook.py. Reads
the hook event JSON from stdin (never printed/logged) and writes the Cascade
transcript as JSONL under ~/.windsurf/transcripts/<trajectory-id>.jsonl where
the Aperture windsurf adapter can read it. Bounded and fail-open so a hook
error never disrupts Windsurf.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import uuid
from pathlib import Path

MAX_INPUT_BYTES = 64 * 1024 * 1024
SAFE_ID = re.compile(r"[^A-Za-z0-9._-]+")


def safe_id(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        return ""
    cleaned = SAFE_ID.sub("-", value.strip()).strip(".-")
    return cleaned[:128]


def find_trajectory_id(payload: dict) -> str:
    for key in ("trajectory_id", "trajectoryId", "execution_id", "executionId", "cascade_id", "cascadeId", "id"):
        value = safe_id(payload.get(key))
        if value:
            return value
    nested = payload.get("trajectory")
    if isinstance(nested, dict):
        value = safe_id(nested.get("id") or nested.get("trajectory_id") or nested.get("trajectoryId"))
        if value:
            return value
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"trajectory-{stamp}-{uuid.uuid4().hex[:8]}"


def transcript_lines(payload: dict) -> list[bytes]:
    raw_path = payload.get("transcript_path") or payload.get("transcriptPath")
    if isinstance(raw_path, str) and raw_path.strip():
        try:
            path = Path(raw_path).expanduser()
            if path.is_file() and not path.is_symlink():
                data = path.read_bytes()
                if 0 < len(data) <= MAX_INPUT_BYTES:
                    return data.splitlines()
        except Exception:
            pass

    candidate: object = payload.get("transcript")
    if candidate is None:
        candidate = payload.get("steps")
    if candidate is None:
        candidate = payload.get("events")
    if candidate is None and isinstance(payload.get("cascade_response"), dict):
        cr = payload["cascade_response"]
        for key in ("transcript", "steps", "events", "messages"):
            if key in cr:
                candidate = cr[key]
                break
    if isinstance(candidate, str):
        text = candidate.strip()
        if not text:
            return []
        try:
            parsed = json.loads(text)
        except Exception:
            return [line.encode("utf-8") for line in text.splitlines() if line.strip()][:50000]
        candidate = parsed
    if isinstance(candidate, dict):
        for key in ("steps", "events", "messages", "records", "transcript"):
            nested = candidate.get(key)
            if isinstance(nested, (list, dict, str)):
                if isinstance(nested, list):
                    lines = [json.dumps(item, separators=(",", ":")) for item in nested]
                elif isinstance(nested, dict):
                    lines = [json.dumps(nested, separators=(",", ":"))]
                else:
                    lines = [nested]
                return [line.encode("utf-8") for line in lines if line][:50000]
        return [json.dumps(candidate, separators=(",", ":")).encode("utf-8")]
    if isinstance(candidate, list):
        lines: list[bytes] = []
        for item in candidate[:50000]:
            if isinstance(item, str):
                if item.strip():
                    lines.append(item.encode("utf-8"))
            elif isinstance(item, (dict, list)):
                lines.append(json.dumps(item, separators=(",", ":")).encode("utf-8"))
        return lines
    return []


def capture(payload: dict, transcripts_dir: Path) -> Path | None:
    lines = transcript_lines(payload)
    if not lines:
        return None
    data = b"\n".join(line for line in lines if line.strip()) + b"\n"
    if len(data) > MAX_INPUT_BYTES:
        return None
    if transcripts_dir.is_symlink():
        return None
    transcripts_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(transcripts_dir, 0o700)
    trajectory_id = find_trajectory_id(payload)
    target = transcripts_dir / f"{trajectory_id}.jsonl"
    if target.is_symlink() or (target.exists() and not target.is_file()):
        return None
    tmp = target.with_name(target.name + f".tmp.{os.getpid()}")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o600)
    tmp.replace(target)
    return target


def self_test() -> int:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "transcripts"
        payload = {
            "trajectory_id": "fixture-trajectory",
            "transcript": [
                {"status": "done", "type": "user_input", "timestamp": "2027-01-01T00:00:00Z",
                 "user_input": {"user_response": "Aperture probe: reply OK"}},
                {"status": "done", "type": "planner_response", "timestamp": "2027-01-01T00:00:01Z",
                 "planner_response": {"response": "Aperture probe response."}},
            ],
        }
        target = capture(payload, root)
        assert target == root / "fixture-trajectory.jsonl", target
        lines = target.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2 and json.loads(lines[0])["type"] == "user_input"
        assert oct(target.stat().st_mode & 0o777) == "0o600", oct(target.stat().st_mode & 0o777)
        text_payload = {
            "trajectoryId": "fixture-text",
            "transcript": "\n".join(json.dumps({"type": "user_input", "status": "done"}) for _ in range(2)),
        }
        target2 = capture(text_payload, root)
        assert target2 == root / "fixture-text.jsonl", target2
        assert len(target2.read_text(encoding="utf-8").splitlines()) == 2
        assert capture({"trajectory_id": "empty"}, root) is None
    print("ok: windsurf transcript hook self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transcripts-dir", default="~/.windsurf/transcripts")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if not raw or len(raw) > MAX_INPUT_BYTES:
            return 0
        payload = json.loads(raw.decode("utf-8", "replace"))
        if not isinstance(payload, dict):
            return 0
        transcripts_dir = Path(args.transcripts_dir).expanduser()
        capture(payload, transcripts_dir)
    except Exception as exc:
        # Fail-open and content-free: never echo hook payloads or paths.
        print(f"aperture windsurf transcript hook: ignored error ({type(exc).__name__})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
