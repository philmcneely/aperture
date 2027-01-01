#!/usr/bin/env python3
"""Install/remove the marker-owned Windsurf Cascade transcript hook.

Writes ~/.codeium/windsurf/hooks.json (or --hooks PATH) with a single
post_cascade_response_with_transcript command that records transcripts under
~/.windsurf/transcripts for the Aperture manual verification lab. Preserves
foreign hooks/config, refuses malformed JSON, and is idempotent/reversible.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MARKER = "Aperture manual verification transcript hook"
EVENT = "post_cascade_response_with_transcript"
HELPER = Path(__file__).resolve().with_name("windsurf-transcript-hook.py")


def default_hooks_path() -> Path:
    return Path.home() / ".codeium" / "windsurf" / "hooks.json"


def default_transcripts_dir() -> Path:
    return Path.home() / ".windsurf" / "transcripts"


def load_hooks(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "hooks": {}}
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"hooks path must be a regular non-symlink file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("hooks config must contain a JSON object")
    hooks = data.get("hooks")
    if hooks is None:
        data["hooks"] = {}
    elif not isinstance(hooks, dict):
        raise ValueError("hooks config 'hooks' must be an object")
    entries = data["hooks"].get(EVENT)
    if entries is not None and not isinstance(entries, list):
        raise ValueError(f"hooks.{EVENT} must be an array")
    return data


def write_hooks(path: Path, doc: dict, dry_run: bool) -> None:
    text = json.dumps(doc, indent=2) + "\n"
    if dry_run:
        print(text, end="")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = path.with_name(path.name + ".aperture-manual.bak")
    if path.exists() and not backup.exists():
        backup.write_bytes(path.read_bytes())
        os.chmod(backup, 0o600)
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    tmp.write_text(text, encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def command_for(python: str, transcripts_dir: Path) -> str:
    helper = str(HELPER)
    target = str(transcripts_dir.expanduser())
    for value in (python, helper, target):
        if '"' in value or "\n" in value or "\r" in value:
            raise ValueError("hook paths must not contain double quotes or control characters")
    return f'{python} "{helper}" --transcripts-dir "{target}"'


def is_ours(entry: object) -> bool:
    return isinstance(entry, dict) and entry.get("aperture_manual_hook") == MARKER


def apply_hook(hooks_path: Path, transcripts_dir: Path, python: str, dry_run: bool) -> bool:
    doc = load_hooks(hooks_path)
    entries = list(doc["hooks"].get(EVENT) or [])
    kept = [entry for entry in entries if not is_ours(entry)]
    command = command_for(python, transcripts_dir)
    # Ownership marker kept in a JSON key so foreign command text is never matched.
    new_entry = {"command": command, "show_output": False, "aperture_manual_hook": MARKER}
    kept.append(new_entry)
    changed = kept != entries
    doc["hooks"][EVENT] = kept
    if changed or dry_run:
        write_hooks(hooks_path, doc, dry_run)
    return changed


def remove_hook(hooks_path: Path, dry_run: bool) -> bool:
    if not hooks_path.exists():
        return False
    doc = load_hooks(hooks_path)
    entries = list(doc["hooks"].get(EVENT) or [])
    kept = [entry for entry in entries if not is_ours(entry)]
    changed = kept != entries
    if changed:
        doc["hooks"][EVENT] = kept
        write_hooks(hooks_path, doc, dry_run)
    return changed


def status(hooks_path: Path, transcripts_dir: Path) -> int:
    try:
        doc = load_hooks(hooks_path)
    except Exception as exc:
        print(f"hooks: invalid ({type(exc).__name__})")
        return 1
    entries = doc["hooks"].get(EVENT) or []
    installed = any(is_ours(entry) for entry in entries)
    print(f"hooks file: {hooks_path}")
    print(f"transcript directory: {transcripts_dir.expanduser()}")
    print(f"installed: {'yes' if installed else 'no'}")
    return 0


def self_test() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        hooks = root / "hooks.json"
        transcripts = root / "transcripts"
        hooks.write_text(json.dumps({
            "version": 1,
            "hooks": {EVENT: [{"command": "echo foreign", "show_output": True}]},
        }), encoding="utf-8")
        assert apply_hook(hooks, transcripts, sys.executable, False) is True
        assert apply_hook(hooks, transcripts, sys.executable, False) is False
        doc = json.loads(hooks.read_text(encoding="utf-8"))
        entries = doc["hooks"][EVENT]
        assert len(entries) == 2
        assert any(e.get("command") == "echo foreign" for e in entries)
        ours = [e for e in entries if is_ours(e)]
        assert len(ours) == 1 and str(transcripts) in ours[0]["command"]
        assert oct(hooks.stat().st_mode & 0o777) == "0o600"
        assert remove_hook(hooks, False) is True
        doc = json.loads(hooks.read_text(encoding="utf-8"))
        assert doc["hooks"][EVENT] == [{"command": "echo foreign", "show_output": True}]
    print("ok: windsurf transcript hook setup self-test passed")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hooks", default=str(default_hooks_path()))
    parser.add_argument("--transcripts-dir", default=str(default_transcripts_dir()))
    parser.add_argument("--python", default="python3")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    hooks_path = Path(args.hooks).expanduser()
    transcripts_dir = Path(args.transcripts_dir).expanduser()
    if args.status:
        return status(hooks_path, transcripts_dir)
    try:
        if args.uninstall:
            changed = remove_hook(hooks_path, args.dry_run)
            print("windsurf transcript hook removed" if changed else "windsurf transcript hook not installed")
        else:
            changed = apply_hook(hooks_path, transcripts_dir, args.python, args.dry_run)
            if args.dry_run:
                print("# dry-run: no files written")
            elif changed:
                print(f"windsurf transcript hook installed in {hooks_path}")
                print(f"transcripts will be written under {transcripts_dir}")
                print("restart Windsurf, run one Cascade prompt, then capture with import_evidence.py")
            else:
                print("windsurf transcript hook already installed")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
