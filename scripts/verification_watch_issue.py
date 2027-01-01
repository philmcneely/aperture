#!/usr/bin/env python3
"""Open/update/close the weekly verification evidence watch tracking issue.

Best-effort GitHub API helper (GH_TOKEN/GITHUB_TOKEN). Reads the JSON report
from `sensor/cmd/verification-watch -json`; report content is surface/OS/version
metadata only. API failures print a warning and exit 0 so the scheduled check
still records its artifact.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path

TITLE = "Verification evidence watch: stale evidence, app drift, or failed probes"


def github_request(method: str, path: str, token: str, payload: dict | None = None) -> dict:
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        api + path,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "aperture-verification-watch",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8")) if raw else {}


def build_body(report: dict, run_url: str) -> str:
    stale = report.get("stale") or []
    drift = report.get("appVersionDrift") or []
    failures = report.get("probeFailures") or []
    lines = [
        "Automated weekly verification evidence watch report.",
        "",
        f"- Generated at: `{report.get('generatedAt', '')}`",
        f"- Freshness limit: {report.get('maxAgeDays', '')} days across {report.get('entries', 0)} entries",
        f"- Stale entries: {len(stale)}",
        f"- App major-version drift findings: {len(drift)}",
        f"- Missing app versions: {report.get('missingAppVersion', 0)}",
        f"- Probe failures: {len(failures)}",
        f"- Run: {run_url}",
        "",
    ]
    if failures:
        lines.append("### Failed or missing weekly probes")
        for item in failures[:20]:
            run_id = f" run={item['runId']}" if item.get("runId") else ""
            lines.append(f"- `{item.get('name', '')}`: {item.get('status', '')}{run_id}")
        lines.append("")
    if stale:
        lines.append("### Stale evidence (first 50)")
        for item in stale[:50]:
            lines.append(
                f"- `{item.get('surface', '')}`/{item.get('os', '')}: observed "
                f"{item.get('observedAt', '')} ({item.get('ageDays', '')} days old)"
            )
        if len(stale) > 50:
            lines.append(f"- ... and {len(stale) - 50} more in the run artifact")
        lines.append("")
    if drift:
        lines.append("### App major-version drift (first 30)")
        for item in drift[:30]:
            lines.append(
                f"- `{item.get('surface', '')}`/{item.get('os', '')}: evidence "
                f"{item.get('evidenceVersion', '')} current {item.get('currentVersion', '')}"
            )
        if len(drift) > 30:
            lines.append(f"- ... and {len(drift) - 30} more in the run artifact")
        lines.append("")
    lines.extend([
        "Re-run `cd sensor && go run ./cmd/verification-watch -json` locally, refresh stale evidence",
        "from real-host probe/lab artifacts only, and regenerate coverage with `go run ./cmd/gen-coverage -write`.",
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run-url", default="")
    args = parser.parse_args(argv)
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("::warning::verification watch issue skipped: no GH_TOKEN/GITHUB_TOKEN")
        return 0
    try:
        query = urllib.parse.quote(f'repo:{args.repo} is:issue is:open in:title "{TITLE}"')
        found = github_request("GET", f"/search/issues?q={query}&per_page=20", token)
        existing = None
        for item in found.get("items") or []:
            if item.get("title") == TITLE:
                existing = item.get("number")
                break
        if report.get("ok") is True:
            if existing:
                github_request(
                    "POST",
                    f"/repos/{args.repo}/issues/{existing}/comments",
                    token,
                    {"body": f"Weekly verification evidence watch is OK again ({report.get('generatedAt', '')})."},
                )
                github_request("PATCH", f"/repos/{args.repo}/issues/{existing}", token, {"state": "closed"})
                print(f"verification watch OK: closed issue #{existing}")
            else:
                print("verification watch: OK; no open issue")
            return 0
        body = build_body(report, args.run_url or "(run URL unavailable)")
        if existing:
            github_request("PATCH", f"/repos/{args.repo}/issues/{existing}", token, {"body": body})
            print(f"verification watch: updated issue #{existing}")
        else:
            created = github_request(
                "POST",
                f"/repos/{args.repo}/issues",
                token,
                {"title": TITLE, "body": body},
            )
            print(f"verification watch: opened issue #{created.get('number', '?')}")
    except Exception as exc:
        print(f"::warning::verification watch issue update failed: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
