#!/usr/bin/env python3
"""Open or update a single tracking issue when path-probe coverage regresses.

Best-effort: missing token/API failures print a warning and exit 0 so a weekly
probe job is not failed by issue bookkeeping. Only template paths, surface
slugs, blockers, and the run URL are sent; no probe stdout/stderr or prompts.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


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
            "User-Agent": "aperture-probe-gap-watch",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8")) if raw else {}


def issue_body(gaps: dict, run_url: str) -> str:
    coverage = gaps.get("coverage") or {}
    deep = gaps.get("deep") or {}
    lines = [
        "Automated weekly path-probe coverage regression report.",
        "",
        f"- OS: `{gaps.get('os', '')}`",
        f"- Path bundles discovered: {coverage.get('discovered', 0)}/{coverage.get('total', 0)}",
        f"- Deep-session eligible surfaces: {len(deep.get('eligible') or [])}",
        f"- Run: {run_url}",
        "",
        "### Regressions",
    ]
    regressions = gaps.get("regressions") or []
    if regressions:
        for item in regressions:
            details = item.get("reason", "")
            if item.get("blocker"):
                details += f" ({item['blocker']})"
            lines.append(f"- `{item.get('surface', '')}`: {details}")
    else:
        lines.append("- none")
    gaps_list = gaps.get("gaps") or []
    if gaps_list:
        lines.extend(["", "### Undiscovered path bundles (informational)", ""])
        for row in gaps_list[:80]:
            lines.append(f"- `{row.get('slug', '')}`: `{row.get('candidates', '')}`")
        if len(gaps_list) > 80:
            lines.append(f"- ... and {len(gaps_list) - 80} more in the run artifact")
    lines.extend(
        [
            "",
            "Update evidence only from real host artifacts; install/auth gaps remain honest partial/unverified statuses.",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gaps", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run-url", default="")
    args = parser.parse_args(argv)

    gaps = json.loads(Path(args.gaps).read_text(encoding="utf-8"))
    if not gaps.get("hasRegressions"):
        print("probe coverage: no regressions; gap issue untouched")
        return 0
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("::warning::probe gap issue skipped: no GH_TOKEN/GITHUB_TOKEN")
        return 0
    title = f"Path probe coverage regression: {gaps.get('os', '')}"
    body = issue_body(gaps, args.run_url or "(run URL unavailable)")
    try:
        query = urllib.parse.quote(f'repo:{args.repo} is:issue is:open in:title "{title}"')
        found = github_request("GET", f"/search/issues?q={query}&per_page=20", token)
        existing = None
        for item in found.get("items") or []:
            if item.get("title") == title:
                existing = item.get("number")
                break
        if existing:
            github_request("PATCH", f"/repos/{args.repo}/issues/{existing}", token, {"body": body})
            print(f"probe coverage regression: updated issue #{existing}")
        else:
            created = github_request(
                "POST",
                f"/repos/{args.repo}/issues",
                token,
                {"title": title, "body": body},
            )
            print(f"probe coverage regression: opened issue #{created.get('number', '?')}")
    except Exception as exc:
        print(f"::warning::probe gap issue update failed: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
