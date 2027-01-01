#!/usr/bin/env python3
"""Open/update/close the path-probe coverage regression tracking issue.

Best-effort: missing token/API failures print a warning and exit 0 so the weekly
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


def issue_title(gaps: dict) -> str:
    return f"Path probe coverage regression: {gaps.get('os', '')}"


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


def sync_issue(
    gaps: dict,
    run_url: str,
    repo: str,
    token: str,
    request=github_request,
) -> None:
    title = issue_title(gaps)
    query = urllib.parse.quote(f'repo:{repo} is:issue in:title "{title}"')
    found = request("GET", f"/search/issues?q={query}&per_page=20", token)
    existing = None
    for item in found.get("items") or []:
        if item.get("title") == title:
            existing = item
            break
    has_regressions = bool(gaps.get("hasRegressions"))
    if not has_regressions:
        if not existing:
            print("probe coverage: no regressions; no tracking issue open")
            return
        number = existing.get("number")
        if existing.get("state") == "closed":
            print(f"probe coverage: no regressions; tracking issue #{number} already closed")
            return
        request(
            "POST",
            f"/repos/{repo}/issues/{number}/comments",
            token,
            {
                "body": (
                    f"Path probe coverage regression cleared for `{gaps.get('os', '')}` "
                    f"({run_url or 'run URL unavailable'})."
                )
            },
        )
        request(
            "PATCH",
            f"/repos/{repo}/issues/{number}",
            token,
            {"state": "closed", "state_reason": "completed"},
        )
        print(f"probe coverage regression cleared: closed issue #{number}")
        return
    body = issue_body(gaps, run_url or "(run URL unavailable)")
    if existing:
        number = existing.get("number")
        payload: dict = {"body": body}
        if existing.get("state") != "open":
            payload["state"] = "open"
        request("PATCH", f"/repos/{repo}/issues/{number}", token, payload)
        action = "reopened" if "state" in payload else "updated"
        print(f"probe coverage regression: {action} issue #{number}")
        return
    created = request(
        "POST",
        f"/repos/{repo}/issues",
        token,
        {"title": title, "body": body},
    )
    print(f"probe coverage regression: opened issue #{created.get('number', '?')}")


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return _selftest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gaps", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--run-url", default="")
    args = parser.parse_args(argv)

    gaps = json.loads(Path(args.gaps).read_text(encoding="utf-8"))
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        if gaps.get("hasRegressions"):
            print("::warning::probe gap issue skipped: no GH_TOKEN/GITHUB_TOKEN")
        else:
            print("probe coverage: no regressions; gap issue untouched")
        return 0
    try:
        sync_issue(gaps, args.run_url, args.repo, token)
    except Exception as exc:
        print(f"::warning::probe gap issue update failed: {type(exc).__name__}: {exc}")
    return 0


def _selftest() -> int:
    title = "Path probe coverage regression: linux"
    base_gaps = {
        "os": "linux",
        "coverage": {"discovered": 4, "total": 10},
        "gaps": [{"slug": "example.sessions", "candidates": "~/.example/sessions"}],
        "regressions": [],
        "hasRegressions": False,
        "deep": {"eligible": ["surface-a"]},
    }
    regression_gaps = dict(
        base_gaps,
        hasRegressions=True,
        regressions=[
            {
                "surface": "missing-surface",
                "reason": "expected-path-not-discovered",
                "blocker": "not-installed",
            }
        ],
    )

    def fake_request(items):
        calls = []

        def request(method, path, token, payload=None):
            calls.append((method, path, payload))
            if method == "GET":
                return {"items": items}
            if method == "POST" and path.endswith("/issues"):
                return {"number": 301}
            return {}

        return calls, request

    calls, request = fake_request(
        [{"number": 214, "title": title, "state": "open"}]
    )
    sync_issue(base_gaps, "https://run/1", "org/repo", "t", request=request)
    assert calls[0][0] == "GET"
    assert calls[1][0] == "POST" and calls[1][1].endswith("/issues/214/comments")
    assert calls[2] == (
        "PATCH",
        "/repos/org/repo/issues/214",
        {"state": "closed", "state_reason": "completed"},
    ), calls

    calls, request = fake_request(
        [{"number": 214, "title": title, "state": "closed"}]
    )
    sync_issue(base_gaps, "https://run/1", "org/repo", "t", request=request)
    assert len(calls) == 1 and calls[0][0] == "GET", calls

    calls, request = fake_request(
        [{"number": 214, "title": title, "state": "closed"}]
    )
    sync_issue(regression_gaps, "https://run/2", "org/repo", "t", request=request)
    patch = [call for call in calls if call[0] == "PATCH"]
    assert len(patch) == 1 and patch[0][1].endswith("/issues/214"), calls
    assert patch[0][2]["state"] == "open"
    assert "missing-surface" in patch[0][2]["body"]
    assert "not-installed" in patch[0][2]["body"]

    calls, request = fake_request([])
    sync_issue(regression_gaps, "https://run/3", "org/repo", "t", request=request)
    posts = [call for call in calls if call[0] == "POST"]
    assert len(posts) == 1 and posts[0][1].endswith("/issues"), calls
    assert posts[0][2]["title"] == title
    assert "missing-surface" in posts[0][2]["body"]

    calls, request = fake_request([])
    sync_issue(base_gaps, "https://run/4", "org/repo", "t", request=request)
    assert len(calls) == 1 and calls[0][0] == "GET", calls

    print("ok: probe gap issue self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
