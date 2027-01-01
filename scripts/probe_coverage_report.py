#!/usr/bin/env python3
"""Build the path-probe coverage report and regression/gap delta artifact.

Combines the discovered path bundles, sensor path registry, capability path
mapping, verification evidence manifest, probe home tree, and deep-session
probe report. Output contains template paths and surface slugs only (no
runtime private paths).

Regression rules:
- Probe-derived bundles found by either the shallow seed probe or a bounded
  deep-session probe home count as discovered.
- A ``partial`` manifest entry regresses only when neither any declared path
  bundle resolves nor any recorded ``observedPaths`` template (for example a
  root directory observed before a session exists) is present in the shallow
  probe tree.
- A ``verified`` manifest entry regresses when a probe-derived expected
  bundle is missing, or when a deep probe exited 0, contacted the model stub,
  and parsed no session/turn/action row.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

_MAX_TEMPLATE_DEPTH = 32


def read_json(path: str):
    data = Path(path).read_text(encoding="utf-8-sig")
    return json.loads(data)


def _norm_path(path: str) -> str:
    return path.replace("\\", "/").rstrip("/")


class ProbeTree:
    """Matched probe-home paths without retaining raw paths in outputs."""

    def __init__(self, tree, os_name: str):
        self.os = os_name
        self.windows = os_name == "windows"
        self.home = ""
        self.prefixes: set[str] = set()
        if isinstance(tree, dict):
            home = tree.get("home")
            if isinstance(home, str) and home.strip():
                self.home = _norm_path(home.strip())
            entries = list(tree.get("dirs") or []) + list(tree.get("files") or [])
        elif isinstance(tree, list):
            entries = tree
        else:
            entries = []
        for raw in entries:
            if not isinstance(raw, str) or not raw.strip():
                continue
            path = _norm_path(raw.strip())
            if self.windows and not self.home:
                match = re.match(r"^([A-Za-z]:/Users/[^/]+)(?:/|$)", path, re.I)
                if match:
                    self.home = match.group(1)
            self._add_prefixes(path)

    def _key(self, path: str) -> str:
        return path.lower() if self.windows else path

    def _add_prefixes(self, path: str) -> None:
        key = self._key(path)
        while key and key not in self.prefixes:
            self.prefixes.add(key)
            if "/" not in key:
                break
            key = key.rsplit("/", 1)[0]

    def expand(self, template: str) -> str:
        value = template.strip()
        if not value:
            return ""
        depth = 0
        while depth < _MAX_TEMPLATE_DEPTH:
            match = re.search(r"\$\{([^{}]*)\}", value)
            if not match:
                break
            expr = match.group(1)
            if ":-" in expr:
                _var, default = expr.split(":-", 1)
                resolved = default
            else:
                resolved = ""
            value = value[: match.start()] + resolved + value[match.end() :]
            depth += 1
        if self.home:
            value = re.sub(
                re.escape("%USERPROFILE%"),
                lambda _m: self.home,
                value,
                flags=re.I,
            )
            value = re.sub(
                re.escape("%APPDATA%"),
                lambda _m: self.home + "/AppData/Roaming",
                value,
                flags=re.I,
            )
            value = re.sub(
                re.escape("%LOCALAPPDATA%"),
                lambda _m: self.home + "/AppData/Local",
                value,
                flags=re.I,
            )
        if value.startswith("~"):
            if not self.home:
                return ""
            value = self.home + value[1:]
        value = _norm_path(value)
        while "//" in value:
            value = value.replace("//", "/")
        return value

    def exists(self, template: str) -> bool:
        if not isinstance(template, str) or not template:
            return False
        expanded = self.expand(template)
        if not expanded:
            return False
        return self._key(expanded) in self.prefixes


def build_outputs(
    os_name: str,
    found,
    registry,
    capabilities,
    manifest,
    deep,
    tree,
) -> tuple[list, dict]:
    oskey = "win32" if os_name == "windows" else os_name
    found_slugs = {
        item.get("slug")
        for item in found
        if isinstance(item, dict) and item.get("slug")
    }

    deep_rows: dict[str, dict] = {}
    deep_bundle_slugs: set[str] = set()
    if isinstance(deep, dict):
        for row in deep.get("profiles") or []:
            if not isinstance(row, dict) or not isinstance(row.get("surface"), str):
                continue
            deep_rows[row["surface"]] = row
            for bundle in row.get("discoveredBundles") or []:
                if isinstance(bundle, str) and bundle:
                    deep_bundle_slugs.add(bundle)
    bundles_discovered = found_slugs | deep_bundle_slugs
    probe_tree = ProbeTree(tree, os_name)

    report = []
    for bundle in registry:
        if not isinstance(bundle, dict):
            continue
        candidates = (bundle.get("candidates") or {}).get(oskey) or []
        if not candidates:
            continue
        report.append(
            {
                "slug": bundle.get("slug", ""),
                "candidates": "; ".join(candidates),
                "discovered": bundle.get("slug") in bundles_discovered,
            }
        )
    gaps = [row for row in report if not row["discovered"]]
    coverage = {"discovered": len(report) - len(gaps), "total": len(report)}

    cap_by_agent = {}
    for cap in capabilities:
        if isinstance(cap, dict) and isinstance(cap.get("agent"), str):
            cap_by_agent[cap["agent"]] = cap

    regressions = []
    manifest_surfaces = []
    for entry in manifest.get("entries") or []:
        if not isinstance(entry, dict) or entry.get("os") != os_name:
            continue
        surface = entry.get("surface", "")
        status = entry.get("status", "")
        if status not in ("verified", "partial"):
            continue
        manifest_surfaces.append(surface)
        expected_bundles = (cap_by_agent.get(surface) or {}).get("pathBundles") or []
        # Baseline manual-lab verified GUI entries are not expected in a clean
        # headless probe home; probe-derived partial/verified entries are.
        probe_derived = status == "partial" or entry.get("source") in (
            "unix-probe",
            "windows-probe",
        )
        if probe_derived and expected_bundles:
            bundle_found = any(slug in bundles_discovered for slug in expected_bundles)
            observed_found = False
            if status == "partial":
                observed_found = any(
                    probe_tree.exists(path)
                    for path in entry.get("observedPaths") or []
                )
            if not bundle_found and not observed_found:
                item = {
                    "surface": surface,
                    "expectedStatus": status,
                    "reason": "expected-path-not-discovered",
                    "expectedBundles": expected_bundles,
                }
                row = deep_rows.get(surface)
                if row and row.get("blocker"):
                    item["blocker"] = row.get("blocker", "")
                regressions.append(item)
        if status == "verified":
            row = deep_rows.get(surface)
            if (
                row
                and row.get("attempted") is True
                and row.get("exitCode") == 0
                and row.get("stubRequests", 0) > 0
                and row.get("parsedSessions", 0) == 0
            ):
                regressions.append(
                    {
                        "surface": surface,
                        "expectedStatus": status,
                        "reason": "deep-session-parse-regression",
                        "blocker": row.get("blocker", ""),
                    }
                )

    deep_ineligible = []
    deep_eligible = []
    if isinstance(deep, dict):
        for row in deep.get("profiles") or []:
            if not isinstance(row, dict):
                continue
            if row.get("eligibleForVerified"):
                deep_eligible.append(row.get("surface", ""))
            else:
                deep_ineligible.append(
                    {
                        "surface": row.get("surface", ""),
                        "binaryFound": row.get("binaryFound", False),
                        "appVersion": row.get("appVersion", "unrecorded"),
                        "blocker": row.get("blocker", "unknown"),
                    }
                )

    gaps_doc = {
        "schemaVersion": 1,
        "os": os_name,
        "coverage": coverage,
        "gaps": gaps,
        "regressions": regressions,
        "hasRegressions": bool(regressions),
        "deep": {
            "eligible": deep_eligible,
            "ineligible": deep_ineligible,
            "stub": (deep or {}).get("stub") if isinstance(deep, dict) else None,
        },
        "manifestSurfacesChecked": len(manifest_surfaces),
    }
    return report, gaps_doc


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return _selftest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=["darwin", "linux", "windows"])
    parser.add_argument("--probe-found", required=True)
    parser.add_argument("--probe-registry", required=True)
    parser.add_argument("--capabilities", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--probe-tree", default="")
    parser.add_argument("--deep", default="")
    parser.add_argument("--out", required=True)
    parser.add_argument("--out-gaps", required=True)
    args = parser.parse_args(argv)

    found = read_json(args.probe_found)
    registry = read_json(args.probe_registry)
    capabilities = read_json(args.capabilities)
    manifest = read_json(args.manifest)
    deep = read_json(args.deep) if args.deep and Path(args.deep).exists() else None
    tree = (
        read_json(args.probe_tree)
        if args.probe_tree and Path(args.probe_tree).exists()
        else None
    )
    report, gaps_doc = build_outputs(
        args.os, found, registry, capabilities, manifest, deep, tree
    )

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(args.out_gaps).write_text(
        json.dumps(gaps_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    coverage = gaps_doc["coverage"]
    gaps = gaps_doc["gaps"]
    print(
        f"coverage: {coverage['discovered']}/{coverage['total']} {args.os} bundles discovered"
    )
    if gaps:
        print("::warning::undiscovered bundles (app not installed, auth-gated, or path drift):")
        for row in gaps:
            print(f"  {row['slug']}: {row['candidates']}")
    if isinstance(deep, dict):
        deep_eligible = gaps_doc["deep"]["eligible"]
        deep_ineligible = gaps_doc["deep"]["ineligible"]
        total_profiled = len(deep_eligible) + len(deep_ineligible)
        print(f"deep-session eligible: {len(deep_eligible)}/{total_profiled} profiled surfaces")
        for row in deep_ineligible:
            if row["blocker"] != "not-installed":
                print(
                    f"::warning::deep session gap: {row['surface']}: {row['blocker']} "
                    f"(version {row['appVersion']})"
                )
    regressions = gaps_doc["regressions"]
    if regressions:
        print("::warning::probe coverage regression(s):")
        for item in regressions:
            print(f"  {item['surface']}: {item['reason']}")
    return 0


def _selftest() -> int:
    def write(path: Path, payload) -> None:
        path.write_text(json.dumps(payload), encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="probe-report-selftest-") as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir()
        registry = [
            {
                "slug": "root-surface.sessions",
                "candidates": {"linux": ["{home}/.root-surface/sessions"]},
            },
            {
                "slug": "deep-surface.projects",
                "candidates": {"linux": ["{home}/.deep-surface/projects.json"]},
            },
            {
                "slug": "missing-surface.sessions",
                "candidates": {"linux": ["{home}/.missing-surface/sessions"]},
            },
            {
                "slug": "verified-surface.chats",
                "candidates": {"linux": ["{home}/.verified-surface/chats"]},
            },
        ]
        capabilities = [
            {"agent": "root-surface", "pathBundles": ["root-surface.sessions"]},
            {"agent": "deep-surface", "pathBundles": ["deep-surface.projects"]},
            {"agent": "missing-surface", "pathBundles": ["missing-surface.sessions"]},
            {"agent": "verified-surface", "pathBundles": ["verified-surface.chats"]},
            {"agent": "manual-surface", "pathBundles": ["manual-surface.sessions"]},
        ]
        manifest = {
            "schemaVersion": 1,
            "entries": [
                {
                    "surface": "root-surface",
                    "os": "linux",
                    "status": "partial",
                    "source": "unix-probe",
                    "observedPaths": ["~/.root-surface"],
                },
                {
                    "surface": "deep-surface",
                    "os": "linux",
                    "status": "partial",
                    "source": "unix-probe",
                    "observedPaths": ["~/.deep-surface"],
                },
                {
                    "surface": "missing-surface",
                    "os": "linux",
                    "status": "partial",
                    "source": "unix-probe",
                    "observedPaths": ["~/.missing-surface"],
                },
                {
                    "surface": "verified-surface",
                    "os": "linux",
                    "status": "verified",
                    "source": "unix-probe",
                    "observedPaths": ["~/.verified-surface/chats"],
                },
                {
                    "surface": "manual-surface",
                    "os": "linux",
                    "status": "verified",
                    "source": "manual-lab",
                    "observedPaths": ["~/.manual-surface"],
                },
            ],
        }
        found = [{"slug": "root-surface.sessions"}]
        deep = {
            "stub": {"totalRequests": 1},
            "profiles": [
                {
                    "surface": "deep-surface",
                    "attempted": True,
                    "eligibleForVerified": False,
                    "binaryFound": True,
                    "appVersion": "1.0",
                    "exitCode": 0,
                    "stubRequests": 0,
                    "parsedSessions": 0,
                    "discoveredBundles": ["deep-surface.projects"],
                    "blocker": "auth-or-endpoint-rejected",
                },
                {
                    "surface": "missing-surface",
                    "attempted": True,
                    "eligibleForVerified": False,
                    "binaryFound": True,
                    "appVersion": "1.0",
                    "exitCode": 1,
                    "stubRequests": 0,
                    "parsedSessions": 0,
                    "discoveredBundles": [],
                    "blocker": "config-rejected",
                },
                {
                    "surface": "verified-surface",
                    "attempted": True,
                    "eligibleForVerified": False,
                    "binaryFound": True,
                    "appVersion": "1.0",
                    "exitCode": 0,
                    "stubRequests": 1,
                    "parsedSessions": 0,
                    "discoveredBundles": ["verified-surface.chats"],
                    "blocker": "no-parsed-session-or-event-row",
                },
            ],
        }
        tree = {
            "home": str(home),
            "dirs": [str(home / ".root-surface" / "cache")],
            "files": [str(home / ".root-surface" / "cache" / "state.json")],
        }
        report, gaps = build_outputs(
            "linux", found, registry, capabilities, manifest, deep, tree
        )
        by_slug = {row["slug"]: row for row in report}
        assert by_slug["root-surface.sessions"]["discovered"] is True
        assert by_slug["deep-surface.projects"]["discovered"] is True
        assert by_slug["missing-surface.sessions"]["discovered"] is False
        assert by_slug["verified-surface.chats"]["discovered"] is True
        reasons = {(r["surface"], r["reason"]) for r in gaps["regressions"]}
        assert ("root-surface", "expected-path-not-discovered") not in reasons
        assert ("deep-surface", "expected-path-not-discovered") not in reasons
        assert ("manual-surface", "expected-path-not-discovered") not in reasons
        missing = [
            r
            for r in gaps["regressions"]
            if r["surface"] == "missing-surface"
            and r["reason"] == "expected-path-not-discovered"
        ]
        assert len(missing) == 1 and missing[0]["blocker"] == "config-rejected", gaps
        parse = [
            r
            for r in gaps["regressions"]
            if r["surface"] == "verified-surface"
            and r["reason"] == "deep-session-parse-regression"
        ]
        assert len(parse) == 1, gaps
        serialized = json.dumps(gaps)
        assert str(home) not in serialized, "raw probe home leaked into gaps output"

        # Windows template expansion checks observed partial roots without
        # misclassifying deeper session bundles that require an auth session.
        win_tree = [
            r"C:\Users\probe\.minimax\v2\sqlite\runtime-state.sqlite",
            r"C:\Users\probe\AppData\Local\amp\logs\cli.log",
        ]
        win_tree_index = ProbeTree(win_tree, "windows")
        assert win_tree_index.exists("%USERPROFILE%\\.minimax")
        assert win_tree_index.exists("%LOCALAPPDATA%\\amp")
        assert not win_tree_index.exists("%LOCALAPPDATA%\\crush\\projects.json")
        assert not win_tree_index.exists("%USERPROFILE%\\.missing")
        assert ProbeTree(None, "linux").exists("~/.anything") is False

    print("ok: probe coverage report self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
