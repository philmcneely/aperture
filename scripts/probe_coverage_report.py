#!/usr/bin/env python3
"""Build the path-probe coverage report and regression/gap delta artifact.

Combines the discovered path bundles, sensor path registry, capability path
mapping, verification evidence manifest, and deep-session probe report. Output
contains template paths and surface slugs only (no runtime private paths).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def read_json(path: str):
    data = Path(path).read_text(encoding="utf-8-sig")
    return json.loads(data)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", required=True, choices=["darwin", "linux", "windows"])
    parser.add_argument("--probe-found", required=True)
    parser.add_argument("--probe-registry", required=True)
    parser.add_argument("--capabilities", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--deep", default="")
    parser.add_argument("--out", required=True)
    parser.add_argument("--out-gaps", required=True)
    args = parser.parse_args(argv)

    oskey = "win32" if args.os == "windows" else args.os
    found = read_json(args.probe_found)
    registry = read_json(args.probe_registry)
    capabilities = read_json(args.capabilities)
    manifest = read_json(args.manifest)
    deep = read_json(args.deep) if args.deep and Path(args.deep).exists() else None

    found_slugs = {item.get("slug") for item in found if isinstance(item, dict) and item.get("slug")}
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
                "discovered": bundle.get("slug") in found_slugs,
            }
        )
    gaps = [row for row in report if not row["discovered"]]
    coverage = {"discovered": len(report) - len(gaps), "total": len(report)}

    cap_by_agent = {}
    for cap in capabilities:
        if isinstance(cap, dict) and isinstance(cap.get("agent"), str):
            cap_by_agent[cap["agent"]] = cap

    deep_rows = {}
    if isinstance(deep, dict):
        for row in deep.get("profiles") or []:
            if isinstance(row, dict) and isinstance(row.get("surface"), str):
                deep_rows[row["surface"]] = row

    regressions = []
    manifest_surfaces = []
    for entry in manifest.get("entries") or []:
        if not isinstance(entry, dict) or entry.get("os") != args.os:
            continue
        surface = entry.get("surface", "")
        status = entry.get("status", "")
        if status not in ("verified", "partial"):
            continue
        manifest_surfaces.append(surface)
        expected_bundles = (cap_by_agent.get(surface) or {}).get("pathBundles") or []
        # Baseline manual-lab verified GUI entries are not expected in a clean
        # headless probe home; probe-derived partial/verified entries are.
        probe_derived = status == "partial" or entry.get("source") in ("unix-probe", "windows-probe")
        if probe_derived and expected_bundles and not any(slug in found_slugs for slug in expected_bundles):
            regressions.append(
                {
                    "surface": surface,
                    "expectedStatus": status,
                    "reason": "expected-path-not-discovered",
                    "expectedBundles": expected_bundles,
                }
            )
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
        "os": args.os,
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

    Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(args.out_gaps).write_text(json.dumps(gaps_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"coverage: {coverage['discovered']}/{coverage['total']} {args.os} bundles discovered")
    if gaps:
        print("::warning::undiscovered bundles (app not installed, auth-gated, or path drift):")
        for row in gaps:
            print(f"  {row['slug']}: {row['candidates']}")
    if isinstance(deep, dict):
        print(f"deep-session eligible: {len(deep_eligible)}/{len(deep_rows)} profiled surfaces")
        for row in deep_ineligible:
            if row["blocker"] != "not-installed":
                print(f"::warning::deep session gap: {row['surface']}: {row['blocker']} (version {row['appVersion']})")
    if regressions:
        print("::warning::probe coverage regression(s):")
        for item in regressions:
            print(f"  {item['surface']}: {item['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
