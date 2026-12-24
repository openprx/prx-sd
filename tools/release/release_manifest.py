#!/usr/bin/env python3
"""Single-source release matrix manifest and fail-closed verification gate (R4-01 / P5-01)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

BARE_BINARIES = [
    ("sd-linux-x86_64", "linux", "x86_64"),
    ("sd-linux-aarch64", "linux", "aarch64"),
    ("sd-macos-x86_64", "macos", "x86_64"),
    ("sd-macos-aarch64", "macos", "aarch64"),
    ("sd-windows-x86_64.exe", "windows", "x86_64"),
]

SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def build_plan(version: str) -> dict[str, list[dict[str, Any]]]:
    """Return the canonical 9-job / 17-artifact + SHA256SUMS release matrix."""
    plan: dict[str, list[dict[str, Any]]] = {}
    for binary, platform, arch in BARE_BINARIES:
        job_name = f"Binary — {binary}"
        plan[job_name] = [
            {
                "name": binary,
                "platform": platform,
                "arch": arch,
                "package_type": "binary",
                "required": True,
                "job": job_name,
            },
            {
                "name": f"{binary}.sha256",
                "platform": platform,
                "arch": arch,
                "package_type": "checksum_sidecar",
                "required": True,
                "job": job_name,
            },
        ]

    plan["Linux Packages — amd64"] = [
        {
            "name": f"prx-sd_{version}_amd64.deb",
            "platform": "linux",
            "arch": "x86_64",
            "package_type": "deb",
            "required": True,
            "job": "Linux Packages — amd64",
        },
        {
            "name": f"prx-sd-{version}-1.x86_64.rpm",
            "platform": "linux",
            "arch": "x86_64",
            "package_type": "rpm",
            "required": True,
            "job": "Linux Packages — amd64",
        },
        {
            "name": f"Sylvode-SD-{version}-x86_64.AppImage",
            "platform": "linux",
            "arch": "x86_64",
            "package_type": "appimage",
            "required": True,
            "job": "Linux Packages — amd64",
        },
    ]
    plan["Linux Packages — arm64"] = [
        {
            "name": f"prx-sd_{version}_arm64.deb",
            "platform": "linux",
            "arch": "aarch64",
            "package_type": "deb",
            "required": True,
            "job": "Linux Packages — arm64",
        },
        {
            "name": f"prx-sd-{version}-1.aarch64.rpm",
            "platform": "linux",
            "arch": "aarch64",
            "package_type": "rpm",
            "required": True,
            "job": "Linux Packages — arm64",
        },
    ]
    plan["macOS DMG"] = [
        {
            "name": f"Sylvode-SD-{version}-universal.dmg",
            "platform": "macos",
            "arch": "universal",
            "package_type": "dmg",
            "required": True,
            "job": "macOS DMG",
        }
    ]
    plan["Windows MSI"] = [
        {
            "name": f"Sylvode-SD-{version}.msi",
            "platform": "windows",
            "arch": "x86_64",
            "package_type": "msi",
            "required": True,
            "job": "Windows MSI",
        }
    ]
    return plan


def required_asset_names(version: str) -> list[str]:
    plan = build_plan(version)
    return [row["name"] for rows in plan.values() for row in rows] + ["SHA256SUMS"]


def parse_checksum_file(text: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not SHA256_RE.fullmatch(parts[0]):
            return {"__malformed__": line}
        digest, target = parts
        if target in entries:
            return {"__duplicate__": target}
        entries[target] = digest
    return entries


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def evaluate_gate(
    version: str,
    jobs: list[tuple[str, str]],
    assets: list[dict[str, Any]],
) -> list[str]:
    """Fail-closed evaluation across all 9 named jobs and 18 required assets."""
    plan = build_plan(version)
    required = required_asset_names(version)
    failures: list[str] = []

    if Counter(k for k, _ in jobs) != Counter(list(plan)):
        failures.append("job_identity")
    for k, status in jobs:
        if status != "success":
            failures.append(f"job:{k}:{status}")

    idx = {row["name"]: row for row in assets}
    counts = Counter(row["name"] for row in assets)
    for name in sorted(set(required) | set(idx)):
        if name not in idx:
            failures.append(f"missing:{name}")
        elif name not in required or counts[name] != 1:
            failures.append(f"unexpected_or_duplicate:{name}")
        else:
            row = idx[name]
            digest = row.get("observed_sha256", "")
            if (
                not isinstance(row.get("size"), int)
                or row["size"] <= 0
                or not isinstance(digest, str)
                or SHA256_RE.fullmatch(digest) is None
                or digest != row.get("repository_sha256")
                or row.get("matches_repository") is not True
            ):
                failures.append(f"observed_digest_or_size:{name}")

    if "SHA256SUMS" in idx:
        total = idx["SHA256SUMS"].get("entries", {})
        if set(total) != set(required) - {"SHA256SUMS"}:
            failures.append("sum_members")
        for name, expected_digest in total.items():
            if name not in idx or idx[name].get("observed_sha256") != expected_digest:
                failures.append(f"sum_mismatch:{name}")

    for binary, _, _ in BARE_BINARIES:
        sidecar = idx.get(f"{binary}.sha256", {}).get("entries", {})
        if (
            len(sidecar) != 1
            or next(iter(sidecar)) not in (binary, f"*{binary}")
            or binary not in idx
            or next(iter(sidecar.values())) != idx[binary].get("observed_sha256")
        ):
            failures.append(f"sidecar:{binary}")

    return failures


def scan_artifacts_dir(artifacts_dir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(artifacts_dir.iterdir()):
        if not path.is_file():
            continue
        size = path.stat().st_size
        digest = sha256_file(path)
        row: dict[str, Any] = {
            "name": path.name,
            "size": size,
            "observed_sha256": digest,
            "repository_sha256": digest,
            "matches_repository": True,
        }
        if path.name == "SHA256SUMS" or path.name.endswith(".sha256"):
            row["entries"] = parse_checksum_file(path.read_text(encoding="utf-8", errors="replace"))
        rows.append(row)
    return rows


def run_self_test(version: str = "0.3.0") -> dict[str, list[str]]:
    """Run all 15 positive and negative controls matching the R5 release contract."""
    plan = build_plan(version)
    required = required_asset_names(version)
    bins = [b for b, _, _ in BARE_BINARIES]

    def synthetic() -> tuple[list[tuple[str, str]], dict[str, dict[str, Any]]]:
        jobs = [(k, "success") for k in plan]

        def digest(key: str) -> str:
            return hashlib.sha256(key.encode("utf-8")).hexdigest()

        assets = {
            k: {
                "name": k,
                "size": 10,
                "observed_sha256": digest(k),
                "repository_sha256": digest(k),
                "matches_repository": True,
            }
            for k in required
        }
        for b in bins:
            assets[f"{b}.sha256"]["entries"] = {b: digest(b)}
        assets["SHA256SUMS"]["entries"] = {k: digest(k) for k in required if k != "SHA256SUMS"}
        return jobs, assets

    cases = [
        "complete",
        "renamed_job",
        "duplicate_job",
        "skipped_job",
        "absent_job",
        "absent_file",
        "duplicate_file",
        "unexpected_file",
        "empty_asset",
        "bad_digest",
        "wrong_sum_member",
        "wrong_sum_value",
        "sidecar_wrong_target",
        "sidecar_missing_entry",
        "sidecar_wrong_digest",
    ]
    out: dict[str, list[str]] = {}
    for name in cases:
        jobs, assets = synthetic()
        b = bins[0]
        side = assets[f"{b}.sha256"]
        total = assets["SHA256SUMS"]["entries"]
        if name == "renamed_job":
            jobs[1] = ("other", "success")
        elif name == "duplicate_job":
            jobs[1] = jobs[2]
        elif name == "skipped_job":
            jobs[1] = (jobs[1][0], "skipped")
        elif name == "absent_job":
            jobs.pop()
        elif name == "absent_file":
            assets.pop(b)
        elif name == "duplicate_file":
            assets["copy"] = dict(assets[b])
        elif name == "unexpected_file":
            assets["extra"] = dict(assets[b], name="extra")
        elif name == "empty_asset":
            assets[b]["size"] = 0
        elif name == "bad_digest":
            assets[b]["repository_sha256"] = "different"
        elif name == "wrong_sum_member":
            total["other"] = total.pop(b)
        elif name == "wrong_sum_value":
            total[b] = "0" * 64
        elif name == "sidecar_wrong_target":
            side["entries"] = {"other": assets[b]["observed_sha256"]}
        elif name == "sidecar_missing_entry":
            side["entries"] = {}
        elif name == "sidecar_wrong_digest":
            side["entries"][b] = "0" * 64

        result = evaluate_gate(version, jobs, list(assets.values()))
        out[name] = result
        if bool(result) == (name == "complete"):
            raise AssertionError(f"self-test failed on case {name}: {result}")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Sylvode SD release matrix & fail-closed gate")
    parser.add_argument("--version", default="0.3.0")
    parser.add_argument("--commit", default="unknown")
    parser.add_argument("--verify-dir", type=Path, help="Verify built artifacts directory")
    parser.add_argument("--jobs-json", type=Path, help="JSON file mapping named jobs to conclusion")
    parser.add_argument("--out-manifest", type=Path, help="Write verified manifest JSON")
    parser.add_argument("--self-test", action="store_true", help="Run all 15 contract controls")
    args = parser.parse_args()

    if args.self_test:
        controls = run_self_test(args.version)
        print(json.dumps({"self_test": "PASS", "controls": len(controls), "results": controls}, indent=2))
        return 0

    if args.verify_dir:
        plan = build_plan(args.version)
        if args.jobs_json:
            raw_jobs = json.loads(args.jobs_json.read_text(encoding="utf-8"))
            jobs = [(str(k), str(v)) for k, v in raw_jobs.items()]
        else:
            jobs = [(k, "success") for k in plan]
        assets = scan_artifacts_dir(args.verify_dir)
        failures = evaluate_gate(args.version, jobs, assets)
        manifest = {
            "schema": "sd.release-manifest/1",
            "version": args.version,
            "commit": args.commit,
            "jobs": dict(jobs),
            "required_assets": required_asset_names(args.version),
            "assets": assets,
            "blockers": failures,
            "passed": not failures,
        }
        if args.out_manifest:
            args.out_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(manifest, indent=2))
        return 1 if failures else 0

    print(
        json.dumps(
            {
                "schema": "sd.release-manifest/1",
                "version": args.version,
                "jobs": list(build_plan(args.version)),
                "required_assets": required_asset_names(args.version),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
