#!/usr/bin/env python3
"""Render and strictly validate Homebrew & Scoop channel manifests (R4-08 / P5-02 / P5-03)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SHA256_RE = re.compile(r"^[a-f0-9]{64}$")

BARE_TARGETS = [
    "sd-linux-x86_64",
    "sd-linux-aarch64",
    "sd-macos-x86_64",
    "sd-macos-aarch64",
    "sd-windows-x86_64.exe",
]


def validate_sidecar(
    status: int,
    body: str,
    target: str,
    expected_digest: str | None = None,
) -> str | None:
    """Strictly validate a `<sha256>  <target>` sidecar payload.

    Returns the validated 64-hex digest on success, or None if invalid.
    """
    if status != 200:
        return None
    lines = [ln for ln in body.splitlines() if ln.strip()]
    if len(lines) != 1:
        return None
    fields = lines[0].split()
    if len(fields) != 2:
        return None
    digest, filename = fields
    if SHA256_RE.fullmatch(digest) is None:
        return None
    if filename not in (target, f"*{target}"):
        return None
    if expected_digest is not None and digest != expected_digest:
        return None
    return digest


def render_homebrew_sd(version: str, tag: str, digests: dict[str, str]) -> str:
    base_url = f"https://github.com/sylvode/sd/releases/download/{tag}"
    return (
        "class Sd < Formula\n"
        '  desc "Open-source Rust antivirus engine with YARA-X and real-time protection"\n'
        '  homepage "https://github.com/sylvode/sd"\n'
        f'  version "{version}"\n'
        '  license any_of: ["MIT", "Apache-2.0"]\n'
        "\n"
        "  on_macos do\n"
        "    if Hardware::CPU.intel?\n"
        f'      url "{base_url}/sd-macos-x86_64"\n'
        f'      sha256 "{digests["sd-macos-x86_64"]}"\n'
        "    else\n"
        f'      url "{base_url}/sd-macos-aarch64"\n'
        f'      sha256 "{digests["sd-macos-aarch64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    if Hardware::CPU.arm?\n"
        f'      url "{base_url}/sd-linux-aarch64"\n'
        f'      sha256 "{digests["sd-linux-aarch64"]}"\n'
        "    else\n"
        f'      url "{base_url}/sd-linux-x86_64"\n'
        f'      sha256 "{digests["sd-linux-x86_64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install Dir["sd-*"].first => "sd"\n'
        "  end\n"
        "\n"
        "  def caveats\n"
        "    <<~EOS\n"
        "      Sylvode SD installed. Quick start:\n"
        "        sd scan /path/to/check\n"
        "        sd update\n"
        "        sd monitor /home /tmp\n"
        "    EOS\n"
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match version.to_s, shell_output("#{bin}/sd --version")\n'
        "  end\n"
        "end\n"
    )


def render_homebrew_prx_sd(version: str, tag: str, digests: dict[str, str]) -> str:
    base_url = f"https://github.com/sylvode/sd/releases/download/{tag}"
    return (
        "class PrxSd < Formula\n"
        '  desc "Open-source Rust antivirus engine with YARA-X and real-time protection (renamed to sd)"\n'
        '  homepage "https://github.com/sylvode/sd"\n'
        f'  version "{version}"\n'
        '  license any_of: ["MIT", "Apache-2.0"]\n'
        "\n"
        '  deprecate! date: "2026-12-22", because: "was renamed to sylvode/tap/sd"\n'
        "\n"
        "  on_macos do\n"
        "    if Hardware::CPU.intel?\n"
        f'      url "{base_url}/sd-macos-x86_64"\n'
        f'      sha256 "{digests["sd-macos-x86_64"]}"\n'
        "    else\n"
        f'      url "{base_url}/sd-macos-aarch64"\n'
        f'      sha256 "{digests["sd-macos-aarch64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    if Hardware::CPU.arm?\n"
        f'      url "{base_url}/sd-linux-aarch64"\n'
        f'      sha256 "{digests["sd-linux-aarch64"]}"\n'
        "    else\n"
        f'      url "{base_url}/sd-linux-x86_64"\n'
        f'      sha256 "{digests["sd-linux-x86_64"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install Dir["sd-*"].first => "sd"\n'
        "  end\n"
        "\n"
        "  def caveats\n"
        "    <<~EOS\n"
        "      This formula has been renamed to `sylvode/tap/sd`.\n"
        "      Migrate with: brew uninstall prx-sd && brew install sylvode/tap/sd\n"
        "    EOS\n"
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match version.to_s, shell_output("#{bin}/sd --version")\n'
        "  end\n"
        "end\n"
    )


def render_scoop_sd(version: str, tag: str, win_sha: str) -> str:
    manifest = {
        "version": version,
        "description": "Open-source antivirus engine with YARA-X, hash matching, and real-time protection",
        "homepage": "https://github.com/sylvode/sd",
        "license": {
            "identifier": "MIT|Apache-2.0",
            "url": "https://github.com/sylvode/sd/blob/main/LICENSE-MIT",
        },
        "url": f"https://github.com/sylvode/sd/releases/download/{tag}/sd-windows-x86_64.exe",
        "hash": win_sha,
        "bin": [["sd-windows-x86_64.exe", "sd"]],
        "checkver": {
            "url": "https://api.github.com/repos/sylvode/sd/releases/latest",
            "jsonpath": "$.tag_name",
            "regex": r"v([\d.]+)",
        },
        "autoupdate": {
            "url": "https://github.com/sylvode/sd/releases/download/v$version/sd-windows-x86_64.exe",
            "hash": {
                "url": "$baseurl/sd-windows-x86_64.exe.sha256",
                "regex": "^([a-f0-9]{64})",
            },
        },
    }
    return json.dumps(manifest, indent=4) + "\n"


def render_scoop_prx_sd(version: str, tag: str, win_sha: str) -> str:
    manifest = {
        "version": version,
        "description": "Open-source antivirus engine (deprecated alias for sd)",
        "homepage": "https://github.com/sylvode/sd",
        "license": {
            "identifier": "MIT|Apache-2.0",
            "url": "https://github.com/sylvode/sd/blob/main/LICENSE-MIT",
        },
        "notes": [
            "The 'prx-sd' manifest has been renamed to 'sd'.",
            "Migrate with: scoop uninstall prx-sd && scoop install sylvode/sd",
        ],
        "url": f"https://github.com/sylvode/sd/releases/download/{tag}/sd-windows-x86_64.exe",
        "hash": win_sha,
        "bin": [["sd-windows-x86_64.exe", "sd"]],
        "checkver": {
            "url": "https://api.github.com/repos/sylvode/sd/releases/latest",
            "jsonpath": "$.tag_name",
            "regex": r"v([\d.]+)",
        },
        "autoupdate": {
            "url": "https://github.com/sylvode/sd/releases/download/v$version/sd-windows-x86_64.exe",
            "hash": {
                "url": "$baseurl/sd-windows-x86_64.exe.sha256",
                "regex": "^([a-f0-9]{64})",
            },
        },
    }
    return json.dumps(manifest, indent=4) + "\n"


def check_formula_issues(formulas: dict[str, str]) -> list[str]:
    findings: list[str] = []
    for name, formula in formulas.items():
        if not name.endswith(".rb"):
            continue
        block = re.search(r"  on_linux do\n(.*?)\n  end", formula, re.S)
        if not block or "sd-linux-aarch64" not in block[1] or "sd-linux-x86_64" not in block[1]:
            findings.append(f"{name}/linux-arm64-missing")
        if 'shell_output("#{bin}/sd --version")' not in formula or r"\#{bin}" in formula:
            findings.append(f"{name}/test-interpolation")
        if name == "prx-sd.rb" and (
            "has been renamed to ." in formula or "renamed to `sylvode/tap/sd`" not in formula
        ):
            findings.append(f"{name}/empty-rename")
    return findings


def run_self_test() -> dict[str, object]:
    digests = {t: hashlib.sha256(t.encode("utf-8")).hexdigest() for t in BARE_TARGETS}
    sd_rb = render_homebrew_sd("0.3.0", "v0.3.0", digests)
    prx_rb = render_homebrew_prx_sd("0.3.0", "v0.3.0", digests)
    findings = check_formula_issues({"sd.rb": sd_rb, "prx-sd.rb": prx_rb})
    if findings:
        raise AssertionError(f"rendered formulas failed channel gate: {findings}")

    # Negative controls on formula gate.
    broken_rb = sd_rb.replace("sd-linux-aarch64", "sd-linux-x86_64")
    if "sd.rb/linux-arm64-missing" not in check_formula_issues({"sd.rb": broken_rb}):
        raise AssertionError("formula gate failed to catch missing linux arm64")

    # All 40 synthetic sidecar validation controls (5 targets x 8 cases).
    total_sidecar_checks = 0
    for target in BARE_TARGETS:
        d = digests[target]
        valid = f"{d}  {target}\n"
        cases = [
            (200, valid, True),
            (404, "Not Found", False),
            (200, "", False),
            (200, f"oops  {target}", False),
            (200, valid + valid, False),
            (200, f"{'0' * 64}  {target}", False),
            (200, f"{d}  wrong", False),
            (503, valid, False),
        ]
        for idx, (status, body, expected_ok) in enumerate(cases):
            got = validate_sidecar(status, body, target, expected_digest=d) is not None
            if got != expected_ok:
                raise AssertionError(f"sidecar control failed: target={target} case={idx}")
            total_sidecar_checks += 1

    # Scoop JSON round-trip validation.
    for raw in (
        render_scoop_sd("0.3.0", "v0.3.0", digests["sd-windows-x86_64.exe"]),
        render_scoop_prx_sd("0.3.0", "v0.3.0", digests["sd-windows-x86_64.exe"]),
    ):
        parsed = json.loads(raw)
        if parsed["hash"] != digests["sd-windows-x86_64.exe"]:
            raise AssertionError("scoop hash mismatch")

    return {
        "self_test": "PASS",
        "formula_blockers": findings,
        "sidecar_controls_passed": total_sidecar_checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Render & verify Homebrew/Scoop manifests")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--version")
    parser.add_argument("--tag")
    parser.add_argument("--sidecars-dir", type=Path)
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--channel", choices=["homebrew", "scoop", "all"], default="all")
    args = parser.parse_args()

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2))
        return 0

    if not args.version or not args.tag or not args.sidecars_dir or not args.out_dir:
        parser.error("--version, --tag, --sidecars-dir, and --out-dir are required")

    required_targets = (
        ["sd-macos-x86_64", "sd-macos-aarch64", "sd-linux-x86_64", "sd-linux-aarch64"]
        if args.channel == "homebrew"
        else ["sd-windows-x86_64.exe"]
        if args.channel == "scoop"
        else BARE_TARGETS
    )
    digests: dict[str, str] = {}
    for target in required_targets:
        sidecar_path = args.sidecars_dir / f"{target}.sha256"
        if not sidecar_path.is_file():
            print(f"error: missing sidecar {sidecar_path}", file=sys.stderr)
            return 1
        digest = validate_sidecar(200, sidecar_path.read_text(encoding="utf-8"), target)
        if digest is None:
            print(f"error: invalid sidecar payload for {target}", file=sys.stderr)
            return 1
        digests[target] = digest

    args.out_dir.mkdir(parents=True, exist_ok=True)
    if args.channel in ("homebrew", "all"):
        sd_rb = render_homebrew_sd(args.version, args.tag, digests)
        prx_rb = render_homebrew_prx_sd(args.version, args.tag, digests)
        findings = check_formula_issues({"sd.rb": sd_rb, "prx-sd.rb": prx_rb})
        if findings:
            print(f"error: formula channel gate rejected output: {findings}", file=sys.stderr)
            return 1
        (args.out_dir / "sd.rb").write_text(sd_rb, encoding="utf-8")
        (args.out_dir / "prx-sd.rb").write_text(prx_rb, encoding="utf-8")
    if args.channel in ("scoop", "all"):
        win_sha = digests["sd-windows-x86_64.exe"]
        (args.out_dir / "sd.json").write_text(render_scoop_sd(args.version, args.tag, win_sha), encoding="utf-8")
        (args.out_dir / "prx-sd.json").write_text(
            render_scoop_prx_sd(args.version, args.tag, win_sha), encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
