# Copyright (c) 2026 Said Borna.
# Licensed under the Apache License, Version 2.0. See LICENSE.
"""Release security gate — automated pre-release security checks.

Run: python scripts/release_security_gate.py
Exit code 0 = all gates pass, 1 = one or more gates FAIL.

This script enforces the release security gates defined in
docs/RELEASE_CHECKLIST.md. It MUST pass before every release.

Individual gate: python scripts/release_security_gate.py --check headers
"""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
EXT_SRC = ROOT / "extension" / "src"
EXT_OUT = ROOT / "extension" / "out"

# Gate result constants
PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"

# Secrets patterns to detect in source
SECRETS_PATTERNS: list[str] = [
    r"sk_live_[A-Za-z0-9]+",
    r"sk_test_[A-Za-z0-9]+",
    r"AKIA[A-Z0-9]{16}",
    r"ghp_[A-Za-z0-9]{36}",
    r"ghs_[A-Za-z0-9]{36}",
    r"password\s*=\s*['\"][^'\"]+['\"]",
    r"secret\s*=\s*['\"][^'\"]+['\"]",
    r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
]

# Files that must never ship in a package (secrets, keys, local env)
SECRET_FILE_PATTERNS: list[str] = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    ".pypirc",
    ".npmrc",
]
SECRET_FILE_ALLOW: set[str] = {".env.example"}


def _is_secret_file(path: str) -> bool:
    """True if a packaged path looks like a secret, key or local env file."""
    name = path.rstrip("/").rsplit("/", 1)[-1]
    if name in SECRET_FILE_ALLOW:
        return False
    return any(fnmatch.fnmatch(name, pattern) for pattern in SECRET_FILE_PATTERNS)


def gate_s1_sdist_source() -> tuple[str, str]:
    """Gate S1: Verify the sdist ships the source and no secret files."""
    pyproject = ROOT / "pyproject.toml"
    if not pyproject.exists():
        return FAIL, "pyproject.toml not found"

    data = tomllib.loads(pyproject.read_text())
    targets = data.get("tool", {}).get("hatch", {}).get("build", {}).get("targets", {})
    sdist = targets.get("sdist")
    if sdist is None:
        return FAIL, "Missing [tool.hatch.build.targets.sdist] section"

    if "*" in sdist.get("exclude", []):
        return FAIL, 'sdist excludes everything (exclude = ["*"]), the source is not shipped'

    include = sdist.get("include", [])
    if not any(entry.strip("/") == "src" for entry in include):
        return FAIL, 'sdist include must list "/src"'

    listed_secrets = [p for p in [*include, *sdist.get("artifacts", [])] if _is_secret_file(p)]
    if listed_secrets:
        return FAIL, f"sdist config lists secret files: {', '.join(listed_secrets)}"

    # Inspect any built sdist in dist/
    dist_dir = ROOT / "dist"
    tar_files = sorted(dist_dir.glob("*.tar.gz")) if dist_dir.exists() else []
    for tar_file in tar_files:
        with tarfile.open(tar_file) as tf:
            names = tf.getnames()
        secrets = [n for n in names if _is_secret_file(n)]
        if secrets:
            return FAIL, f"{tar_file.name} contains secret files: {', '.join(secrets[:5])}"
        if not any("/src/" in n and n.endswith(".py") for n in names):
            return FAIL, f"{tar_file.name} contains no Python source under src/"

    if tar_files:
        return PASS, f"sdist ships src/, {len(tar_files)} built sdist(s) checked, no secret files"
    return PASS, "sdist ships src/ and lists no secret files (no built sdist in dist/)"


def gate_s2_copyright_headers() -> tuple[str, str]:
    """Gate S2: Verify all source files have copyright headers."""
    issues: list[str] = []

    # Python files
    py_files = list(SRC.rglob("*.py"))
    for py_file in py_files:
        first_lines = py_file.read_text(errors="replace")[:200]
        if "Copyright (c)" not in first_lines and "Said Borna" not in first_lines:
            rel = py_file.relative_to(ROOT)
            issues.append(f"  Missing header: {rel}")

    # TypeScript files
    if EXT_SRC.exists():
        ts_files = list(EXT_SRC.rglob("*.ts"))
        for ts_file in ts_files:
            first_lines = ts_file.read_text(errors="replace")[:200]
            if "Copyright (c)" not in first_lines and "Said Borna" not in first_lines:
                rel = ts_file.relative_to(ROOT)
                issues.append(f"  Missing header: {rel}")

    if issues:
        detail = "\n".join(issues[:10])
        count = len(issues)
        return FAIL, f"{count} file(s) missing copyright header:\n{detail}"

    py_count = len(py_files)
    ts_count = len(list(EXT_SRC.rglob("*.ts"))) if EXT_SRC.exists() else 0
    return PASS, f"All {py_count} .py + {ts_count} .ts files have headers"


def gate_s3_source_maps_disabled() -> tuple[str, str]:
    """Gate S3: Verify TypeScript source maps are disabled."""
    tsconfig = ROOT / "extension" / "tsconfig.json"
    if not tsconfig.exists():
        return WARN, "extension/tsconfig.json not found"

    text = tsconfig.read_text()
    if '"sourceMap": true' in text or '"sourceMap":true' in text:
        return FAIL, "sourceMap is enabled in tsconfig.json"

    if '"sourceMap": false' not in text and '"sourceMap":false' not in text:
        return WARN, "sourceMap setting not found in tsconfig.json"

    # Check for .map files in output
    if EXT_OUT.exists():
        map_files = list(EXT_OUT.rglob("*.map"))
        if map_files:
            names = ", ".join(f.name for f in map_files)
            return FAIL, f"Source map files found in extension/out/: {names}"

    return PASS, "sourceMap disabled, no .map files"


def gate_s4_extension_minified() -> tuple[str, str]:
    """Gate S4: Verify extension output is bundled and minified."""
    pkg_json = ROOT / "extension" / "package.json"
    if not pkg_json.exists():
        return WARN, "extension/package.json not found"

    pkg = json.loads(pkg_json.read_text())
    scripts = pkg.get("scripts", {})

    prepublish = scripts.get("vscode:prepublish", "")
    if "bundle" not in prepublish:
        return FAIL, f"vscode:prepublish should run bundle, found: {prepublish}"

    if "bundle" not in scripts:
        return FAIL, "Missing 'bundle' script in package.json"

    dev_deps = pkg.get("devDependencies", {})
    if "esbuild" not in dev_deps:
        return FAIL, "esbuild not in devDependencies"

    # Check if extension output exists and is minified
    ext_js = EXT_OUT / "extension.js"
    if ext_js.exists():
        content = ext_js.read_text(errors="replace")
        line_count = content.count("\n") + 1
        if line_count > 200:
            return WARN, f"extension.js has {line_count} lines — may not be minified (run npm run bundle)"

    return PASS, "esbuild configured, bundle script in prepublish"


def gate_s5_license_validation() -> tuple[str, str]:
    """Gate S5: Verify license validation module is present and integrated."""
    issues: list[str] = []

    guard = SRC / "services" / "license_guard.py"
    if not guard.exists():
        return FAIL, "src/services/license_guard.py not found"

    # Check it compiles
    result = subprocess.run(
        [sys.executable, "-m", "py_compile", str(guard)],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        return FAIL, f"license_guard.py compilation failed: {result.stderr}"

    # Check API integration
    api_py = SRC / "api.py"
    if api_py.exists():
        api_text = api_py.read_text()
        if "validate_license" not in api_text:
            issues.append("api.py missing validate_license integration")
        if "/v1/license/validate" not in api_text:
            issues.append("api.py missing /v1/license/validate endpoint")

    # Check config
    config_py = SRC / "config.py"
    if config_py.exists():
        config_text = config_py.read_text()
        if "license_key" not in config_text:
            issues.append("config.py missing license_key setting")

    if issues:
        return FAIL, "; ".join(issues)

    return PASS, "license_guard.py present, compiles, integrated in api.py"


def gate_s6_cla() -> tuple[str, str]:
    """Gate S6: Verify contribution terms are in place.

    Contributions are licensed inbound=outbound under Apache-2.0 (no CLA).
    LICENSE must carry the Apache License 2.0 text and CONTRIBUTING.md must
    state that contributions are licensed under it.
    """
    license_file = ROOT / "LICENSE"
    contributing = ROOT / "CONTRIBUTING.md"

    if not license_file.exists():
        return FAIL, "LICENSE not found"

    license_text = license_file.read_text()
    if "Apache License" not in license_text or "Version 2.0" not in license_text:
        return FAIL, "LICENSE is not the Apache License 2.0 text"

    if not contributing.exists():
        return FAIL, "CONTRIBUTING.md not found"

    contrib_text = contributing.read_text()
    if "Apache License" not in contrib_text:
        return FAIL, "CONTRIBUTING.md does not state Apache-2.0 contribution terms"

    return PASS, "LICENSE is Apache-2.0, CONTRIBUTING.md states contribution terms"


def gate_s7_no_secrets() -> tuple[str, str]:
    """Gate S7: Verify no secrets or API keys in source code."""
    combined_pattern = "|".join(f"({p})" for p in SECRETS_PATTERNS)
    compiled = re.compile(combined_pattern, re.IGNORECASE)

    findings: list[str] = []

    # Scan Python source
    for py_file in SRC.rglob("*.py"):
        rel = py_file.relative_to(ROOT)
        # Skip test files, example files, and rule definitions (which legitimately
        # contain example secret patterns as detection-rule text, not real secrets)
        if "test_" in py_file.name or ".example" in py_file.name or "src/rules/" in str(rel):
            continue
        text = py_file.read_text(errors="replace")
        for i, line in enumerate(text.splitlines(), 1):
            # Skip comments and docstrings containing example patterns
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith('"""'):
                continue
            if compiled.search(line):
                # Skip known false positives: empty assignments, config defaults
                if '= ""' in line or "= ''" in line:
                    continue
                findings.append(f"  {rel}:{i}: {stripped[:80]}")

    # Scan TypeScript source
    if EXT_SRC.exists():
        for ts_file in EXT_SRC.rglob("*.ts"):
            rel = ts_file.relative_to(ROOT)
            text = ts_file.read_text(errors="replace")
            for i, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("//") or stripped.startswith("/*"):
                    continue
                if compiled.search(line):
                    if '""' in line or "''" in line:
                        continue
                    findings.append(f"  {rel}:{i}: {stripped[:80]}")

    if findings:
        detail = "\n".join(findings[:10])
        return FAIL, f"{len(findings)} potential secret(s) found:\n{detail}"

    return PASS, "No secrets detected in source"


def gate_s8_production_mode() -> tuple[str, str]:
    """Gate S8: Verify production mode hard-fail is implemented."""
    api_file = SRC / "api.py"
    if not api_file.exists():
        return FAIL, "src/api.py not found"

    content = api_file.read_text()

    # Check that production_mode triggers sys.exit(1)
    if "production_mode" not in content:
        return FAIL, "production_mode check not found in api.py"

    if "sys.exit(1)" not in content:
        return FAIL, "sys.exit(1) not found — hard-fail not implemented"

    # Check config has the setting
    config_file = SRC / "config.py"
    if config_file.exists():
        config_content = config_file.read_text()
        if "production_mode" not in config_content:
            return FAIL, "production_mode not found in config.py"

    return PASS, "Production mode hard-fail enabled"


def gate_s9_server_side_rules() -> tuple[str, str]:
    """Gate S9: Verify server-side rule delivery is configured."""
    rule_delivery = SRC / "services" / "rule_delivery.py"
    if not rule_delivery.exists():
        return FAIL, "src/services/rule_delivery.py not found"

    content = rule_delivery.read_text()

    # Check free tier is defined
    if "FREE_TIER_RULE_IDS" not in content:
        return FAIL, "FREE_TIER_RULE_IDS not defined"

    # Check HMAC signing
    if "hmac" not in content.lower():
        return FAIL, "HMAC rule signing not implemented"

    # Check download endpoint exists
    api_file = SRC / "api.py"
    if api_file.exists():
        api_content = api_file.read_text()
        if "/v1/rules/download" not in api_content:
            return FAIL, "Rule download endpoint not found in api.py"

    # Check analyzer supports premium rules
    analyzer_file = SRC / "services" / "static_analyzer.py"
    if analyzer_file.exists():
        analyzer_content = analyzer_file.read_text()
        if "premium_rules" not in analyzer_content:
            return FAIL, "StaticAnalyzer does not accept premium_rules"

    return PASS, "Server-side rule delivery configured"


def run_all_gates() -> bool:
    """Run all security gates and print results."""
    gates = [
        ("S1: Source distribution ships source", gate_s1_sdist_source),
        ("S2: Copyright headers", gate_s2_copyright_headers),
        ("S3: Source maps disabled", gate_s3_source_maps_disabled),
        ("S4: Extension minified", gate_s4_extension_minified),
        ("S5: License validation", gate_s5_license_validation),
        ("S6: Contribution terms in place", gate_s6_cla),
        ("S7: No secrets in source", gate_s7_no_secrets),
        ("S8: Production mode hard-fail", gate_s8_production_mode),
        ("S9: Server-side rule delivery", gate_s9_server_side_rules),
    ]

    print("=" * 60)
    print("  CodeTrust Release Security Gates")
    print("=" * 60)
    print()

    all_pass = True
    results: list[tuple[str, str, str]] = []

    for name, gate_fn in gates:
        status, detail = gate_fn()
        results.append((name, status, detail))
        if status == FAIL:
            all_pass = False

    for name, status, detail in results:
        icon = {"PASS": "\u2705", "FAIL": "\u274c", "WARN": "\u26a0\ufe0f"}.get(status, "?")
        print(f"  {icon} {status}  {name}")
        if status != PASS:
            for line in detail.split("\n"):
                print(f"           {line}")
        print()

    print("=" * 60)
    if all_pass:
        print("  \u2705 ALL GATES PASSED — release may proceed")
    else:
        print("  \u274c RELEASE BLOCKED — fix FAIL items above")
    print("=" * 60)

    return all_pass


def run_single_gate(name: str) -> bool:
    """Run a single gate by keyword."""
    gate_map: dict[str, object] = {
        "sdist": gate_s1_sdist_source,
        "headers": gate_s2_copyright_headers,
        "sourcemaps": gate_s3_source_maps_disabled,
        "minified": gate_s4_extension_minified,
        "license": gate_s5_license_validation,
        "cla": gate_s6_cla,
        "secrets": gate_s7_no_secrets,
        "production": gate_s8_production_mode,
        "rules": gate_s9_server_side_rules,
    }

    gate_fn = gate_map.get(name)
    if gate_fn is None:
        print(f"Unknown gate: {name}")
        print(f"Available: {', '.join(gate_map.keys())}")
        return False

    status, detail = gate_fn()  # type: ignore[operator]
    icon = {"PASS": "\u2705", "FAIL": "\u274c", "WARN": "\u26a0\ufe0f"}.get(status, "?")
    print(f"{icon} {status}  {detail}")
    return status != FAIL


def main() -> None:
    """Entry point for release security gate checks."""
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        if len(sys.argv) < 3:
            print("Usage: release_security_gate.py --check <gate_name>")
            sys.exit(1)
        success = run_single_gate(sys.argv[2])
        sys.exit(0 if success else 1)

    success = run_all_gates()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
