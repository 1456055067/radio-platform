"""Fail if any package in frontend/package-lock.json has a license outside the policy.

Usage: python3 -I .github/scripts/check_npm_licenses.py <repo-root>

Exit codes: 0 pass, 1 violations (one line per package), 2 usage or parse error.

Policy: the SPDX ids in deny.toml [licenses].allow (one project policy, shared
with cargo-deny), plus the npm-only additions and the scoped exception below.
Every lockfile entry (dev included) needs a string `license` that parses as an
SPDX expression (ids, AND, OR, WITH, parentheses); OR passes if one side is
allowed, AND only if every side is, and `A WITH B` must be allowed verbatim.
When frontend/node_modules exists (after `npm ci`, which checks every tarball
against the lockfile integrity hash), each installed package.json must state
the same name, version and license as the lockfile, so an edited lockfile
`license` field cannot hide a package's real license.

NIST 800-53 Rev5: CM-10 (software usage restrictions), SR-3 (supply chain controls).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib

MAX_LOCKFILE_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_EXPR_CHARS = 256
MAX_DEPTH = 8

# npm-only additions. They stay here, not in deny.toml, so the Rust policy
# does not widen. Approved by the maintainer on 2026-11-29.
NPM_EXTRA_ALLOWED = {
    # tslib (production dependency, bundled into the console). Public-domain
    # equivalent; no attribution required.
    "0BSD",
    # lru-cache (dev). Permissive and OSI-approved.
    "BlueOak-1.0.0",
}

# Scoped exception: MPL-2.0 only for lightningcss and its per-platform binary
# packages, and only as dev dependencies. A build-time CSS tool used by Vite;
# its source is not shipped, and MPL-2.0 is file-level copyleft that does not
# reach the CSS it outputs. A non-dev MPL-2.0 entry fails.
SCOPED_EXCEPTIONS = [
    (re.compile(r"^lightningcss(-[a-z0-9]+(-[a-z0-9]+)*)?$"), "MPL-2.0"),
]

ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+-]*$")
SEGMENT = re.compile(r"^[A-Za-z0-9@._~-]+$")


class Fatal(Exception):
    """A parse or I/O error: exit 2, never a pass."""


def read_json(path: str, cap: int) -> object:
    try:
        with open(path, "rb") as f:
            data = f.read(cap + 1)
    except OSError as e:
        raise Fatal(f"{path}: cannot read: {e.strerror}") from None
    if len(data) > cap:
        raise Fatal(f"{path}: larger than {cap} bytes")
    try:
        return json.loads(data)
    except ValueError as e:
        raise Fatal(f"{path}: invalid JSON: {e}") from None


def deny_allow(root: str) -> set[str]:
    path = os.path.join(root, "deny.toml")
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except OSError as e:
        raise Fatal(f"{path}: cannot read: {e.strerror}") from None
    except tomllib.TOMLDecodeError as e:
        raise Fatal(f"{path}: invalid TOML: {e}") from None
    allow = doc.get("licenses", {}).get("allow") if isinstance(doc.get("licenses"), dict) else None
    if not isinstance(allow, list) or not allow or not all(isinstance(x, str) for x in allow):
        raise Fatal(f"{path}: [licenses].allow is not a non-empty list of strings")
    return set(allow)


class SpdxError(Exception):
    pass


def tokenize(expr: str) -> list[str]:
    if len(expr) > MAX_EXPR_CHARS:
        raise SpdxError(f"expression longer than {MAX_EXPR_CHARS} characters")
    toks = re.findall(r"\(|\)|[^\s()]+", expr)
    if not toks:
        raise SpdxError("empty expression")
    return toks


def evaluate(expr: str, allowed: set[str]) -> tuple[bool, list[str]]:
    """Return (passes, ids that are not allowed). Raises SpdxError on bad syntax."""
    toks = tokenize(expr)
    pos = 0
    denied: list[str] = []

    def peek() -> str | None:
        return toks[pos] if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(toks):
            raise SpdxError("unexpected end of expression")
        t = toks[pos]
        pos += 1
        return t

    def license_id() -> str:
        t = take()
        if t in ("AND", "OR", "WITH", "(", ")") or not ID.match(t):
            raise SpdxError(f"unexpected token {t!r}")
        return t

    def atom(depth: int) -> bool:
        if peek() == "(":
            take()
            if depth + 1 > MAX_DEPTH:
                raise SpdxError(f"parentheses nested deeper than {MAX_DEPTH}")
            ok = or_expr(depth + 1)
            if take() != ")":
                raise SpdxError("missing )")
            return ok
        lic = license_id()
        if peek() == "WITH":
            take()
            lic = f"{lic} WITH {license_id()}"
        if lic in allowed:
            return True
        denied.append(lic)
        return False

    def and_expr(depth: int) -> bool:
        ok = atom(depth)
        while peek() == "AND":
            take()
            ok = atom(depth) and ok
        return ok

    def or_expr(depth: int) -> bool:
        ok = and_expr(depth)
        while peek() == "OR":
            take()
            ok = and_expr(depth) or ok
        return ok

    ok = or_expr(0)
    if pos != len(toks):
        raise SpdxError(f"unexpected token {toks[pos]!r}")
    return ok, denied


def package_name(path: str) -> str | None:
    """`node_modules/a/node_modules/@s/b` -> `@s/b`; None if not a node_modules entry."""
    marker = "node_modules/"
    idx = path.rfind(marker)
    if idx < 0 or (idx > 0 and path[idx - 1] != "/"):
        return None
    name = path[idx + len(marker) :]
    parts = name.split("/")
    if name.startswith("@"):
        if len(parts) != 2 or not all(parts):
            return None
    elif len(parts) != 1 or not parts[0]:
        return None
    return name


def safe_install_path(frontend: str, path: str) -> str | None:
    """Resolve a lockfile path under frontend/ without traversal; None if unsafe."""
    parts = path.split("/")
    if not parts or any(p in ("", ".", "..") or not SEGMENT.match(p) for p in parts):
        return None
    full = os.path.join(frontend, *parts, "package.json")
    base = os.path.realpath(frontend) + os.sep
    if not os.path.realpath(full).startswith(base):
        return None
    return full


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not os.path.isdir(argv[1]):
        print(__doc__)
        return 2
    root = os.path.abspath(argv[1])
    frontend = os.path.join(root, "frontend")
    try:
        base = deny_allow(root) | NPM_EXTRA_ALLOWED
        lock_path = os.path.join(frontend, "package-lock.json")
        lock = read_json(lock_path, MAX_LOCKFILE_BYTES)
        if not isinstance(lock, dict):
            raise Fatal(f"{lock_path}: not a JSON object")
        version = lock.get("lockfileVersion")
        if not isinstance(version, int) or isinstance(version, bool) or version < 2:
            raise Fatal(f"{lock_path}: lockfileVersion {version!r} is not >= 2")
        packages = lock.get("packages")
        if not isinstance(packages, dict) or not packages:
            raise Fatal(f"{lock_path}: no `packages` map")
        node_modules = os.path.isdir(os.path.join(frontend, "node_modules"))

        violations: list[str] = []
        checked = installed = 0
        for path, entry in packages.items():
            if path == "":
                continue
            if not isinstance(entry, dict):
                raise Fatal(f"{lock_path}: entry {path!r} is not an object")
            checked += 1
            name = package_name(path)
            ver = entry.get("version")
            label = f"{name or path}@{ver if isinstance(ver, str) else '?'} ({path})"
            lic = entry.get("license")
            if name is None:
                violations.append(f"{label}: {lic!r}: not a node_modules package entry")
                continue
            if entry.get("link") is True:
                violations.append(f"{label}: {lic!r}: linked package (not integrity-checked)")
                continue
            if not isinstance(lic, str):
                violations.append(f"{label}: {lic!r}: license must be an SPDX string")
                continue
            allowed = set(base)
            alias = entry.get("name")
            for pattern, extra in SCOPED_EXCEPTIONS:
                if (
                    pattern.match(name)
                    and (alias is None or (isinstance(alias, str) and pattern.match(alias)))
                    and entry.get("dev") is True
                ):
                    allowed.add(extra)
            try:
                ok, denied = evaluate(lic, allowed)
            except SpdxError as e:
                violations.append(f"{label}: {lic}: invalid SPDX expression: {e}")
                continue
            if not ok:
                violations.append(f"{label}: {lic}: not allowed ({', '.join(denied)})")
                continue
            if not node_modules:
                continue
            manifest_path = safe_install_path(frontend, path)
            if manifest_path is None:
                violations.append(f"{label}: {lic}: unsafe install path")
                continue
            if not os.path.exists(manifest_path):
                if entry.get("optional") is True or entry.get("devOptional") is True:
                    continue
                violations.append(f"{label}: {lic}: not installed; run `npm ci` or remove node_modules")
                continue
            manifest = read_json(manifest_path, MAX_MANIFEST_BYTES)
            if not isinstance(manifest, dict):
                raise Fatal(f"{manifest_path}: not a JSON object")
            installed += 1
            want_name = alias if isinstance(alias, str) else name
            if manifest.get("name") != want_name or manifest.get("version") != ver:
                violations.append(
                    f"{label}: {lic}: installed package is {manifest.get('name')!r}@{manifest.get('version')!r}"
                )
            elif manifest.get("license") != lic:
                violations.append(
                    f"{label}: {lic}: installed package.json says {manifest.get('license')!r}"
                )
    except Fatal as e:
        print(f"error: {e}")
        return 2
    for v in violations:
        print(v)
    cross = f"{installed} cross-checked against node_modules" if node_modules else "node_modules absent, lockfile only"
    print(f"{len(violations)} license violation(s) in {checked} package(s) ({cross})")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
