"""Fail if a CI input that feeds a shipped artifact or a security verdict is not pinned.

Usage: python3 -I .github/scripts/check_pins.py <repo-root> [--online] [--today YYYY-MM-DD]

Exit codes: 0 pass, 1 violations (printed as `path:line: rule: message`),
2 usage, parse or network error (never a pass).

Workflow rules (.github/workflows/*.y*ml, every action.y*ml in the tree outside
.git/, target/ and node_modules/, and every local `./` action a scanned file
uses), line based, comment lines skipped:
  P1  every `uses:` (key quoted or not) is a local `./` action that exists,
      `docker://…@sha256:<64 hex>`, or `owner/repo[/path]@<40 hex>  # vX[.Y[.Z]]`;
      any other `uses:` line fails.
  P2  every `cargo install` has `--locked` and an exact version.
  P3  no dtolnay/rust-toolchain, `cargo|rustc +<toolchain>`, `rustup default`,
      `rustup override|run`, `toolchain: stable|beta|nightly`, rustup with a
      floating channel, `RUSTUP_TOOLCHAIN` or `RUST_VERSION`.
  P4  every `image=` / `generator=` (BuildKit builder, SBOM generator) is
      pinned by digest, directly or through an env value in the same file;
      every moby/buildkit and docker/buildkit-syft-scanner reference is
      `name:tag@sha256:<64 hex>`, the same in every file, and scanned by
      security-scan.yml.
  P5  no `pull_request_target` or `workflow_run` triggers.
  S1  scan fail policy: every anchore/scan-action step (workflows only) has
      `config: .github/grype.yaml` and a literal `fail-build: true|false`; a
      gate (`fail-build: true`) has `only-fixed: true`, `severity-cutoff: high`
      and no `if:` other than `${{ !cancelled() }}`; each image a job scans
      has exactly one gate; a job that scans covers amd64 and arm64; no
      `continue-on-error`; no `GRYPE_` anywhere; every `npm audit` has
      `--audit-level` info, low or moderate and no `||`. Presence: ci.yml job
      `container` has exactly one gate each for docker:radio-gateway:ci and
      docker:radio-agent:ci; security-scan.yml jobs `images` and `tools` each
      have a gate; ci.yml runs on `pull_request` and on `push` to main (no
      paths/tags/types narrowing); security-scan.yml keeps a `schedule` cron;
      no job a gate job `needs` (transitively) has a job-level `if:`.
  M1  every manually bumped pin carries `# Review-by: YYYY-MM-DD` (not past, at
      most 90 days ahead) on its line or in the comment block above it:
      `cargo install` lines, BuildKit builder / SBOM generator references, the
      azure/setup-helm `version:` and the fuzz nightly `channel`.
Tree rules:
  T1  rust-toolchain.toml channel is an exact x.y.z version.
  T2  Dockerfile (continuation lines joined): every FROM is
      `image:tag@sha256:<64 hex>` with no `$`, Docker Hub images spelled
      `docker.io/<namespace>/<name>`; every rust stage tag is
      `<channel>-bookworm`; `RUST_VERSION` is defined once, by ARG, as
      `<channel>`; `RUSTUP_TOOLCHAIN` appears once, as
      `ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}`; no P3 pattern in any instruction;
      the node major equals every `node-version:` in the workflows.
  T3  fuzz/rust-toolchain.toml channel is a dated nightly.
  G1  no auto-detected Grype config at the root; .github/grype.yaml holds only
      `ignore`, and every ignore names a CVE/GHSA id and a package (no glob)
      and has a non-empty `# Reason:` and `# Review-by:` (not past, at most 90
      days ahead) and no backtick in its comment block.
  G2  every advisory ignore in .cargo/audit.toml and deny.toml has a non-empty
      `# Reason:` in the comment block above it (or, in deny.toml, a non-empty
      `reason` field) and a `Review-by:` date there (same window).
--online: each `owner/repo@sha # tag` pin must be the commit that tag names in
the upstream repository (catches imposter commits and SHA/comment drift). The
token is never sent on a redirect, and redirects off api.github.com fail.

NIST 800-53 Rev5: SR-4 (provenance of CI inputs), SA-10 (configuration
management of the build), SA-15 (pinned toolchain), SI-2 (exceptions and
manual pins expire), RA-5 (scan fail policy cannot be relaxed silently).
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request

MAX_REVIEW_DAYS = 90
MAX_FILE_BYTES = 4 * 1024 * 1024
API_HOST = "https://api.github.com"
API_TIMEOUT_S = 10
API_MAX_BYTES = 1024 * 1024

HEX40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
# The key may be quoted (`"uses":`, `'uses':`); GitHub honours every form.
USES_KEY = re.compile(r"^\s*(-\s+)?([\"']?)uses\2\s*:\s*(.*)$")
USES_ANY = re.compile(r"\buses[\"']?\s*:")
REMOTE = re.compile(
    r"^(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)(?P<path>/[A-Za-z0-9_./-]+)?"
    r"@(?P<sha>[^\s#]+)(?P<rest>.*)$"
)
TAG_COMMENT = re.compile(r"^\s+#\s*(?P<tag>v\d+(\.\d+){0,2})\s*$")
NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
TAG = re.compile(r"^v[0-9][0-9A-Za-z.+-]*$")
SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
NIGHTLY = re.compile(r"^nightly-\d{4}-\d{2}-\d{2}$")
# CVE, GitHub (GHSA) or Go vulnerability database (GO-YYYY-NNNN) id: Grype
# reports Go-module findings by their GO- id.
VULN_ID = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|GO-\d{4}-\d{4,})$")
REVIEW_BY = re.compile(r"Review-by:\s*(\d{4}-\d{2}-\d{2})\b")
# A `# Reason:` comment line with text on the same line ([ \t], never a newline).
REASON = re.compile(r"^[ \t]*#[ \t]*Reason:[ \t]*\S", re.M)
PRUNE_DIRS = {".git", "target", "node_modules"}
TOOL_IMAGES = ("moby/buildkit", "docker/buildkit-syft-scanner")
TOOL_REF = re.compile(r"(?<![\w./-])(moby/buildkit|docker/buildkit-syft-scanner)([^\s,\"']*)")
TOOL_PINNED = re.compile(r"^:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$")
GRYPE_CONFIG = ".github/grype.yaml"


class Fatal(Exception):
    """A parse, I/O or network error: exit 2, never a pass."""


class Report:
    def __init__(self, root: str) -> None:
        self.root = root
        self.items: list[str] = []

    def add(self, path: str, line: int, rule: str, msg: str) -> None:
        rel = os.path.relpath(path, self.root)
        self.items.append(f"{rel}:{line}: {rule}: {msg}")


def read_text(path: str) -> str:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError as e:
        raise Fatal(f"{path}: cannot read: {e.strerror}") from None
    if len(data) > MAX_FILE_BYTES:
        raise Fatal(f"{path}: larger than {MAX_FILE_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Fatal(f"{path}: not UTF-8") from None


def read_toml(path: str) -> dict:
    try:
        return tomllib.loads(read_text(path))
    except tomllib.TOMLDecodeError as e:
        raise Fatal(f"{path}: invalid TOML: {e}") from None


def toolchain_channel(path: str) -> str:
    doc = read_toml(path)
    tc = doc.get("toolchain")
    channel = tc.get("channel") if isinstance(tc, dict) else None
    if not isinstance(channel, str):
        raise Fatal(f"{path}: no [toolchain].channel string")
    return channel


def workflow_files(root: str) -> list[str]:
    out = []
    wf = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(wf):
        raise Fatal(f"{wf}: missing")
    for name in sorted(os.listdir(wf)):
        if name.endswith((".yml", ".yaml")):
            out.append(os.path.join(wf, name))
    if not out:
        raise Fatal("no workflow files found")
    # A local action can live anywhere (`uses: ./tools/x`), so every action
    # file in the tree is scanned. Pruned directories are build output or
    # installed packages; a `./` reference into one is still resolved and
    # scanned by check_workflows.
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in PRUNE_DIRS)
        for name in sorted(files):
            if name in ("action.yml", "action.yaml"):
                out.append(os.path.join(directory, name))
    return out


def resolve_local_action(root: str, ref: str) -> tuple[str | None, str | None]:
    """Map `./path` to the file it runs, or return an error message."""
    rel = ref[2:].split("#", 1)[0].strip().rstrip("/")
    parts = rel.split("/")
    if not rel or any(p in ("", ".", "..") for p in parts) or "\\" in rel:
        return None, f"local action path is not a plain relative path: {ref}"
    target = os.path.join(root, *parts)
    if not os.path.realpath(target).startswith(os.path.realpath(root) + os.sep):
        return None, f"local action path leaves the repository: {ref}"
    if rel.endswith((".yml", ".yaml")):
        if os.path.isfile(target):
            return target, None
        return None, f"local reusable workflow not found: {ref}"
    for name in ("action.yml", "action.yaml"):
        cand = os.path.join(target, name)
        if os.path.isfile(cand):
            return cand, None
    return None, f"local action has no action.yml or action.yaml (cannot be checked): {ref}"


def strip_quotes(value: str) -> str:
    """Remove one pair of matching quotes around the ref (before any comment)."""
    value = value.strip()
    for q in ('"', "'"):
        if value.startswith(q):
            end = value.find(q, 1)
            if end > 0:
                return value[1:end] + value[end + 1 :]
    return value


def check_uses(rep: Report, path: str, n: int, line: str, pins: list, locals_: list) -> None:
    m = USES_KEY.match(line)
    if not m:
        rep.add(path, n, "P1", "`uses:` in an unsupported form (use block style `uses: ref`)")
        return
    value = strip_quotes(m.group(3))
    if value.startswith("./"):
        locals_.append((path, n, value))
        return
    if value.startswith("docker://"):
        ref = value.split("#", 1)[0].strip()
        if not DIGEST.search(ref) or "$" in ref:
            rep.add(path, n, "P1", f"docker action not pinned by digest: {ref}")
        return
    r = REMOTE.match(value)
    if not r:
        rep.add(path, n, "P1", f"unrecognised action reference: {value}")
        return
    if not HEX40.match(r.group("sha")):
        rep.add(path, n, "P1", f"not pinned to a 40-char lowercase commit SHA: {value}")
        return
    c = TAG_COMMENT.match(r.group("rest"))
    if not c:
        rep.add(path, n, "P1", f"SHA pin without a trailing `# vX.Y.Z` comment: {value}")
        return
    pins.append((path, n, r.group("owner"), r.group("repo"), r.group("sha"), c.group("tag")))


def check_cargo_install(rep: Report, path: str, n: int, line: str) -> None:
    for seg in re.finditer(r"\bcargo\s+install\b([^;&|#\n]*)", line):
        args = seg.group(1).split()
        if "--locked" not in args:
            rep.add(path, n, "P2", "`cargo install` without --locked")
        crates = []
        version = None
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--version" and i + 1 < len(args):
                version = args[i + 1]
                i += 2
                continue
            if a.startswith("--version="):
                version = a.split("=", 1)[1]
            elif not a.startswith("-"):
                crates.append(a)
            i += 1
        if not crates:
            rep.add(path, n, "P2", "`cargo install` with no crate named")
            continue
        for crate in crates:
            if "@" in crate:
                if not SEMVER.match(crate.split("@", 1)[1]) or version is not None:
                    rep.add(path, n, "P2", f"`cargo install {crate}`: need exactly one x.y.z version")
            elif version is None or not SEMVER.match(version) or len(crates) != 1:
                rep.add(path, n, "P2", f"`cargo install {crate}` without an exact --version x.y.z")


# Patterns that select a toolchain other than the pinned one. The first group
# also applies to Dockerfile instructions (T2); the last two are
# workflow-only (the Dockerfile sets RUSTUP_TOOLCHAIN from its ARG, see T2).
TOOLCHAIN_SELECTORS = [
    (re.compile(r"dtolnay/rust-toolchain"), "dtolnay/rust-toolchain floats; use rustup with rust-toolchain.toml"),
    (re.compile(r"\b(cargo|rustc|rustdoc)\s+\+"), "`cargo +<toolchain>` bypasses the pinned rust-toolchain.toml"),
    (re.compile(r"\brustup\s+default\b"), "`rustup default` bypasses the pinned rust-toolchain.toml"),
    (re.compile(r"\brustup\s+(override|run)\b"), "`rustup override` / `rustup run` beat the pinned rust-toolchain.toml"),
    (re.compile(r"\btoolchain\s*:\s*['\"]?(stable|beta|nightly)\b"), "floating toolchain channel"),
    (re.compile(r"\brustup\b.*\b(stable|beta|nightly)\b(?!-\d)"), "rustup with a floating channel"),
]
TOOLCHAIN_FORBIDDEN = TOOLCHAIN_SELECTORS + [
    (re.compile(r"\bRUSTUP_TOOLCHAIN\b"), "RUSTUP_TOOLCHAIN overrides the pinned rust-toolchain.toml"),
    (re.compile(r"\bRUST_VERSION\b"), "RUST_VERSION is set only by the Dockerfile ARG (no --build-arg)"),
]

BUILDER_REF = re.compile(r"\b(image|generator)=([^\s,\"']+)")
ENV_REF = re.compile(r"^\$(\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}|\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$")


def indent_of(raw: str) -> int:
    return len(raw) - len(raw.lstrip(" "))


def is_content(raw: str) -> bool:
    s = raw.strip()
    return bool(s) and not s.startswith("#")


def scalar(value: str) -> str:
    """A plain or quoted YAML scalar without its trailing comment."""
    value = value.strip()
    if value[:1] in ('"', "'"):
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value
    return re.sub(r"\s+#.*$", "", value).strip()


KEY_LINE = re.compile(r"^(\s*)(-\s+)?([\"']?)([A-Za-z0-9_-]+)\3\s*:(\s+(.*))?$")


class Step:
    """One `- …` step: its top-level keys and its `with:` keys (value, line)."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[str, int]] = {}
        self.with_: dict[str, tuple[str, int]] = {}
        self.duplicates: list[tuple[str, int]] = []


def parse_step(lines: list[str], i: int) -> Step:
    """Parse the block-style step whose `uses:` key is on line index i."""
    dash = re.compile(r"^(\s*)-\s+")
    m = dash.match(lines[i])
    key_indent = len(m.group(0)) if m else indent_of(lines[i])
    start, dash_indent = i, (len(m.group(1)) if m else key_indent - 2)
    if not m:
        for j in range(i - 1, -1, -1):
            if not is_content(lines[j]):
                continue
            d = dash.match(lines[j])
            if d and len(d.group(0)) == key_indent:
                start, dash_indent = j, len(d.group(1))
                break
            if indent_of(lines[j]) < key_indent:
                break
    step = Step()
    in_with = None
    for k in range(start, len(lines)):
        raw = lines[k]
        if not is_content(raw):
            continue
        if k > start and indent_of(raw) <= dash_indent:
            break
        km = KEY_LINE.match(raw)
        if not km:
            continue
        ind = len(km.group(1)) + len(km.group(2) or "")
        key, value = km.group(4), scalar(km.group(6) or "")
        if ind == key_indent:
            target = step.keys
            in_with = ind if key == "with" else None
        elif in_with is not None and ind > in_with:
            target = step.with_
        else:
            continue
        if key in target:
            step.duplicates.append((key, k + 1))
        target[key] = (value, k + 1)
    return step


def job_blocks(lines: list[str]) -> list[tuple[str, int, int]]:
    """(name, first index, end index) of each job under the top-level `jobs:`."""
    start = next((i for i, raw in enumerate(lines) if re.match(r"^jobs\s*:\s*(#.*)?$", raw)), None)
    if start is None:
        return []
    end_all = next((i for i in range(start + 1, len(lines)) if is_content(lines[i]) and indent_of(lines[i]) == 0), len(lines))
    heads: list[tuple[str, int]] = []
    job_indent = None
    for i in range(start + 1, end_all):
        if not is_content(lines[i]):
            continue
        if job_indent is None:
            job_indent = indent_of(lines[i])
        if indent_of(lines[i]) == job_indent:
            m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:", lines[i])
            heads.append((m.group(1) if m else "?", i))
    return [(name, i, heads[k + 1][1] if k + 1 < len(heads) else end_all) for k, (name, i) in enumerate(heads)]


def uses_value(raw: str) -> str | None:
    m = USES_KEY.match(raw)
    return strip_quotes(m.group(3)) if m else None


def check_scan_policy(rep: Report, root: str, path: str, lines: list[str]) -> dict[str, dict[str, int]]:
    """S1: the Grype fail policy and the npm audit level live in workflow inputs.

    Returns the gate steps per job and image (workflows only) for the presence rules.
    """
    is_workflow = os.path.dirname(path) == os.path.join(root, ".github", "workflows")
    for n, raw in enumerate(lines, 1):
        if "GRYPE_" in raw:
            rep.add(path, n, "S1", "GRYPE_* settings are not allowed (they override .github/grype.yaml and the inputs)")
        if not is_content(raw):
            continue
        if re.search(r"\bcontinue-on-error\b", raw):
            rep.add(path, n, "S1", "continue-on-error is not allowed (it turns a failing gate into a pass)")
        if re.search(r"\bnpm\s+audit\b", raw) and not re.match(r"^\s*(-\s+)?name\s*:", raw):
            level = re.search(r"--audit-level[= ]+([a-z]+)", raw)
            if not level or level.group(1) not in ("info", "low", "moderate"):
                rep.add(path, n, "S1", "`npm audit` needs --audit-level=moderate (or lower)")
            if "||" in raw:
                rep.add(path, n, "S1", "`npm audit … ||` hides its failure")
        v = uses_value(raw)
        if v and v.startswith("anchore/scan-action") and not is_workflow:
            rep.add(path, n, "S1", "anchore/scan-action is allowed only in .github/workflows (S1 checks jobs there)")
    job_gates: dict[str, dict[str, int]] = {}
    if not is_workflow:
        return job_gates
    # POAM: S1 polices anchore/scan-action steps only; a Grype (or other
    # scanner) run from a `run:` step is not recognised and relies on review.
    for job, first, end in job_blocks(lines):
        gates: dict[str, int] = {}
        scanned: dict[str, int] = {}
        for i in range(first, end):
            v = uses_value(lines[i]) if is_content(lines[i]) else None
            if not v or not v.startswith("anchore/scan-action"):
                continue
            n = i + 1
            step = parse_step(lines, i)
            for key, kn in step.duplicates:
                rep.add(path, kn, "S1", f"duplicate key `{key}` in a scan step")
            w = step.with_
            image = w.get("image", ("", n))[0]
            if not image:
                rep.add(path, n, "S1", "scan step without `image:`")
                continue
            scanned.setdefault(image, n)
            if w.get("config", ("", n))[0] != GRYPE_CONFIG:
                rep.add(path, n, "S1", f"scan step must use `config: {GRYPE_CONFIG}`")
            fail_build = w.get("fail-build", ("", n))[0]
            if fail_build == "true":
                gates[image] = gates.get(image, 0) + 1
                if w.get("only-fixed", ("", n))[0] != "true":
                    rep.add(path, n, "S1", "gate needs `only-fixed: true`")
                if w.get("severity-cutoff", ("", n))[0] != "high":
                    rep.add(path, n, "S1", "gate needs `severity-cutoff: high`")
                cond = step.keys.get("if")
                if cond and cond[0] != "${{ !cancelled() }}":
                    rep.add(path, cond[1], "S1", "a gate may only be conditioned on `${{ !cancelled() }}`")
            elif fail_build != "false":
                rep.add(path, n, "S1", "scan step needs a literal `fail-build: true` (gate) or `false` (report)")
        job_gates[job] = gates
        for image, n in scanned.items():
            if gates.get(image, 0) != 1:
                rep.add(path, n, "S1", f"job {job}: image {image} needs exactly one gate step, found {gates.get(image, 0)}")
        if gates:
            job_key = indent_of(lines[first]) + 2
            for k in range(first + 1, end):
                if is_content(lines[k]) and indent_of(lines[k]) == job_key and re.match(r"^\s*if\s*:", lines[k]):
                    rep.add(path, k + 1, "S1", f"job {job} runs a scan gate and must not be conditional (a skipped job passes)")
        if scanned:
            text = "\n".join(lines[first:end])
            for arch in ("amd64", "arm64"):
                if not re.search(rf"\barch\s*:\s*\[?[^\n\]]*\b{arch}\b", text):
                    rep.add(path, first + 1, "S1", f"job {job} scans images but its matrix does not cover {arch}")
    check_gate_needs(rep, path, lines, {job for job, g in job_gates.items() if g})
    return job_gates


def children(lines: list[str], start: int, end: int) -> list[tuple[str | None, str, int, int]]:
    """Direct children (key, value, index, end index) of the block lines[start:end].

    A sequence item (`- …`) or a line that is not `key:` has key None.
    """
    heads: list[tuple[str | None, str, int]] = []
    ind = None
    for i in range(start, end):
        raw = lines[i]
        if not is_content(raw):
            continue
        if ind is None:
            ind = indent_of(raw)
        if indent_of(raw) != ind:
            continue
        km = KEY_LINE.match(raw)
        if km and not km.group(2):
            heads.append((km.group(4), scalar(km.group(6) or ""), i))
        else:
            heads.append((None, raw.strip(), i))
    return [(k, v, i, heads[j + 1][2] if j + 1 < len(heads) else end) for j, (k, v, i) in enumerate(heads)]


def seq_values(lines: list[str], value: str, i: int, end: int) -> list[str]:
    """The items of a flow (`[a, b]`), scalar or block (`- a`) sequence value."""
    if value.startswith("["):
        return [strip_quotes(x.strip()) for x in value.strip("[]").split(",") if x.strip()]
    if value:
        return [strip_quotes(value)]
    out = []
    for k in range(i + 1, end):
        m = re.match(r"^\s*-\s+(.*)$", lines[k]) if is_content(lines[k]) else None
        if m:
            out.append(strip_quotes(scalar(m.group(1))))
    return out


def job_keys(lines: list[str], first: int, end: int) -> dict[str, tuple[str, int, int]]:
    """Job-level keys of the job whose header is lines[first]: key -> (value, index, end index)."""
    return {k: (v, i, e) for k, v, i, e in children(lines, first + 1, end) if k}


def check_gate_needs(rep: Report, path: str, lines: list[str], gate_jobs: set[str]) -> None:
    """S1: a job a gate job needs (transitively) has no job-level `if:` (skipping it skips the gate)."""
    jobs = {name: job_keys(lines, first, end) for name, first, end in job_blocks(lines)}
    for gate in sorted(gate_jobs):
        seen: set[str] = set()
        queue = [gate]
        while queue:
            name = queue.pop(0)
            keys = jobs.get(name, {})
            needs = keys.get("needs")
            for dep in seq_values(lines, needs[0], needs[1], needs[2]) if needs else []:
                if dep in seen or dep not in jobs:
                    continue
                seen.add(dep)
                queue.append(dep)
                cond = jobs[dep].get("if")
                if cond:
                    rep.add(path, cond[1] + 1, "S1", f"job {dep} is needed by scan gate job {gate} and must not be conditional (a skipped dependency skips the gate)")


Trigger = tuple[dict[str, tuple[str, int, int]], int, int]


def workflow_triggers(lines: list[str]) -> dict[str, Trigger]:
    """The `on:` events of a workflow: event -> (filter keys, block start, block end).

    Filter keys map to (value, index, end index); an inline event value
    (`schedule: [...]`, `push: null`) is recorded under the key "?".
    """
    for key, value, i, end in children(lines, 0, len(lines)):
        if key not in ("on", "true"):
            continue
        if value:
            return {e: ({}, i, i) for e in seq_values(lines, value, i, end)}
        out: dict[str, Trigger] = {}
        for ev, ev_value, j, ev_end in children(lines, i + 1, end):
            if ev is None:
                out.update({e: ({}, j, j) for e in seq_values(lines, ev_value.lstrip("- "), j, j + 1)})
            elif ev_value:
                out[ev] = ({"?": (ev_value, j, j + 1)}, j, j + 1)
            else:
                out[ev] = ({k: (v, a, b) for k, v, a, b in children(lines, j + 1, ev_end) if k}, j + 1, ev_end)
        return out
    return {}


CI_GATE_IMAGES = ("docker:radio-gateway:ci", "docker:radio-agent:ci")
WEEKLY_GATE_JOBS = ("images", "tools")


def check_scan_presence(rep: Report, root: str, gates: dict[str, dict[str, dict[str, int]]]) -> None:
    """S1 presence: the scans themselves cannot be deleted or stop running."""
    wf = os.path.join(root, ".github", "workflows")
    ci, weekly = os.path.join(wf, "ci.yml"), os.path.join(wf, "security-scan.yml")
    for path in (ci, weekly):
        if not os.path.exists(path):
            rep.add(path, 0, "S1", "workflow is missing (it runs the Grype gates)")
    if os.path.exists(ci):
        container = gates.get(os.path.realpath(ci), {}).get("container", {})
        for image in CI_GATE_IMAGES:
            if container.get(image, 0) != 1:
                rep.add(ci, 0, "S1", f"job container needs exactly one Grype gate for {image}, found {container.get(image, 0)}")
        lines = read_text(ci).splitlines()
        on = workflow_triggers(lines)
        for event in ("pull_request", "push"):
            if event not in on:
                rep.add(ci, 0, "S1", f"ci.yml must run on `{event}`" + (" to main" if event == "push" else ""))
                continue
            filters = on[event][0]
            for bad in ("?", "paths", "paths-ignore", "branches-ignore", "tags", "tags-ignore", "types"):
                if bad in filters:
                    msg = f"must not be narrowed by `{bad}`" if bad != "?" else "must be a bare event or a mapping of filters"
                    rep.add(ci, filters[bad][1] + 1, "S1", f"ci.yml `{event}` {msg}")
            if "branches" in filters:
                v, a, b = filters["branches"]
                if "main" not in seq_values(lines, v, a, b):
                    rep.add(ci, a + 1, "S1", f"ci.yml `{event}` branches must include main")
    if os.path.exists(weekly):
        jobs = gates.get(os.path.realpath(weekly), {})
        for job in WEEKLY_GATE_JOBS:
            if sum(jobs.get(job, {}).values()) < 1:
                rep.add(weekly, 0, "S1", f"security-scan.yml job {job} must contain a Grype gate")
        lines = read_text(weekly).splitlines()
        sched = workflow_triggers(lines).get("schedule")
        if sched is None or not re.search(r"\bcron\s*:\s*\S", "\n".join(lines[sched[1] : sched[2]])):
            rep.add(weekly, 0, "S1", "security-scan.yml must keep its `schedule` with a cron (weekly scan)")


def review_text(lines: list[str], idx: int) -> str:
    """The comment block directly above line idx plus the line itself."""
    return comment_block_above(lines, idx) + "\n" + lines[idx]


def check_manual_pins(rep: Report, path: str, lines: list[str], today: datetime.date) -> None:
    """M1: pins Dependabot cannot bump carry a review date."""
    for i, raw in enumerate(lines):
        if not is_content(raw):
            continue
        n = i + 1
        if re.search(r"\bcargo\s+install\b", raw) or TOOL_REF.search(raw):
            review_date(rep, path, n, "M1", review_text(lines, i), today)
        v = uses_value(raw)
        if v and v.startswith("azure/setup-helm@"):
            step = parse_step(lines, i)
            ver = step.with_.get("version")
            if not ver:
                rep.add(path, n, "M1", "azure/setup-helm needs a pinned `version:`")
            else:
                review_date(rep, path, ver[1], "M1", review_text(lines, ver[1] - 1), today)


def check_tool_images(rep: Report, root: str, seen: dict[str, dict[str, list[tuple[str, int]]]]) -> None:
    """P4: one pinned digest per BuildKit tool image, scanned weekly."""
    scan = os.path.join(root, ".github", "workflows", "security-scan.yml")
    for name in TOOL_IMAGES:
        refs = seen.get(name, {})
        if len(refs) > 1:
            for ref, places in sorted(refs.items()):
                path, n = places[0]
                rep.add(path, n, "P4", f"{name} is pinned to different digests across workflows ({ref})")
        places = [p for ps in refs.values() for p in ps]
        if places and os.path.exists(scan) and not any(p == scan for p, _ in places):
            path, n = places[0]
            rep.add(path, n, "P4", f"{name} is not scanned by .github/workflows/security-scan.yml")


def check_workflows(rep: Report, root: str, files: list[str], today: datetime.date) -> tuple[list, list]:
    pins: list = []
    node_versions: list = []
    tools: dict[str, dict[str, list[tuple[str, int]]]] = {}
    gates: dict[str, dict[str, dict[str, int]]] = {}
    queue = list(files)
    done: set[str] = set()
    while queue:
        path = queue.pop(0)
        real = os.path.realpath(path)
        if real in done:
            continue
        done.add(real)
        lines = read_text(path).splitlines()
        locals_: list = []
        env_values: dict[str, list[str]] = {}
        for raw in lines:
            m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(\S+)\s*(#.*)?$", raw)
            if m:
                env_values.setdefault(m.group(1), []).append(strip_quotes(m.group(2)))
        gates[real] = check_scan_policy(rep, root, path, lines)
        check_manual_pins(rep, path, lines, today)
        for n, raw in enumerate(lines, 1):
            if raw.lstrip().startswith("#"):
                continue
            if USES_ANY.search(raw):
                check_uses(rep, path, n, raw, pins, locals_)
            for t in TOOL_REF.finditer(raw):
                if not TOOL_PINNED.match(t.group(2)):
                    rep.add(path, n, "P4", f"{t.group(1)}{t.group(2)} is not `name:tag@sha256:<64 hex>`")
                else:
                    tools.setdefault(t.group(1), {}).setdefault(t.group(1) + t.group(2), []).append((path, n))
            if re.search(r"\bcargo\s+install\b", raw):
                check_cargo_install(rep, path, n, raw)
            for pat, msg in TOOLCHAIN_FORBIDDEN:
                if pat.search(raw):
                    rep.add(path, n, "P3", msg)
            for b in BUILDER_REF.finditer(raw):
                ref = b.group(2)
                e = ENV_REF.match(ref)
                if e:
                    var = e.group(2) or e.group(3) or e.group(4)
                    vals = env_values.get(var, [])
                    if not vals or not all(DIGEST.search(v) and "$" not in v for v in vals):
                        rep.add(path, n, "P4", f"{b.group(1)}= via ${var}, which is not set to a digest-pinned ref in this file")
                elif not DIGEST.search(ref) or "$" in ref:
                    rep.add(path, n, "P4", f"{b.group(1)}={ref} is not pinned by @sha256 digest")
            if re.search(r"\b(pull_request_target|workflow_run)\b", raw):
                rep.add(path, n, "P5", "privileged trigger (pull_request_target/workflow_run) is not allowed")
            nv = re.match(r"^\s*node-version\s*:\s*['\"]?([^'\"\s#]+)", raw)
            if nv:
                node_versions.append((path, n, nv.group(1)))
        for lpath, n, ref in locals_:
            target, err = resolve_local_action(root, ref)
            if err:
                rep.add(lpath, n, "P1", err)
            elif os.path.realpath(target) not in done:
                queue.append(target)
    check_tool_images(rep, root, tools)
    check_scan_presence(rep, root, gates)
    return pins, node_versions


def dockerfile_instructions(lines: list[str]) -> list[tuple[int, str]]:
    """Logical instructions (continuation lines joined; comment lines inside a
    continuation dropped, as BuildKit does), each with its first line number."""
    out: list[tuple[int, str]] = []
    buf: str | None = None
    first = 0
    for n, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if buf is None:
            buf, first = s, n
        else:
            buf = f"{buf} {s}"
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            continue
        out.append((first, buf))
        buf = None
    if buf is not None:
        out.append((first, buf))
    return out


DOCKER_HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com")


def canonical_image(repo: str) -> str:
    """`rust`, `library/rust`, `index.docker.io/library/rust`, … -> docker.io/library/rust."""
    parts = repo.lower().split("/")
    host = parts[0]
    if len(parts) == 1 or ("." not in host and ":" not in host and host != "localhost"):
        parts = ["docker.io"] + parts
    elif host in DOCKER_HUB_HOSTS:
        parts[0] = "docker.io"
    if parts[0] == "docker.io" and len(parts) == 2:
        parts.insert(1, "library")
    return "/".join(parts)


def env_names(args: str) -> list[str]:
    """Variable names an ENV or ARG instruction sets (`K=V …` or legacy `K V`)."""
    toks = args.split()
    if not toks:
        return []
    if "=" not in toks[0]:
        return [toks[0]]
    return [t.split("=", 1)[0] for t in toks if "=" in t]


def check_dockerfile(rep: Report, root: str, channel: str, node_versions: list) -> None:
    path = os.path.join(root, "deployments", "container", "Dockerfile")
    lines = read_text(path).splitlines()
    stages: set[str] = set()
    rust_froms = 0
    node_majors = []
    rust_args = []
    rustup_ok = 0
    for n, s in dockerfile_instructions(lines):
        word, _, rest = s.partition(" ")
        word = word.upper()
        rest = rest.strip()
        if word != "FROM":
            for pat, msg in TOOLCHAIN_SELECTORS:
                if pat.search(s):
                    rep.add(path, n, "T2", msg)
        if word == "ARG":
            for tok in rest.split():
                name, eq, val = tok.partition("=")
                if name == "RUST_VERSION":
                    rust_args.append((n, val if eq else None))
            continue
        if word == "ENV":
            toks = rest.split()
            if "RUST_VERSION" in env_names(rest):
                rep.add(path, n, "T2", "RUST_VERSION is set only by its ARG (ENV would override it)")
            for tok in toks:
                if tok in ("RUSTUP_TOOLCHAIN=${RUST_VERSION}", "RUSTUP_TOOLCHAIN=$RUST_VERSION"):
                    rustup_ok += 1
            bad = len(re.findall(r"\bRUSTUP_TOOLCHAIN\b", s)) - sum(
                1 for tok in toks if tok in ("RUSTUP_TOOLCHAIN=${RUST_VERSION}", "RUSTUP_TOOLCHAIN=$RUST_VERSION")
            )
            if bad:
                rep.add(path, n, "T2", "RUSTUP_TOOLCHAIN must be exactly `ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}`")
            continue
        if word != "FROM":
            if re.search(r"\bRUSTUP_TOOLCHAIN\b", s):
                rep.add(path, n, "T2", "RUSTUP_TOOLCHAIN is set only by `ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}`")
            if re.search(r"\bRUST_VERSION=", s):
                rep.add(path, n, "T2", "RUST_VERSION is set only by its ARG")
            continue
        toks = [t for t in rest.split() if not t.startswith("--")]
        if not toks:
            rep.add(path, n, "T2", "FROM without an image")
            continue
        image = toks[0]
        if len(toks) >= 3 and toks[1].upper() == "AS":
            alias = toks[2].lower()
        else:
            alias = None
        if image.lower() in stages:
            if alias:
                stages.add(alias)
            continue
        if alias:
            stages.add(alias)
        if "$" in image:
            rep.add(path, n, "T2", f"FROM uses a build argument ({image}); Dependabot cannot update it")
            continue
        if not DIGEST.search(image):
            rep.add(path, n, "T2", f"base image not pinned by @sha256 index digest: {image}")
            continue
        name = image.split("@", 1)[0]
        if ":" not in name.rsplit("/", 1)[-1]:
            rep.add(path, n, "T2", f"base image has a digest but no tag (Dependabot needs both): {image}")
            continue
        repo, tag = name.rsplit(":", 1)
        canon = canonical_image(repo)
        if canon != repo:
            rep.add(path, n, "T2", f"spell the image in full as {canon} (one name per image keeps the version checks and Dependabot consistent): {repo}")
        if canon == "docker.io/library/rust":
            rust_froms += 1
            if tag != f"{channel}-bookworm":
                rep.add(path, n, "T2", f"rust tag {tag} != rust-toolchain.toml channel {channel} (+ -bookworm)")
        elif canon == "docker.io/library/node":
            m = re.match(r"^(\d+)", tag)
            if not m:
                rep.add(path, n, "T2", f"node tag {tag} has no major version")
            else:
                node_majors.append((n, m.group(1)))
    if rust_froms == 0:
        rep.add(path, 0, "T2", "no docker.io/library/rust base image found")
    if len(rust_args) != 1:
        rep.add(path, 0, "T2", f"expected exactly one `ARG RUST_VERSION=<channel>`, found {len(rust_args)}")
    for n, val in rust_args:
        if val != channel:
            rep.add(path, n, "T2", f"ARG RUST_VERSION={val} != rust-toolchain.toml channel {channel}")
    if rustup_ok != 1:
        rep.add(path, 0, "T2", f"expected exactly one `ENV RUSTUP_TOOLCHAIN=${{RUST_VERSION}}`, found {rustup_ok}")
    if not node_majors:
        rep.add(path, 0, "T2", "no docker.io/library/node base image found")
    for n, major in node_majors:
        for wpath, wn, ver in node_versions:
            if ver.split(".", 1)[0] != major:
                rep.add(wpath, wn, "T2", f"node-version {ver} != Dockerfile node major {major} (line {n})")


def review_date(rep: Report, path: str, n: int, rule: str, text: str, today: datetime.date) -> None:
    dates = REVIEW_BY.findall(text)
    if len(dates) != 1:
        rep.add(path, n, rule, "needs exactly one `Review-by: YYYY-MM-DD` line")
        return
    try:
        d = datetime.date.fromisoformat(dates[0])
    except ValueError:
        rep.add(path, n, rule, f"invalid Review-by date {dates[0]}")
        return
    if d < today:
        rep.add(path, n, rule, f"Review-by {d} has passed: re-justify or remove the exception")
    elif (d - today).days > MAX_REVIEW_DAYS:
        rep.add(path, n, rule, f"Review-by {d} is more than {MAX_REVIEW_DAYS} days ahead")


def comment_block_above(lines: list[str], idx: int) -> str:
    out = []
    j = idx - 1
    while j >= 0 and lines[j].lstrip().startswith("#"):
        out.append(lines[j])
        j -= 1
    return "\n".join(reversed(out))


def check_grype(rep: Report, root: str, today: datetime.date) -> None:
    for name in (".grype.yaml", ".grype.yml", ".grype"):
        if os.path.lexists(os.path.join(root, name)):
            rep.add(os.path.join(root, name), 0, "G1", "auto-detected Grype config at the root is not allowed; use .github/grype.yaml")
    path = os.path.join(root, ".github", "grype.yaml")
    lines = read_text(path).splitlines()
    in_ignore = False
    seen_ignore = False
    entry_idx = None

    def close_entry(end: int) -> None:
        if entry_idx is None:
            return
        body = "\n".join(lines[entry_idx + 1 : end])
        name = re.search(r"^\s+name\s*:\s*(\S.*?)\s*$", body, re.M)
        if not re.search(r"^\s+package\s*:\s*$", body, re.M) or not name:
            rep.add(path, entry_idx + 1, "G1", "ignore entry needs `package:` with `name:`")
        elif not re.match(r"^['\"]?[A-Za-z0-9][A-Za-z0-9._+:@/-]*['\"]?$", name.group(1)):
            rep.add(path, entry_idx + 1, "G1", f"package name {name.group(1)} must be one exact package (no glob or comment)")

    for i, raw in enumerate(lines):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if not raw.startswith((" ", "\t", "-")):
            close_entry(i)
            entry_idx = None
            m = re.match(r"^ignore\s*:\s*(.*?)\s*(#.*)?$", raw)
            if not m:
                rep.add(path, i + 1, "G1", f"only the `ignore` key is allowed in .github/grype.yaml: {s}")
                in_ignore = False
                continue
            if seen_ignore:
                rep.add(path, i + 1, "G1", "duplicate `ignore` key")
            seen_ignore = True
            if m.group(1) == "[]":
                in_ignore = False
            elif m.group(1) == "":
                in_ignore = True
            else:
                rep.add(path, i + 1, "G1", "`ignore` must be `[]` or a block list")
                in_ignore = False
            continue
        if not in_ignore:
            rep.add(path, i + 1, "G1", f"unexpected content: {s}")
            continue
        if re.match(r"^\s*-\s", raw) or s == "-":
            close_entry(i)
            entry_idx = i
            m = re.match(r"^\s*-\s+vulnerability\s*:\s*['\"]?([^'\"\s#]+)['\"]?\s*(#.*)?$", raw)
            if not m:
                rep.add(path, i + 1, "G1", "every ignore entry must start with `- vulnerability: <id>`")
                continue
            if not VULN_ID.match(m.group(1)):
                rep.add(path, i + 1, "G1", f"vulnerability id {m.group(1)} is not a CVE, GHSA or GO id")
            block = comment_block_above(lines, i)
            if "`" in block:
                rep.add(path, i + 1, "G1", "no backticks in an exception's comments (they are printed in the job summary)")
            if not REASON.search(block):
                rep.add(path, i + 1, "G1", "ignore entry needs a `# Reason:` comment directly above it")
            review_date(rep, path, i + 1, "G1", block, today)
    close_entry(len(lines))
    if not seen_ignore:
        rep.add(path, 0, "G1", "missing `ignore:` key")


def check_advisory_ignores(rep: Report, root: str, today: datetime.date) -> None:
    """G2 over .cargo/audit.toml and deny.toml [advisories].ignore."""
    for rel in (os.path.join(".cargo", "audit.toml"), "deny.toml"):
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        doc = read_toml(path)
        adv = doc.get("advisories", {})
        entries = adv.get("ignore", []) if isinstance(adv, dict) else None
        if not isinstance(entries, list):
            raise Fatal(f"{path}: [advisories].ignore is not a list")
        ids = []
        for e in entries:
            adv_id = e.get("id") if isinstance(e, dict) else e
            if not isinstance(adv_id, str):
                raise Fatal(f"{path}: [advisories].ignore entry without an id")
            field = e.get("reason") if isinstance(e, dict) else None
            ids.append((adv_id, isinstance(field, str) and bool(field.strip())))
        lines = read_text(path).splitlines()
        for adv_id, has_field in ids:
            pat = re.compile(rf'^\s*(\{{\s*id\s*=\s*)?"{re.escape(adv_id)}"')
            hits = [i for i, line in enumerate(lines) if pat.match(line)]
            if len(hits) != 1:
                rep.add(path, 0, "G2", f"{adv_id}: put the id on its own line under its comment block")
                continue
            block = comment_block_above(lines, hits[0])
            if not REASON.search(block) and not has_field:
                rep.add(path, hits[0] + 1, "G2", f"{adv_id}: needs a non-empty `# Reason:` comment directly above it")
            review_date(rep, path, hits[0] + 1, "G2", block, today)


class SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https://api.github.com (repository renames)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        want = urllib.parse.urlsplit(API_HOST)
        got = urllib.parse.urlsplit(newurl)
        if (got.scheme, got.netloc) != (want.scheme, want.netloc):
            raise Fatal(f"GET {req.full_url}: refusing redirect to {got.scheme}://{got.netloc}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_request(url: str, token: str | None) -> urllib.request.Request:
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "check-pins"})
    if token:
        # Unredirected: urllib never copies it onto a redirected request.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    return req


OPENER = urllib.request.build_opener(SameHostRedirect)


def api_get(url: str, token: str | None) -> dict:
    req = build_request(url, token)
    try:
        with OPENER.open(req, timeout=API_TIMEOUT_S) as resp:
            body = resp.read(API_MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"__not_found__": True}
        raise Fatal(f"GET {url}: HTTP {e.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise Fatal(f"GET {url}: {e}") from None
    if len(body) > API_MAX_BYTES:
        raise Fatal(f"GET {url}: response larger than {API_MAX_BYTES} bytes")
    try:
        doc = json.loads(body)
    except ValueError:
        raise Fatal(f"GET {url}: invalid JSON") from None
    if not isinstance(doc, dict):
        raise Fatal(f"GET {url}: unexpected JSON")
    return doc


def check_online(rep: Report, pins: list) -> None:
    token = os.environ.get("GITHUB_TOKEN") or None
    cache: dict[tuple[str, str, str], str | None] = {}
    for path, n, owner, repo, sha, tag in pins:
        if not (NAME.match(owner) and NAME.match(repo) and TAG.match(tag)) or ".." in owner + repo:
            raise Fatal(f"{path}:{n}: refusing to query {owner}/{repo} {tag}")
        key = (owner.lower(), repo.lower(), tag)
        if key not in cache:
            doc = api_get(f"{API_HOST}/repos/{owner}/{repo}/git/ref/tags/{tag}", token)
            commit = None
            if not doc.get("__not_found__"):
                obj = doc.get("object")
                for _ in range(4):
                    if not isinstance(obj, dict) or not isinstance(obj.get("sha"), str) or not HEX40.match(obj["sha"]):
                        raise Fatal(f"{owner}/{repo} {tag}: unexpected ref object")
                    if obj.get("type") == "commit":
                        commit = obj["sha"]
                        break
                    if obj.get("type") != "tag":
                        raise Fatal(f"{owner}/{repo} {tag}: ref points to a {obj.get('type')}")
                    tdoc = api_get(f"{API_HOST}/repos/{owner}/{repo}/git/tags/{obj['sha']}", token)
                    if tdoc.get("__not_found__"):
                        raise Fatal(f"{owner}/{repo} {tag}: tag object not found")
                    obj = tdoc.get("object")
                else:
                    raise Fatal(f"{owner}/{repo} {tag}: tag chain too deep")
            cache[key] = commit
        commit = cache[key]
        if commit is None:
            rep.add(path, n, "P1-online", f"{owner}/{repo}: tag {tag} not found upstream")
        elif commit != sha:
            rep.add(path, n, "P1-online", f"{owner}/{repo}@{sha}: SHA does not match tag {tag} ({commit})")


def main(argv: list[str]) -> int:
    args = argv[1:]
    online = False
    today = datetime.datetime.now(datetime.timezone.utc).date()
    root = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--online":
            online = True
        elif a == "--today" and i + 1 < len(args):
            try:
                today = datetime.date.fromisoformat(args[i + 1])
            except ValueError:
                print(__doc__)
                return 2
            i += 1
        elif root is None and not a.startswith("-"):
            root = a
        else:
            print(__doc__)
            return 2
        i += 1
    if root is None or not os.path.isdir(root):
        print(__doc__)
        return 2
    root = os.path.abspath(root)
    rep = Report(root)
    try:
        channel = toolchain_channel(os.path.join(root, "rust-toolchain.toml"))
        if not SEMVER.match(channel):
            rep.add(os.path.join(root, "rust-toolchain.toml"), 0, "T1", f"channel {channel!r} is not an exact x.y.z version")
        fuzz_channel = toolchain_channel(os.path.join(root, "fuzz", "rust-toolchain.toml"))
        fuzz_path = os.path.join(root, "fuzz", "rust-toolchain.toml")
        if not NIGHTLY.match(fuzz_channel):
            rep.add(fuzz_path, 0, "T3", f"channel {fuzz_channel!r} is not nightly-YYYY-MM-DD")
        fuzz_lines = read_text(fuzz_path).splitlines()
        hit = [i for i, raw in enumerate(fuzz_lines) if re.match(r"^\s*channel\s*=", raw)]
        if len(hit) != 1:
            rep.add(fuzz_path, 0, "M1", "put `channel = …` on one line under its `# Review-by:` comment")
        else:
            review_date(rep, fuzz_path, hit[0] + 1, "M1", review_text(fuzz_lines, hit[0]), today)
        pins, node_versions = check_workflows(rep, root, workflow_files(root), today)
        check_dockerfile(rep, root, channel, node_versions)
        check_grype(rep, root, today)
        check_advisory_ignores(rep, root, today)
        if online:
            check_online(rep, pins)
    except Fatal as e:
        print(f"error: {e}")
        return 2
    for item in rep.items:
        print(item)
    mode = "online" if online else "offline"
    print(f"{len(rep.items)} pin violation(s) ({mode}, {len(pins)} action pin(s) checked)")
    return 1 if rep.items else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
