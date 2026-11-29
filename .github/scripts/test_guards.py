"""Self-tests for the supply-chain guard scripts in this directory.

Usage: python3 -I .github/scripts/test_guards.py [-v]

Each case copies the relevant repository files (or builds a fixture) in a
temporary directory, applies one mutation and runs the guard as a black box
(`python3 -I <script> …`), asserting the exit code and part of the message.
No network: the `--online` mode of check_pins.py is exercised by CI and by hand.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PINS = os.path.join(HERE, "check_pins.py")
LICENSES = os.path.join(HERE, "check_npm_licenses.py")
OCI = os.path.join(HERE, "check_oci_attestations.py")

TODAY = datetime.date(2026, 12, 1)
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
D64 = "0" * 64


def run(*args: str) -> tuple[int, str]:
    p = subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def days(n: int) -> str:
    return (TODAY + datetime.timedelta(days=n)).isoformat()


class Tree:
    """A scratch copy of the files check_pins.py reads, with dated exceptions."""

    FILES = [
        "rust-toolchain.toml",
        "fuzz/rust-toolchain.toml",
        "deployments/container/Dockerfile",
        "deny.toml",
    ]

    def __init__(self, tmp: str) -> None:
        self.root = tmp
        shutil.copytree(os.path.join(REPO, ".github", "workflows"), os.path.join(tmp, ".github", "workflows"))
        for rel in self.FILES:
            os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
            shutil.copy(os.path.join(REPO, rel), os.path.join(tmp, rel))
        # Dated exceptions are synthetic so the tests do not depend on today's date.
        self.write(
            ".cargo/audit.toml",
            "[advisories]\nignore = [\n    # Reason: lockfile only.\n"
            f"    # Review-by: {days(30)}\n    \"RUSTSEC-2026-0459\",\n]\n",
        )
        self.write(".github/grype.yaml", "ignore: []\n")

    def path(self, rel: str) -> str:
        return os.path.join(self.root, rel)

    def write(self, rel: str, text: str) -> None:
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "w", encoding="utf-8") as f:
            f.write(text)

    def read(self, rel: str) -> str:
        with open(self.path(rel), encoding="utf-8") as f:
            return f.read()

    def replace(self, rel: str, old: str, new: str) -> None:
        text = self.read(rel)
        if old not in text:
            raise AssertionError(f"{rel}: fixture text not found: {old!r}")
        self.write(rel, text.replace(old, new, 1))

    def pins(self) -> tuple[int, str]:
        return run(PINS, self.root, "--today", TODAY.isoformat())


def grype_entry(reason: bool = True, review: str | None = None, vuln: str = "CVE-2026-12345") -> str:
    lines = ["ignore:"]
    if reason:
        lines.append("  # Reason: not reachable in any shipped image.")
    if review is not None:
        lines.append(f"  # Review-by: {review}")
    lines += [f"  - vulnerability: {vuln}", "    package:", "      name: libfoo"]
    return "\n".join(lines) + "\n"


class CheckPins(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.t = Tree(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def expect(self, code: int, needle: str) -> None:
        got, out = self.t.pins()
        self.assertEqual(got, code, out)
        self.assertIn(needle, out)

    def ci(self, old: str, new: str) -> None:
        self.t.replace(".github/workflows/ci.yml", old, new)

    def docker(self, old: str, new: str) -> None:
        self.t.replace("deployments/container/Dockerfile", old, new)

    # Positive
    def test_real_tree_passes(self) -> None:
        code, out = run(PINS, REPO)
        self.assertEqual(code, 0, out)

    def test_fixture_passes(self) -> None:
        self.expect(0, "0 pin violation(s)")

    def test_local_action_allowed(self) -> None:
        self.t.write(".github/actions/local/action.yml", "runs:\n  using: composite\n  steps:\n    - run: true\n      shell: bash\n")
        self.ci(CHECKOUT, "./.github/actions/local")
        self.expect(0, "0 pin violation(s)")

    def test_docker_action_by_digest_allowed(self) -> None:
        self.ci(CHECKOUT, f"docker://alpine:3@sha256:{D64}")
        self.expect(0, "0 pin violation(s)")

    def test_valid_grype_ignore_allowed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(30)))
        self.expect(0, "0 pin violation(s)")

    # P1
    def test_tag_ref(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@v7")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_short_sha(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@3d3c42e # v7.0.1")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_sha_without_comment(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1")
        self.expect(1, "without a trailing `# vX.Y.Z` comment")

    def test_uppercase_sha(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@3D3C42E5AAC5BA805825DA76410C181273BA90B1 # v7.0.1")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_branch_ref(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@main")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_flow_style(self) -> None:
        self.ci(f"      - uses: {CHECKOUT}", "      - {uses: actions/checkout@v7}")
        self.expect(1, "P1: `uses:` in an unsupported form")

    def test_quoted_unpinned(self) -> None:
        self.ci(CHECKOUT, '"a/b@v1"')
        self.expect(1, "P1: not pinned to a 40-char")

    def test_reusable_workflow_unpinned(self) -> None:
        self.ci(CHECKOUT, "o/r/.github/workflows/x.yml@v1")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_docker_action_without_digest(self) -> None:
        self.ci(CHECKOUT, "docker://alpine:3")
        self.expect(1, "P1: docker action not pinned by digest")

    # P2
    def test_cargo_install_without_version(self) -> None:
        self.ci("cargo install cargo-audit --version 0.23.0 --locked", "cargo install cargo-audit --locked")
        self.expect(1, "P2: `cargo install cargo-audit` without an exact --version")

    def test_cargo_install_without_locked(self) -> None:
        self.ci("cargo install cargo-audit --version 0.23.0 --locked", "cargo install cargo-audit --version 0.23.0")
        self.expect(1, "P2: `cargo install` without --locked")

    # P3
    def test_dtolnay_action(self) -> None:
        self.ci(CHECKOUT, "dtolnay/rust-toolchain@0000000000000000000000000000000000000000 # v1")
        self.expect(1, "P3: dtolnay/rust-toolchain floats")

    def test_cargo_plus_toolchain(self) -> None:
        self.ci("cargo fuzz run", "cargo +nightly fuzz run")
        self.expect(1, "P3: `cargo +<toolchain>`")

    def test_rustup_floating_channel(self) -> None:
        self.ci("run: rustup toolchain install && rustc --version", "run: rustup toolchain install stable")
        self.expect(1, "P3: rustup with a floating channel")

    # P4
    def test_unpinned_builder(self) -> None:
        self.ci("image=moby/buildkit:buildx-stable-1@sha256:", "image=moby/buildkit:latest #")
        self.expect(1, "P4: image=moby/buildkit:latest is not pinned")

    def test_unpinned_generator_via_env(self) -> None:
        self.ci("SBOM_GENERATOR: docker/buildkit-syft-scanner:1.13.0@sha256:", "SBOM_GENERATOR: docker/buildkit-syft-scanner:1.13.0 #")
        self.expect(1, "P4: generator= via $SBOM_GENERATOR")

    # P5
    def test_pull_request_target(self) -> None:
        self.ci("  pull_request:\n", "  pull_request_target:\n")
        self.expect(1, "P5: privileged trigger")

    def test_workflow_run(self) -> None:
        self.ci("  pull_request:\n", "  workflow_run:\n")
        self.expect(1, "P5: privileged trigger")

    # T1-T3
    def test_node_from_without_digest(self) -> None:
        self.docker(
            "node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb",
            "node:22-bookworm-slim",
        )
        self.expect(1, "T2: base image not pinned by @sha256")

    def test_from_with_build_arg(self) -> None:
        self.docker("rust:1.100.0-bookworm@", "rust:${RUST_VERSION}-bookworm@")
        self.expect(1, "T2: FROM uses a build argument")

    def test_arg_rust_version_mismatch(self) -> None:
        self.docker("ARG RUST_VERSION=1.100.0", "ARG RUST_VERSION=1.99.0")
        self.expect(1, "T2: ARG RUST_VERSION=1.99.0 != rust-toolchain.toml channel 1.100.0")

    def test_rust_tag_mismatch(self) -> None:
        self.docker("rust:1.100.0-bookworm@", "rust:1.101.0-bookworm@")
        self.expect(1, "T2: rust tag 1.101.0-bookworm != rust-toolchain.toml channel 1.100.0")

    def test_floating_stable_channel(self) -> None:
        self.t.replace("rust-toolchain.toml", 'channel = "1.100.0"', 'channel = "stable"')
        self.expect(1, "T1: channel 'stable' is not an exact x.y.z version")

    def test_floating_fuzz_nightly(self) -> None:
        self.t.replace("fuzz/rust-toolchain.toml", 'channel = "nightly-2026-11-14"', 'channel = "nightly"')
        self.expect(1, "T3: channel 'nightly' is not nightly-YYYY-MM-DD")

    def test_node_major_mismatch(self) -> None:
        self.docker("node:22-bookworm-slim@", "node:24-bookworm-slim@")
        self.expect(1, "T2: node-version 22 != Dockerfile node major 24")

    # G1, G2
    def test_root_grype_config(self) -> None:
        self.t.write(".grype.yaml", "ignore: []\n")
        self.expect(1, "G1: auto-detected Grype config at the root")

    def test_grype_extra_setting(self) -> None:
        self.t.write(".github/grype.yaml", "ignore: []\nonly-fixed: false\n")
        self.expect(1, "G1: only the `ignore` key is allowed")

    def test_grype_without_reason(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(reason=False, review=days(30)))
        self.expect(1, "G1: ignore entry needs a `# Reason:` comment")

    def test_grype_review_passed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(-1)))
        self.expect(1, "G1: Review-by")

    def test_grype_review_too_far(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(91)))
        self.expect(1, "is more than 90 days ahead")

    def test_grype_wildcard_id(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(30), vuln='"*"'))
        self.expect(1, "G1: vulnerability id * is not a CVE, GHSA or GO id")

    def test_grype_entry_without_package(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(30)).replace("    package:\n      name: libfoo\n", ""))
        self.expect(1, "G1: ignore entry needs `package:` with `name:`")

    def test_audit_ignore_without_review_by(self) -> None:
        self.t.replace(".cargo/audit.toml", f"    # Review-by: {days(30)}\n", "")
        self.expect(1, "G2: needs exactly one `Review-by: YYYY-MM-DD` line")

    def test_deny_ignore_without_review_by(self) -> None:
        self.t.write("deny.toml", '[advisories]\nignore = [\n    # Reason: x\n    { id = "RUSTSEC-2026-0001", reason = "x" },\n]\n')
        self.expect(1, "deny.toml:4: G2: needs exactly one `Review-by: YYYY-MM-DD` line")

    def test_deny_ignore_with_review_by(self) -> None:
        self.t.write("deny.toml", f'[advisories]\nignore = [\n    # Reason: x\n    # Review-by: {days(10)}\n    "RUSTSEC-2026-0001",\n]\n')
        self.expect(0, "0 pin violation(s)")

    def test_audit_review_passed(self) -> None:
        self.t.replace(".cargo/audit.toml", days(30), days(-1))
        self.expect(1, "has passed")

    # Errors
    def test_missing_toolchain_file(self) -> None:
        os.remove(self.t.path("rust-toolchain.toml"))
        self.expect(2, "error:")

    def test_malformed_toml(self) -> None:
        self.t.write("rust-toolchain.toml", "[toolchain\nchannel = 1.100.0\n")
        self.expect(2, "invalid TOML")

    # --- QA additions (qa-engineer, 2026-11-29) ---------------------------

    # P1: more forms that must fail closed
    def test_41_hex_sha(self) -> None:
        self.ci(CHECKOUT, "actions/checkout@" + "a" * 41 + " # v7.0.1")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_single_quoted_unpinned(self) -> None:
        self.ci(CHECKOUT, "'actions/checkout@v7'")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_quoted_pinned_allowed(self) -> None:
        self.ci(CHECKOUT, '"actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" # v7.0.1')
        self.expect(0, "0 pin violation(s)")

    def test_docker_action_with_expression(self) -> None:
        self.ci(CHECKOUT, "docker://${{ env.X }}@sha256:" + D64)
        self.expect(1, "P1: docker action not pinned by digest")

    def test_docker_action_digest_lookalike_tag(self) -> None:
        self.ci(CHECKOUT, "docker://alpine:sha256-" + D64)
        self.expect(1, "P1: docker action not pinned by digest")

    def test_folded_scalar_uses(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", "- uses: >-\n          actions/checkout@v7")
        self.expect(1, "P1: unrecognised action reference: >-")

    def test_alias_uses(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", "- uses: *checkout")
        self.expect(1, "P1: unrecognised action reference: *checkout")

    def test_yaml_tag_uses(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", "- uses: !!str actions/checkout@v7")
        self.expect(1, "P1: unrecognised action reference")

    def test_uses_inside_trailing_comment_fails_closed(self) -> None:
        self.ci("      - run: cargo fmt --all -- --check", "      - run: cargo fmt --all -- --check # uses: a/b@v1")
        self.expect(1, "P1: `uses:` in an unsupported form")

    def test_uses_in_comment_line_ignored(self) -> None:
        self.ci("      - run: cargo fmt --all -- --check", "      # uses: actions/checkout@v7\n      - run: cargo fmt --all -- --check")
        self.expect(0, "0 pin violation(s)")

    def test_job_level_reusable_workflow_unpinned(self) -> None:
        self.ci("  guards:\n", "  evil:\n    uses: o/r/.github/workflows/x.yml@main\n  guards:\n")
        self.expect(1, "P1: not pinned to a 40-char lowercase commit SHA: o/r/.github/workflows/x.yml@main")

    def test_composite_action_under_github_actions(self) -> None:
        self.t.write(".github/actions/x/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n")
        self.expect(1, ".github/actions/x/action.yml:4: P1: not pinned")

    # Regression test for QA defect QA-1 (fixed in fix round 1).
    def test_quoted_uses_key(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", '- "uses": actions/checkout@v7')
        self.expect(1, "P1:")

    # Regression test for QA defect QA-2 (fixed in fix round 1).
    def test_composite_action_outside_github_actions(self) -> None:
        self.t.write("tools/x/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n")
        self.ci(CHECKOUT, "./tools/x")
        self.expect(1, "tools/x/action.yml:4: P1:")

    # P2, P3
    def test_cargo_install_crate_at_version_allowed(self) -> None:
        self.ci("cargo install cargo-audit --version 0.23.0 --locked", "cargo install --locked cargo-audit@0.23.0")
        self.expect(0, "0 pin violation(s)")

    def test_cargo_install_version_range(self) -> None:
        self.ci("--version 0.23.0", "--version ^0.23")
        self.expect(1, "P2: `cargo install cargo-audit` without an exact --version")

    def test_toolchain_input_stable(self) -> None:
        self.ci("      - run: cargo fmt --all -- --check", "      - run: cargo fmt --all -- --check\n        with:\n          toolchain: stable")
        self.expect(1, "P3: floating toolchain channel")

    def test_rustup_default(self) -> None:
        self.ci("run: rustup toolchain install && rustc --version", "run: rustup default 1.99.0")
        self.expect(1, "P3: `rustup default`")

    def test_rustup_toolchain_env(self) -> None:
        self.ci("  RUSTFLAGS: -D warnings\n", "  RUSTFLAGS: -D warnings\n  RUSTUP_TOOLCHAIN: 1.99.0\n")
        self.expect(1, "P3: RUSTUP_TOOLCHAIN overrides")

    # Regression test for QA defect QA-3 (fixed in fix round 1).
    def test_rustup_override(self) -> None:
        self.ci("run: rustup toolchain install && rustc --version", "run: rustup toolchain install 1.99.0 && rustup override set 1.99.0")
        self.expect(1, "P3:")

    # T1/T2: the three Rust version places, and FROM forms
    def test_toolchain_file_mismatch(self) -> None:
        self.t.replace("rust-toolchain.toml", 'channel = "1.100.0"', 'channel = "1.101.0"')
        self.expect(1, "T2: ARG RUST_VERSION=1.100.0 != rust-toolchain.toml channel 1.101.0")

    def test_two_arg_rust_version(self) -> None:
        self.docker("ARG RUST_VERSION=1.100.0", "ARG RUST_VERSION=1.100.0\nARG RUST_VERSION=1.100.0")
        self.expect(1, "expected exactly one `ARG RUST_VERSION=<channel>`, found 2")

    def test_arg_rust_version_quoted(self) -> None:
        self.docker("ARG RUST_VERSION=1.100.0", 'ARG RUST_VERSION="1.100.0"')
        self.expect(1, 'T2: ARG RUST_VERSION="1.100.0" != rust-toolchain.toml')

    def test_from_plain_arg(self) -> None:
        self.docker("FROM docker.io/library/node:22", "ARG NODE=docker.io/library/node:22\nFROM $NODE")
        self.expect(1, "T2: FROM uses a build argument")

    def test_from_digest_without_tag(self) -> None:
        self.docker("cc-debian13:nonroot@", "cc-debian13@")
        self.expect(1, "T2: base image has a digest but no tag")

    def test_from_lowercase_keyword(self) -> None:
        old = "FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS agent"
        self.docker(old, "from gcr.io/distroless/cc-debian13:nonroot AS agent")
        self.expect(1, "T2: base image not pinned by @sha256")

    def test_rust_from_other_registry_spelling(self) -> None:
        # Fix round 1 (QA-4): other Docker Hub spellings are normalised, so the
        # version is still compared, and the spelling itself fails.
        self.docker("docker.io/library/rust:1.100.0", "index.docker.io/library/rust:1.99.0")
        self.expect(1, "T2: spell the image in full as docker.io/library/rust")
        self.expect(1, "T2: rust tag 1.99.0-bookworm != rust-toolchain.toml channel 1.100.0")

    # Regression test for QA defect QA-4 (fixed in fix round 1).
    def test_second_rust_stage_short_name(self) -> None:
        old = "FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS agent"
        self.docker(old, f"FROM rust:1.99.0-bookworm@sha256:{D64} AS agent")
        self.expect(1, "T2:")

    # Regression test for QA defect QA-5 (fixed in fix round 1).
    def test_dockerfile_literal_rustup_toolchain(self) -> None:
        self.docker("ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}", "ENV RUSTUP_TOOLCHAIN=1.99.0")
        self.expect(1, "T2:")

    def test_missing_fuzz_toolchain(self) -> None:
        os.remove(self.t.path("fuzz/rust-toolchain.toml"))
        self.expect(2, "fuzz/rust-toolchain.toml: cannot read")

    def test_missing_dockerfile(self) -> None:
        os.remove(self.t.path("deployments/container/Dockerfile"))
        self.expect(2, "Dockerfile: cannot read")

    def test_bad_today(self) -> None:
        code, _ = run(PINS, self.t.root, "--today", "2026-13-01")
        self.assertEqual(code, 2)

    # G1
    def test_missing_grype_config(self) -> None:
        os.remove(self.t.path(".github/grype.yaml"))
        self.expect(2, "grype.yaml: cannot read")

    def test_root_grype_yml_and_dir(self) -> None:
        self.t.write(".grype.yml", "ignore: []\n")
        self.t.write(".grype/config.yaml", "ignore: []\n")
        self.expect(1, "2 pin violation(s)")

    def test_grype_review_today_allowed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(0)))
        self.expect(0, "0 pin violation(s)")

    def test_grype_review_90_days_allowed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(90)))
        self.expect(0, "0 pin violation(s)")

    def test_grype_invalid_date(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review="2026-02-30"))
        self.expect(1, "G1: invalid Review-by date 2026-02-30")

    def test_grype_two_review_dates(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("  - vuln", f"  # Review-by: {days(20)}\n  - vuln"))
        self.expect(1, "G1: needs exactly one `Review-by")

    def test_grype_reason_not_directly_above(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("  - vuln", "\n  - vuln"))
        self.expect(1, "G1: ignore entry needs a `# Reason:`")

    def test_grype_lowercase_cve(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10), vuln="cve-2026-12345"))
        self.expect(1, "is not a CVE, GHSA or GO id")

    def test_grype_go_id_allowed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10), vuln="GO-2026-4971"))
        self.expect(0, "0 pin violation(s)")

    def test_grype_go_id_malformed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10), vuln="GO-26-1"))
        self.expect(1, "is not a CVE, GHSA or GO id")

    def test_grype_ghsa_allowed(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10), vuln="GHSA-2345-6789-cfgh"))
        self.expect(0, "0 pin violation(s)")

    def test_grype_flow_entry(self) -> None:
        self.t.write(".github/grype.yaml", f"ignore:\n  # Reason: x\n  # Review-by: {days(10)}\n  - {{vulnerability: CVE-2026-12345, package: {{name: x}}}}\n")
        self.expect(1, "every ignore entry must start with `- vulnerability: <id>`")

    def test_grype_flow_list(self) -> None:
        self.t.write(".github/grype.yaml", "ignore: [{vulnerability: CVE-2026-12345}]\n")
        self.expect(1, "`ignore` must be `[]` or a block list")

    def test_grype_second_entry_without_reason(self) -> None:
        body = grype_entry(review=days(10)) + "  - vulnerability: CVE-2026-99999\n    package:\n      name: libbar\n"
        self.t.write(".github/grype.yaml", body)
        self.expect(1, ".github/grype.yaml:7: G1: ignore entry needs a `# Reason:`")

    def test_grype_setting_after_list(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)) + "only-fixed: false\n")
        self.expect(1, "only the `ignore` key is allowed")

    # Regression test for QA defect QA-6 (fixed in fix round 1).
    def test_grype_empty_reason(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("# Reason: not reachable in any shipped image.", "# Reason:"))
        self.expect(1, "G1: ignore entry needs a `# Reason:`")

    # G2
    def test_real_audit_toml_expires(self) -> None:
        shutil.copy(os.path.join(REPO, ".cargo", "audit.toml"), self.t.path(".cargo/audit.toml"))
        code, out = run(PINS, self.t.root, "--today", "2027-01-29")
        self.assertEqual(code, 1, out)
        self.assertIn("G2: Review-by 2027-01-28 has passed", out)
        # On its own date the exception is still valid (the earlier fuzz
        # nightly date has passed by then, so only G2 is asserted).
        code, out = run(PINS, self.t.root, "--today", "2027-01-28")
        self.assertNotIn("G2:", out)

    def test_audit_review_too_far(self) -> None:
        self.t.replace(".cargo/audit.toml", days(30), days(91))
        self.expect(1, "G2: Review-by")

    def test_audit_inline_ignore(self) -> None:
        self.t.write(".cargo/audit.toml", f'[advisories]\n# Review-by: {days(10)}\nignore = ["RUSTSEC-2026-0459"]\n')
        self.expect(1, "put the id on its own line")

    def test_audit_review_in_trailing_comment(self) -> None:
        self.t.write(".cargo/audit.toml", f'[advisories]\nignore = [\n    "RUSTSEC-2026-0459", # Review-by: {days(10)}\n]\n')
        self.expect(1, "G2: needs exactly one `Review-by")

    def test_audit_ignore_not_list(self) -> None:
        self.t.write(".cargo/audit.toml", '[advisories]\nignore = "RUSTSEC-2026-0459"\n')
        self.expect(2, "is not a list")

    def test_deny_ignore_expired(self) -> None:
        self.t.write("deny.toml", f'[advisories]\nignore = [\n    # Reason: x\n    # Review-by: {days(-1)}\n    {{ id = "RUSTSEC-2026-0001", reason = "x" }},\n]\n')
        self.expect(1, "deny.toml:5: G2: Review-by")

    # --- Fix round 1 (radio-coder, 2026-11-29) -----------------------------

    def scan(self, old: str, new: str) -> None:
        self.t.replace(".github/workflows/security-scan.yml", old, new)

    # QA-1..QA-5: more forms of the fixed defects
    def test_single_quoted_uses_key(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", "- 'uses': actions/checkout@v7")
        self.expect(1, "P1: not pinned to a 40-char")

    def test_quoted_uses_key_pinned_counted(self) -> None:
        self.ci(f"- uses: {CHECKOUT}", f'- "uses": {CHECKOUT}')
        code, out = self.t.pins()
        self.assertEqual(code, 0, out)
        _, real = run(PINS, REPO)
        self.assertEqual(out.rsplit("(", 1)[1], real.rsplit("(", 1)[1], "a quoted key must still be counted")

    def test_local_action_missing(self) -> None:
        self.ci(CHECKOUT, "./tools/missing")
        self.expect(1, "P1: local action has no action.yml or action.yaml")

    def test_local_action_traversal(self) -> None:
        self.ci(CHECKOUT, "./../outside")
        self.expect(1, "P1: local action path is not a plain relative path")

    def test_local_action_in_pruned_dir_still_scanned(self) -> None:
        self.t.write("target/x/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v7\n")
        self.ci(CHECKOUT, "./target/x")
        self.expect(1, "target/x/action.yml:4: P1: not pinned")

    def test_rustup_run(self) -> None:
        self.ci("run: rustup toolchain install && rustc --version", "run: rustup run 1.99.0 cargo build")
        self.expect(1, "P3: `rustup override` / `rustup run`")

    def test_rustc_plus_toolchain(self) -> None:
        self.ci("run: rustup toolchain install && rustc --version", "run: rustc +1.99.0 --version")
        self.expect(1, "P3: `cargo +<toolchain>`")

    def test_build_arg_rust_version(self) -> None:
        self.ci('--target "$t" -t "radio-$t:ci" --load .', '--target "$t" --build-arg RUST_VERSION=1.99.0 -t "radio-$t:ci" --load .')
        self.expect(1, "P3: RUST_VERSION is set only by the Dockerfile ARG")

    def test_rust_stage_library_spelling(self) -> None:
        self.docker("docker.io/library/rust:1.100.0", "library/rust:1.100.0")
        self.expect(1, "T2: spell the image in full as docker.io/library/rust")

    def test_second_rust_stage_canonical_mismatch(self) -> None:
        old = "FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS agent"
        self.docker(old, f"FROM docker.io/library/rust:1.99.0-bookworm@sha256:{D64} AS agent")
        self.expect(1, "T2: rust tag 1.99.0-bookworm != rust-toolchain.toml channel 1.100.0")

    def test_multi_name_arg_rust_version(self) -> None:
        self.docker("ARG RUST_VERSION=1.100.0", "ARG RUST_VERSION=1.100.0\nARG X=1 RUST_VERSION=1.99.0")
        self.expect(1, "T2: ARG RUST_VERSION=1.99.0 != rust-toolchain.toml channel 1.100.0")

    def test_env_rust_version_override(self) -> None:
        self.docker("ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}", "ENV RUST_VERSION=1.99.0\nENV RUSTUP_TOOLCHAIN=${RUST_VERSION}")
        self.expect(1, "T2: RUST_VERSION is set only by its ARG")

    def test_rustup_toolchain_in_run(self) -> None:
        self.docker("    cargo build --release", "    RUSTUP_TOOLCHAIN=1.99.0 cargo build --release")
        self.expect(1, "T2: RUSTUP_TOOLCHAIN is set only by")

    def test_rustup_toolchain_env_missing(self) -> None:
        self.docker("ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} CARGO_TERM_COLOR=never", "ENV CARGO_TERM_COLOR=never")
        self.expect(1, "T2: expected exactly one `ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}`, found 0")

    def test_dockerfile_rustup_default(self) -> None:
        self.docker("RUN apt-get update", "RUN rustup default 1.99.0 && apt-get update")
        self.expect(1, "T2: `rustup default` bypasses")

    def test_dockerfile_continuation_joined(self) -> None:
        self.docker("ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} CARGO_TERM_COLOR=never", "ENV CARGO_TERM_COLOR=never \\\n    RUSTUP_TOOLCHAIN=1.99.0")
        self.expect(1, "T2: RUSTUP_TOOLCHAIN must be exactly")

    def test_dockerfile_from_continuation_allowed(self) -> None:
        self.docker("FROM docker.io/library/node:22", "FROM \\\n    docker.io/library/node:22")
        self.expect(0, "0 pin violation(s)")

    # QA-6, QA-7, O-4: reasons
    def test_grype_reason_whitespace_only(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("# Reason: not reachable in any shipped image.", "# Reason:   \t"))
        self.expect(1, "G1: ignore entry needs a `# Reason:`")

    def test_grype_package_glob(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("name: libfoo", "name: '*'"))
        self.expect(1, "G1: package name '*' must be one exact package")

    def test_audit_ignore_without_reason(self) -> None:
        self.t.write(".cargo/audit.toml", f'[advisories]\nignore = [\n    # lockfile only.\n    # Review-by: {days(30)}\n    "RUSTSEC-2026-0459",\n]\n')
        self.expect(1, ".cargo/audit.toml:5: G2: RUSTSEC-2026-0459: needs a non-empty `# Reason:`")

    def test_audit_ignore_empty_reason(self) -> None:
        self.t.replace(".cargo/audit.toml", "# Reason: lockfile only.", "# Reason:")
        self.expect(1, "G2: RUSTSEC-2026-0459: needs a non-empty `# Reason:`")

    def test_deny_ignore_reason_field_allowed(self) -> None:
        self.t.write("deny.toml", f'[advisories]\nignore = [\n    # Review-by: {days(10)}\n    {{ id = "RUSTSEC-2026-0001", reason = "lockfile only" }},\n]\n')
        self.expect(0, "0 pin violation(s)")

    def test_deny_ignore_without_reason(self) -> None:
        self.t.write("deny.toml", f'[advisories]\nignore = [\n    # Review-by: {days(10)}\n    {{ id = "RUSTSEC-2026-0001", reason = " " }},\n]\n')
        self.expect(1, "deny.toml:4: G2: RUSTSEC-2026-0001: needs a non-empty `# Reason:`")

    def test_real_audit_toml_has_reason(self) -> None:
        shutil.copy(os.path.join(REPO, ".cargo", "audit.toml"), self.t.path(".cargo/audit.toml"))
        code, out = run(PINS, self.t.root, "--today", "2026-12-01")
        self.assertEqual(code, 0, out)

    # SEC-003 (S1): scan fail policy
    AGENT_GATE = "image: docker:radio-agent:ci\n          config: .github/grype.yaml\n          fail-build: true"
    AGENT_REPORT = "image: docker:radio-agent:ci\n          config: .github/grype.yaml\n          fail-build: false"

    def test_gate_without_config(self) -> None:
        self.ci(self.AGENT_GATE, "image: docker:radio-agent:ci\n          fail-build: true")
        self.expect(1, "S1: scan step must use `config: .github/grype.yaml`")

    def test_report_other_config(self) -> None:
        self.ci(self.AGENT_REPORT, "image: docker:radio-agent:ci\n          config: grype-lax.yaml\n          fail-build: false")
        self.expect(1, "S1: scan step must use `config: .github/grype.yaml`")

    def test_gate_only_fixed_false(self) -> None:
        self.ci(self.AGENT_GATE + "\n          only-fixed: true", self.AGENT_GATE + "\n          only-fixed: false")
        self.expect(1, "S1: gate needs `only-fixed: true`")

    def test_gate_severity_critical(self) -> None:
        self.ci(self.AGENT_GATE + "\n          only-fixed: true\n          severity-cutoff: high", self.AGENT_GATE + "\n          only-fixed: true\n          severity-cutoff: critical")
        self.expect(1, "S1: gate needs `severity-cutoff: high`")

    def test_gate_fail_build_expression(self) -> None:
        self.ci(self.AGENT_GATE, "image: docker:radio-agent:ci\n          config: .github/grype.yaml\n          fail-build: ${{ github.event_name == 'push' }}")
        self.expect(1, "S1: scan step needs a literal `fail-build: true`")

    def test_gate_removed(self) -> None:
        self.ci(self.AGENT_GATE, self.AGENT_REPORT)
        self.expect(1, "S1: job container: image docker:radio-agent:ci needs exactly one gate step, found 0")

    def test_gate_duplicated_for_one_image(self) -> None:
        self.ci(self.AGENT_REPORT + "\n          only-fixed: false", self.AGENT_GATE + "\n          only-fixed: true")
        self.expect(1, "image docker:radio-agent:ci needs exactly one gate step, found 2")

    def test_gate_skipped_by_if(self) -> None:
        self.ci("        if: ${{ !cancelled() }}\n        uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439 # v7.4.2\n        with:\n          " + self.AGENT_GATE,
                "        if: ${{ false }}\n        uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439 # v7.4.2\n        with:\n          " + self.AGENT_GATE)
        self.expect(1, "S1: a gate may only be conditioned on `${{ !cancelled() }}`")

    def test_gate_continue_on_error(self) -> None:
        self.ci("      - name: Grype gate, fixable High/Critical (gateway)\n", "      - name: Grype gate, fixable High/Critical (gateway)\n        continue-on-error: true\n")
        self.expect(1, "S1: continue-on-error is not allowed")

    def test_grype_env_override(self) -> None:
        self.ci("  RUSTFLAGS: -D warnings\n", "  RUSTFLAGS: -D warnings\n  GRYPE_FAIL_ON_SEVERITY: critical\n")
        self.expect(1, "S1: GRYPE_* settings are not allowed")

    def test_npm_audit_level_high(self) -> None:
        self.ci("npm audit --audit-level=moderate", "npm audit --audit-level=high")
        self.expect(1, "S1: `npm audit` needs --audit-level=moderate")

    def test_npm_audit_without_level(self) -> None:
        self.ci("npm audit --audit-level=moderate", "npm audit")
        self.expect(1, "S1: `npm audit` needs --audit-level=moderate")

    def test_npm_audit_or_true(self) -> None:
        self.scan("run: npm audit --audit-level=moderate", "run: npm audit --audit-level=moderate || true")
        self.expect(1, "S1: `npm audit … ||` hides its failure")

    def test_npm_audit_low_allowed(self) -> None:
        self.ci("npm audit --audit-level=moderate", "npm audit --audit-level=low")
        self.expect(0, "0 pin violation(s)")

    def test_scan_job_without_arm64(self) -> None:
        self.ci("          - { arch: arm64, runner: ubuntu-24.04-arm }\n    runs-on: ${{ matrix.runner }}\n    timeout-minutes: 45", "    runs-on: ${{ matrix.runner }}\n    timeout-minutes: 45")
        self.expect(1, "S1: job container scans images but its matrix does not cover arm64")

    def test_scan_job_conditional(self) -> None:
        self.ci("  container:\n    name: container (${{ matrix.arch }})\n", "  container:\n    name: container (${{ matrix.arch }})\n    if: github.event_name == 'push'\n")
        self.expect(1, "S1: job container runs a scan gate and must not be conditional")

    def test_weekly_gate_relaxed(self) -> None:
        self.scan("          image: ${{ steps.resolve.outputs.ref }}\n          config: .github/grype.yaml\n          fail-build: true\n          only-fixed: true\n          severity-cutoff: high",
                  "          image: ${{ steps.resolve.outputs.ref }}\n          config: .github/grype.yaml\n          fail-build: true\n          only-fixed: true\n          severity-cutoff: critical")
        self.expect(1, "security-scan.yml")
        self.expect(1, "S1: gate needs `severity-cutoff: high`")

    def test_scan_action_in_composite_action(self) -> None:
        body = ("runs:\n  using: composite\n  steps:\n    - uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439 # v7.4.2\n"
                "      with:\n        image: x\n        fail-build: false\n")
        self.t.write(".github/actions/scan/action.yml", body)
        self.expect(1, "S1: anchore/scan-action is allowed only in .github/workflows")

    # SEC-006 (M1, P4): manual pins carry review dates; tool images are one digest, scanned weekly
    # SEC-011: review dates are staggered by kind of pin.
    RB_CARGO = "# Review-by: 2027-02-16\n"
    RB_HELM = "# Review-by: 2027-02-23\n"
    RB_TOOL = "# Review-by: 2027-02-09\n"
    RB_NIGHTLY = "# Review-by: 2027-01-12\n"

    def test_cargo_install_without_review_by(self) -> None:
        self.ci("      # Manual pin (docs/operations.md); check_pins.py rule M1.\n      " + self.RB_CARGO + "      - run: cargo install cargo-audit",
                "      - run: cargo install cargo-audit")
        self.expect(1, "M1: needs exactly one `Review-by")

    def test_cargo_install_review_by_trailing_allowed(self) -> None:
        self.ci("      # Manual pin (docs/operations.md); check_pins.py rule M1.\n      " + self.RB_CARGO + "      - run: cargo install cargo-audit --version 0.23.0 --locked",
                f"      - run: cargo install cargo-audit --version 0.23.0 --locked # Review-by: {days(10)}")
        self.expect(0, "0 pin violation(s)")

    def test_builder_review_by_expired(self) -> None:
        self.t.replace(".github/workflows/images.yml", self.RB_TOOL, f"# Review-by: {days(-1)}\n")
        self.expect(1, ".github/workflows/images.yml:")
        self.expect(1, "M1: Review-by")
        self.expect(1, "has passed")

    def test_builder_review_by_too_far(self) -> None:
        self.scan("            " + self.RB_TOOL + "            ref: moby/buildkit", f"            # Review-by: {days(91)}\n            ref: moby/buildkit")
        self.expect(1, "M1: Review-by")

    def test_helm_version_without_review_by(self) -> None:
        self.ci("          " + self.RB_HELM + "          version: v4.3.2", "          version: v4.3.2")
        self.expect(1, "M1: needs exactly one `Review-by")

    def test_helm_without_version(self) -> None:
        self.ci("          # Manual pin (docs/operations.md); check_pins.py rule M1.\n          " + self.RB_HELM + "          version: v4.3.2\n", "")
        self.expect(1, "M1: azure/setup-helm needs a pinned `version:`")

    def test_fuzz_nightly_without_review_by(self) -> None:
        self.t.replace("fuzz/rust-toolchain.toml", self.RB_NIGHTLY, "")
        self.expect(1, "fuzz/rust-toolchain.toml:")
        self.expect(1, "M1: needs exactly one `Review-by")

    def test_fuzz_nightly_review_by_expires(self) -> None:
        code, out = run(PINS, self.t.root, "--today", "2027-01-13")
        self.assertEqual(code, 1, out)
        self.assertIn("fuzz/rust-toolchain.toml:6: M1: Review-by 2027-01-12 has passed", out)

    def test_builder_digest_differs(self) -> None:
        self.t.replace(".github/workflows/images.yml", "image=moby/buildkit:buildx-stable-1@sha256:baf6", "image=moby/buildkit:buildx-stable-1@sha256:0000")
        self.expect(1, "P4: moby/buildkit is pinned to different digests across workflows")

    def test_tool_not_scanned_weekly(self) -> None:
        self.scan("          - tool: syft-scanner\n            " + self.RB_TOOL + "            ref: docker/buildkit-syft-scanner:1.13.0@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430\n", "")
        self.expect(1, "P4: docker/buildkit-syft-scanner is not scanned by .github/workflows/security-scan.yml")

    def test_tool_ref_unpinned(self) -> None:
        self.scan("ref: moby/buildkit:buildx-stable-1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c", "ref: moby/buildkit:latest")
        self.expect(1, "P4: moby/buildkit:latest is not `name:tag@sha256:<64 hex>`")

    # --- Fix round 2 (radio-coder, 2026-11-29) -----------------------------

    def cut(self, rel: str, start: str, stop: str) -> None:
        """Delete the text from `start` up to (not including) `stop`."""
        text = self.t.read(rel)
        a = text.index(start)
        b = text.index(stop, a)
        self.t.write(rel, text[:a] + text[b:])

    CI = ".github/workflows/ci.yml"
    WEEKLY = ".github/workflows/security-scan.yml"
    ON = "on:\n  push:\n    branches: [main]\n  pull_request:\n"

    # SEC-010 (S1 presence): the scans cannot be deleted or stop running
    def test_container_grype_steps_deleted(self) -> None:
        self.cut(self.CI, "      # Grype: a full report", "\n  # Trusted pushes to main only")
        self.expect(1, "S1: job container needs exactly one Grype gate for docker:radio-gateway:ci, found 0")
        self.expect(1, "S1: job container needs exactly one Grype gate for docker:radio-agent:ci, found 0")

    def test_container_agent_scans_deleted(self) -> None:
        self.cut(self.CI, "      - name: Grype report (agent)\n", "      - if: ${{ !cancelled() }}\n        uses: actions/upload-artifact")
        self.cut(self.CI, "      - name: Grype gate, fixable High/Critical (agent)\n", "\n  # Trusted pushes to main only")
        self.expect(1, "S1: job container needs exactly one Grype gate for docker:radio-agent:ci, found 0")

    def test_container_job_renamed(self) -> None:
        self.ci("  container:\n    name: container (", "  container-build:\n    name: container (")
        self.expect(1, "S1: job container needs exactly one Grype gate for docker:radio-gateway:ci, found 0")

    def test_ci_without_pull_request(self) -> None:
        self.ci(self.ON, "on:\n  push:\n    branches: [main]\n")
        self.expect(1, "S1: ci.yml must run on `pull_request`")

    def test_ci_without_push(self) -> None:
        self.ci(self.ON, "on:\n  pull_request:\n")
        self.expect(1, "S1: ci.yml must run on `push` to main")

    def test_ci_push_not_to_main(self) -> None:
        self.ci(self.ON, "on:\n  push:\n    branches: [release]\n  pull_request:\n")
        self.expect(1, "S1: ci.yml `push` branches must include main")

    def test_ci_pull_request_paths(self) -> None:
        self.ci(self.ON, self.ON + "    paths: ['docs/**']\n")
        self.expect(1, "S1: ci.yml `pull_request` must not be narrowed by `paths`")

    def test_ci_push_tags_only(self) -> None:
        self.ci(self.ON, "on:\n  push:\n    tags: ['v*']\n  pull_request:\n")
        self.expect(1, "S1: ci.yml `push` must not be narrowed by `tags`")

    def test_ci_inline_triggers_allowed(self) -> None:
        self.ci(self.ON, "on: [push, pull_request]\n")
        self.expect(0, "0 pin violation(s)")

    def test_ci_block_branch_list_allowed(self) -> None:
        self.ci(self.ON, "on:\n  push:\n    branches:\n      - main\n  pull_request:\n")
        self.expect(0, "0 pin violation(s)")

    WEEKLY_GATE = ("      - name: Grype gate, fixable High/Critical\n"
                   "        uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439 # v7.4.2\n"
                   "        with:\n          image: ${{ steps.resolve.outputs.ref }}\n          config: .github/grype.yaml\n"
                   "          fail-build: true\n          only-fixed: true\n          severity-cutoff: high\n"
                   "          output-format: table\n          cache-db: true\n")

    def test_weekly_images_scans_deleted(self) -> None:
        self.cut(self.WEEKLY, "      - name: Grype report\n", "\n  # The pinned BuildKit builder")
        self.expect(1, "S1: security-scan.yml job images must contain a Grype gate")

    def test_weekly_tools_gate_deleted(self) -> None:
        text = self.t.read(self.WEEKLY)
        self.assertEqual(text.count(self.WEEKLY_GATE), 2)
        self.t.write(self.WEEKLY, text[::-1].replace(self.WEEKLY_GATE[::-1], "", 1)[::-1])
        self.expect(1, "S1: security-scan.yml job tools must contain a Grype gate")

    def test_weekly_schedule_removed(self) -> None:
        self.scan('  schedule:\n    - cron: "23 5 * * 1"\n', "")
        self.expect(1, "S1: security-scan.yml must keep its `schedule` with a cron")

    def test_needed_job_conditional(self) -> None:
        self.scan("    name: latest release\n", "    name: latest release\n    if: github.event_name != 'pull_request'\n")
        self.expect(1, "S1: job release is needed by scan gate job images and must not be conditional")

    def test_transitively_needed_job_conditional(self) -> None:
        self.scan("  release:\n    name: latest release\n",
                  "  pre:\n    if: false\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n\n"
                  "  release:\n    name: latest release\n    needs: [pre]\n")
        self.expect(1, "S1: job pre is needed by scan gate job images and must not be conditional")

    # SEC-011: the required guards job stays offline
    def test_required_guards_job_is_offline(self) -> None:
        with open(os.path.join(REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            text = f.read()
        guards = text[text.index("\n  guards:\n"):]
        guards = guards[: guards.index("\n  pins-online:\n")]
        self.assertNotIn("--online", guards)
        self.assertIn("check_pins.py . --online", text[text.index("\n  pins-online:\n"):])

    # SEC-012: exceptions cannot break out of the job summary
    def test_grype_reason_backtick(self) -> None:
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("not reachable", "not ``` reachable"))
        self.expect(1, "G1: no backticks in an exception's comments")

    def test_exceptions_summary_is_indented(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.fail("bash is required for the summary test")
        self.t.write(".github/grype.yaml", grype_entry(review=days(10)).replace("not reachable", "```\n  # Reason: [x](https://example.invalid) <b>"))
        p = subprocess.run([bash, os.path.join(HERE, "grype_exceptions_summary.sh")], cwd=self.t.root,
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr)
        body = p.stdout.split("\n\n", 1)[1].splitlines()
        self.assertTrue(body, p.stdout)
        for line in body:
            self.assertTrue(line.startswith("    "), f"not in the indented code block: {line!r}")
        self.assertIn("- vulnerability: CVE-2026-12345", p.stdout)


class OnlineRequest(unittest.TestCase):
    """SEC-008: the --online token never follows a redirect (in-process, no network)."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        sys.dont_write_bytecode = True  # no __pycache__ in the repository
        spec = importlib.util.spec_from_file_location("check_pins_under_test", PINS)
        assert spec and spec.loader
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def test_token_is_unredirected(self) -> None:
        req = self.mod.build_request("https://api.github.com/repos/a/b/git/ref/tags/v1", "secret")
        self.assertEqual(req.unredirected_hdrs.get("Authorization"), "Bearer secret")
        self.assertNotIn("Authorization", req.headers)

    def test_no_token_no_header(self) -> None:
        req = self.mod.build_request("https://api.github.com/x", None)
        self.assertIsNone(req.get_header("Authorization"))

    def test_same_host_redirect_drops_token(self) -> None:
        req = self.mod.build_request("https://api.github.com/repos/a/b/git/ref/tags/v1", "secret")
        new = self.mod.SameHostRedirect().redirect_request(req, None, 301, "Moved", {}, "https://api.github.com/repositories/1/git/ref/tags/v1")
        self.assertIsNotNone(new)
        self.assertIsNone(new.get_header("Authorization"))

    def test_cross_host_redirect_refused(self) -> None:
        req = self.mod.build_request("https://api.github.com/x", "secret")
        for url in ("https://evil.example/x", "http://api.github.com/x", "https://api.github.com.evil.example/x"):
            with self.subTest(url=url), self.assertRaises(self.mod.Fatal):
                self.mod.SameHostRedirect().redirect_request(req, None, 302, "Found", {}, url)


def lockfile(entries: dict) -> dict:
    return {"name": "fixture", "lockfileVersion": 3, "requires": True, "packages": {"": {"name": "fixture"}, **entries}}


def pkg(license: object = "MIT", **extra: object) -> dict:
    e = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz", "integrity": "sha512-x"}
    if license is not None:
        e["license"] = license
    e.update(extra)
    return e


class CheckNpmLicenses(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.makedirs(os.path.join(self.root, "frontend"))
        shutil.copy(os.path.join(REPO, "deny.toml"), os.path.join(self.root, "deny.toml"))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def lock(self, doc: object) -> None:
        with open(os.path.join(self.root, "frontend", "package-lock.json"), "w", encoding="utf-8") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))

    def expect(self, code: int, needle: str) -> None:
        got, out = run(LICENSES, self.root)
        self.assertEqual(got, code, out)
        self.assertIn(needle, out)

    def one(self, entry: dict, name: str = "node_modules/x") -> None:
        self.lock(lockfile({name: entry}))

    # Positive
    def test_real_lockfile_passes(self) -> None:
        shutil.copy(os.path.join(REPO, "frontend", "package-lock.json"), os.path.join(self.root, "frontend"))
        self.expect(0, "0 license violation(s) in 192 package(s) (node_modules absent")

    def test_or_with_one_allowed(self) -> None:
        self.one(pkg("MIT OR GPL-3.0-only"))
        self.expect(0, "0 license violation(s)")

    def test_with_exception_allowed(self) -> None:
        self.one(pkg("(Apache-2.0 WITH LLVM-exception)"))
        self.expect(0, "0 license violation(s)")

    def test_mpl_lightningcss_dev(self) -> None:
        self.one(pkg("MPL-2.0", dev=True, optional=True), "node_modules/lightningcss-linux-x64-gnu")
        self.expect(0, "0 license violation(s)")

    def test_npm_additions(self) -> None:
        self.lock(lockfile({"node_modules/tslib": pkg("0BSD"), "node_modules/lru-cache": pkg("BlueOak-1.0.0", dev=True)}))
        self.expect(0, "0 license violation(s)")

    def test_installed_manifest_matches(self) -> None:
        self.one(pkg("MIT"))
        os.makedirs(os.path.join(self.root, "frontend", "node_modules", "x"))
        with open(os.path.join(self.root, "frontend", "node_modules", "x", "package.json"), "w") as f:
            json.dump({"name": "x", "version": "1.0.0", "license": "MIT"}, f)
        self.expect(0, "1 cross-checked against node_modules")

    # Negative
    def test_gpl(self) -> None:
        self.one(pkg("GPL-3.0-only"))
        self.expect(1, "not allowed (GPL-3.0-only)")

    def test_missing_license(self) -> None:
        self.one(pkg(None))
        self.expect(1, "license must be an SPDX string")

    def test_object_license(self) -> None:
        self.one(pkg({"type": "MIT"}))
        self.expect(1, "license must be an SPDX string")

    def test_and_with_one_denied(self) -> None:
        self.one(pkg("MIT AND GPL-3.0-only"))
        self.expect(1, "not allowed (GPL-3.0-only)")

    def test_mpl_lightningcss_not_dev(self) -> None:
        self.one(pkg("MPL-2.0"), "node_modules/lightningcss")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_mpl_lightningcss_dev_optional_only(self) -> None:
        self.one(pkg("MPL-2.0", devOptional=True), "node_modules/lightningcss")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_mpl_lightningcss_alias(self) -> None:
        self.one(pkg("MPL-2.0", dev=True, name="evil-pkg"), "node_modules/lightningcss")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_mpl_other_package(self) -> None:
        self.one(pkg("MPL-2.0", dev=True), "node_modules/some-other-pkg")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_unbalanced(self) -> None:
        self.one(pkg("(MIT"))
        self.expect(1, "invalid SPDX expression")

    def test_too_deep(self) -> None:
        self.one(pkg("(" * 9 + "MIT" + ")" * 9))
        self.expect(1, "nested deeper than 8")

    def test_lowercase_operator(self) -> None:
        self.one(pkg("MIT or GPL-3.0-only"))
        self.expect(1, "invalid SPDX expression")

    def test_link_entry(self) -> None:
        self.one({"resolved": "../elsewhere", "link": True}, "node_modules/x")
        self.expect(1, "linked package")

    def test_traversal_path(self) -> None:
        self.one(pkg("MIT"), "node_modules/../../x")
        self.expect(1, "not a node_modules package entry")

    def test_installed_license_differs(self) -> None:
        self.one(pkg("MIT"))
        os.makedirs(os.path.join(self.root, "frontend", "node_modules", "x"))
        with open(os.path.join(self.root, "frontend", "node_modules", "x", "package.json"), "w") as f:
            json.dump({"name": "x", "version": "1.0.0", "license": "GPL-3.0-only"}, f)
        self.expect(1, "installed package.json says 'GPL-3.0-only'")

    def test_not_in_policy(self) -> None:
        self.one(pkg("WTFPL"))
        self.expect(1, "not allowed (WTFPL)")

    # Errors
    def test_invalid_json(self) -> None:
        self.lock("{not json")
        self.expect(2, "invalid JSON")

    def test_lockfile_v1(self) -> None:
        self.lock({"lockfileVersion": 1, "dependencies": {}})
        self.expect(2, "lockfileVersion 1 is not >= 2")

    def test_no_packages(self) -> None:
        self.lock({"lockfileVersion": 3})
        self.expect(2, "no `packages` map")

    def test_missing_deny_toml(self) -> None:
        self.one(pkg("MIT"))
        os.remove(os.path.join(self.root, "deny.toml"))
        self.expect(2, "deny.toml: cannot read")

    # --- QA additions (qa-engineer, 2026-11-29) ---------------------------

    def installed(self, rel: str, manifest: object) -> None:
        d = os.path.join(self.root, "frontend", rel)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "package.json"), "w") as f:
            json.dump(manifest, f)

    # OR choice is allowed by the plan (§3.7): any allowed side passes.
    def test_gpl_or_mit_passes(self) -> None:
        self.one(pkg("GPL-3.0 OR MIT"))
        self.expect(0, "0 license violation(s)")

    def test_and_binds_tighter_than_or(self) -> None:
        self.one(pkg("GPL-3.0 OR MIT AND GPL-2.0"))
        self.expect(1, "not allowed (GPL-3.0, GPL-2.0)")

    def test_and_with_or_group(self) -> None:
        self.one(pkg("MIT AND (GPL-3.0 OR ISC)"))
        self.expect(0, "0 license violation(s)")

    def test_mpl_or_mit_non_dev(self) -> None:
        self.one(pkg("MPL-2.0 OR MIT"), "node_modules/foo")
        self.expect(0, "0 license violation(s)")

    def test_mpl_lightningcss_dev_string(self) -> None:
        self.one(pkg("MPL-2.0", dev="true"), "node_modules/lightningcss")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_mpl_scoped_lightningcss_name(self) -> None:
        self.one(pkg("MPL-2.0", dev=True), "node_modules/@x/lightningcss")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_mpl_production_lightningcss_platform(self) -> None:
        self.one(pkg("MPL-2.0", optional=True), "node_modules/lightningcss-linux-x64-gnu")
        self.expect(1, "not allowed (MPL-2.0)")

    def test_empty_license(self) -> None:
        self.one(pkg(""))
        self.expect(1, "invalid SPDX expression: empty expression")

    def test_array_license(self) -> None:
        self.one(pkg(["MIT"]))
        self.expect(1, "license must be an SPDX string")

    def test_legacy_licenses_array_only(self) -> None:
        self.one(pkg(None, licenses=[{"type": "MIT"}]))
        self.expect(1, "license must be an SPDX string")

    def test_non_spdx_values(self) -> None:
        for lic, needle in [
            ("UNLICENSED", "not allowed (UNLICENSED)"),
            ("SEE LICENSE IN LICENSE.md", "invalid SPDX expression"),
            ("LicenseRef-foo", "not allowed (LicenseRef-foo)"),
            ("mit", "not allowed (mit)"),
            ("MIT+", "not allowed (MIT+)"),
            ("MІT", "invalid SPDX expression"),
            ("MIT WITH Classpath-exception-2.0", "not allowed (MIT WITH Classpath-exception-2.0)"),
            ("MIT OR", "unexpected end of expression"),
            ("Apache-2.0 WITH WITH LLVM-exception", "invalid SPDX expression"),
            ("MIT)", "invalid SPDX expression"),
            ("MIT OR " * 37 + "MIT", "longer than 256 characters"),
        ]:
            with self.subTest(lic=lic):
                self.one(pkg(lic))
                self.expect(1, needle)

    def test_depth_8_allowed(self) -> None:
        self.one(pkg("(" * 8 + "MIT" + ")" * 8))
        self.expect(0, "0 license violation(s)")

    def test_duplicate_key_last_wins(self) -> None:
        self.lock('{"lockfileVersion":3,"packages":{"node_modules/x":{"license":"MIT","license":"GPL-3.0-only"}}}')
        self.expect(1, "not allowed (GPL-3.0-only)")

    def test_malformed_lockfiles(self) -> None:
        for raw, needle in [
            ('{"lockfileVersion":3,"packages":{"node_modules/x":{"license":"MIT"', "invalid JSON"),
            ("[]", "not a JSON object"),
            ('{"lockfileVersion":"3","packages":{"node_modules/x":{"license":"MIT"}}}', "is not >= 2"),
            ('{"lockfileVersion":true,"packages":{"node_modules/x":{"license":"MIT"}}}', "is not >= 2"),
            ('{"lockfileVersion":3,"packages":[]}', "no `packages` map"),
            ('{"lockfileVersion":3,"packages":{"node_modules/x":"MIT"}}', "is not an object"),
        ]:
            with self.subTest(raw=raw):
                self.lock(raw)
                self.expect(2, needle)

    def test_installed_version_differs(self) -> None:
        self.one(pkg("MIT"))
        self.installed("node_modules/x", {"name": "x", "version": "1.0.1", "license": "MIT"})
        self.expect(1, "installed package is 'x'@'1.0.1'")

    def test_installed_license_missing(self) -> None:
        self.one(pkg("MIT"))
        self.installed("node_modules/x", {"name": "x", "version": "1.0.0"})
        self.expect(1, "installed package.json says None")

    def test_non_optional_not_installed(self) -> None:
        self.lock(lockfile({"node_modules/x": pkg("MIT"), "node_modules/y": pkg("MIT")}))
        self.installed("node_modules/x", {"name": "x", "version": "1.0.0", "license": "MIT"})
        self.expect(1, "y@1.0.0 (node_modules/y): MIT: not installed")

    def test_optional_not_installed_skipped(self) -> None:
        self.lock(lockfile({"node_modules/x": pkg("MIT"), "node_modules/y": pkg("MIT", optional=True)}))
        self.installed("node_modules/x", {"name": "x", "version": "1.0.0", "license": "MIT"})
        self.expect(0, "1 cross-checked against node_modules")

    def test_installed_manifest_not_object(self) -> None:
        self.one(pkg("MIT"))
        self.installed("node_modules/x", ["x"])
        self.expect(2, "not a JSON object")


MANIFEST = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
SPDX = "https://spdx.dev/Document"
SLSA02 = "https://slsa.dev/provenance/v0.2"


class OciLayout:
    def __init__(self, root: str) -> None:
        self.root = root
        os.makedirs(os.path.join(root, "blobs", "sha256"))

    def put(self, doc: object) -> str:
        data = json.dumps(doc).encode()
        hexd = hashlib.sha256(data).hexdigest()
        with open(os.path.join(self.root, "blobs", "sha256", hexd), "wb") as f:
            f.write(data)
        return "sha256:" + hexd

    def build(
        self,
        attestation: bool = True,
        sbom: bool = True,
        provenance: bool = True,
        packages: tuple[str, ...] = ("libc6", "libssl3"),
        subject: str | None = None,
        index_digest: str | None = None,
    ) -> dict[str, str]:
        image = self.put({"schemaVersion": 2, "mediaType": MANIFEST, "layers": []})
        subj = (subject or image).split(":", 1)[1]
        subj_list = [] if subject == "" else [{"name": "img", "digest": {"sha256": subj}}]
        layers = []
        blobs = {"image": image}
        if sbom:
            blobs["sbom"] = self.put({
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicateType": SPDX,
                "subject": subj_list,
                "predicate": {"spdxVersion": "SPDX-2.3", "packages": [{"name": p} for p in packages]},
            })
            layers.append({"mediaType": "application/vnd.in-toto+json", "digest": blobs["sbom"],
                           "annotations": {"in-toto.io/predicate-type": SPDX}})
        if provenance:
            blobs["provenance"] = self.put({
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicateType": SLSA02,
                "subject": subj_list,
                "predicate": {"buildType": "https://mobyproject.org/buildkit@v1",
                              "materials": [{"uri": "pkg:docker/rust@1.100.0-bookworm"}]},
            })
            layers.append({"mediaType": "application/vnd.in-toto+json", "digest": blobs["provenance"],
                           "annotations": {"in-toto.io/predicate-type": SLSA02}})
        manifests = [{"mediaType": MANIFEST, "digest": image, "platform": {"os": "linux", "architecture": "amd64"}}]
        if attestation:
            att = self.put({"schemaVersion": 2, "mediaType": MANIFEST, "layers": layers})
            manifests.append({"mediaType": MANIFEST, "digest": att,
                              "platform": {"os": "unknown", "architecture": "unknown"},
                              "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                              "vnd.docker.reference.digest": image}})
        idx = self.put({"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests})
        with open(os.path.join(self.root, "index.json"), "w") as f:
            json.dump({"schemaVersion": 2, "manifests": [{"mediaType": INDEX, "digest": index_digest or idx}]}, f)
        return blobs


class CheckOciAttestations(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.join(self._tmp.name, "oci")
        self.oci = OciLayout(self.dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def expect(self, code: int, needle: str) -> None:
        got, out = run(OCI, self.dir, "--expect-package", "libc6")
        self.assertEqual(got, code, out)
        self.assertIn(needle, out)

    def test_complete_layout(self) -> None:
        self.oci.build()
        self.expect(0, "0 attestation problem(s)")

    def test_no_attestation_manifest(self) -> None:
        self.oci.build(attestation=False)
        self.expect(1, "no attestation manifest refers to the image manifest")

    def test_no_sbom(self) -> None:
        self.oci.build(sbom=False)
        self.expect(1, "no SPDX SBOM attestation")

    def test_no_provenance(self) -> None:
        self.oci.build(provenance=False)
        self.expect(1, "no SLSA provenance attestation")

    def test_sbom_without_package(self) -> None:
        self.oci.build(packages=("libssl3",))
        self.expect(1, "does not list package 'libc6'")

    def test_empty_subject_bound_by_annotation(self) -> None:
        # BuildKit's own layout: statements with no subject, bound by the
        # attestation manifest's vnd.docker.reference.digest.
        self.oci.build(subject="")
        self.expect(0, "0 attestation problem(s)")

    def test_empty_subject_still_needs_package(self) -> None:
        self.oci.build(subject="", packages=("libssl3",))
        self.expect(1, "does not list package 'libc6'")

    def test_subject_is_another_manifest(self) -> None:
        self.oci.build(subject="sha256:" + "1" * 64)
        self.expect(1, "statement subject is not the image manifest")

    def test_traversal_digest(self) -> None:
        self.oci.build(index_digest="sha256:../../etc")
        self.expect(2, "invalid digest")

    def test_missing_blob(self) -> None:
        blobs = self.oci.build()
        os.remove(os.path.join(self.dir, "blobs", "sha256", blobs["sbom"].split(":", 1)[1]))
        self.expect(2, "error: blob")


if __name__ == "__main__":
    unittest.main()
