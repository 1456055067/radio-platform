# Security Policy

## Reporting a vulnerability

Report vulnerabilities through GitHub private vulnerability reporting
("Report a vulnerability" on the repository's Security tab). Do not open
public issues for vulnerabilities. Include affected versions, a
reproduction and impact. Expect an acknowledgement within 5 business days.

## Scope and known properties

- **The native scanner protocol is untrusted, unauthenticated and
  unencrypted.**
  - Anyone who can reach UDP 50536 or TCP 554 on a scanner can control it
    or listen to it.
  - Isolate scanners on a dedicated network segment that only the scanner
    agent can reach.
  - Never port-forward these ports.
- All data received from scanners is parsed with size limits. XML is
  parsed without DTD support. Fuzz targets cover every parser.
- The SDK accepts UDP datagrams only from the configured scanner address,
  using a connected socket. This guards against injection from other
  hosts. It does **not** protect against IP spoofing on the local segment.
- Platform communications (Phase 2 onward) will use TLS 1.3 through
  rustls with the AWS-LC provider, with mutual TLS between agents and
  central services.
- **No FIPS compliance is claimed.** A claim would require a validated
  module, version, configuration and operating environment.

## Supply chain

- CI actions are pinned by commit SHA, container base images by index
  digest, and the Rust toolchains by exact version or dated nightly.
  `.github/scripts/check_pins.py` fails CI when a pin floats, and pins that
  Dependabot cannot update carry a `# Review-by:` date that fails CI once it
  passes.
- Every pull request builds both images and checks that their SBOM and
  provenance attestations are generated. Release images are published with
  SBOM and provenance attestations and a keyless cosign signature.
- `cargo audit`, `cargo deny`, `npm audit`, an npm license allow-list and
  Grype run in CI (see below).

## Remediation timelines

Vulnerabilities in the platform's code, its dependencies (Rust crates, npm
packages) and its container images are fixed within these windows, counted
in calendar days **from public disclosure** of the vulnerability:

| Severity | Fixed within |
|---|---|
| Critical | 15 days |
| High | 30 days |
| Medium | 90 days |
| Low | 90 days |

Severity is the one the advisory gives (RustSec, GitHub Advisory Database,
or the CVE as reported by Grype). "Fixed" means a release, or for images a
rebuilt and re-published image, that no longer contains the vulnerable
version.

**Critical and High are fixed at once, by hand if needed.**

- Dependabot alerts and Dependabot security updates are enabled for the
  repository (since 2026-11-29). Security-update pull requests are not
  subject to the 14-day Dependabot cooldown.
- A release that fixes a High or Critical advisory is exempt from the
  two-week minimum age for new dependency versions (`AGENTS.md`) and from
  the Dependabot cooldown. A maintainer reviews that release before taking
  it and records the advisory ID and the review in the pull request.
- When a scan fails on a Critical or High finding (CI, the weekly scan, or a
  Dependabot alert), a maintainer starts the fix immediately, by hand,
  without waiting for a Dependabot pull request or the cooldown.

**How findings are detected:**

- Every pull request and push runs `cargo audit`, `cargo deny`, `npm audit`
  and Grype on the gateway and agent images (amd64 and arm64). CI fails on
  any RustSec vulnerability advisory, on any npm advisory at moderate or
  above, and on any High or Critical image finding that has a fix. The full
  Grype report (every severity, fixable or not) is kept as SARIF.
- A weekly scheduled scan (`.github/workflows/security-scan.yml`) repeats the
  source checks for the latest release tag and `main`, verifies the
  signature and attestations of the published release images, scans them
  per architecture, and scans the pinned BuildKit builder and SBOM generator
  images with the same fixable-High/Critical gate. Any source advisory, or a
  fixable High or Critical image or tool finding, fails the run.
- Dependabot proposes dependency, action and base-image updates weekly, after
  a 14-day cooldown (security updates excepted, as above).

**Where findings are tracked:**

| Finding | Where it appears |
|---|---|
| Rust crate advisory, any severity | Failing `audit` / `deny` job (CI and weekly run); Dependabot alerts |
| npm advisory, moderate or above | Failing `frontend` job (CI) and `source` job (weekly); Dependabot alerts |
| npm advisory, Low | Dependabot alerts, and the `npm audit` output in each run's log (it lists every level; only moderate and above fail) |
| Image finding, fixable High or Critical | Failing `container` job (CI) and `images` job (weekly) |
| Image finding, any other (Medium, Low, or no fix yet) | Code scanning alerts in the Security tab, from the Grype SARIF of pushes to `main` and of the weekly run (pull requests keep it as an artifact only) |
| BuildKit builder or SBOM generator image | Failing `tools` job of the weekly run (log only, no SARIF) |

A failing run is shown on the Actions tab. For the scheduled run, GitHub
notifies the user who last changed the workflow's schedule.

**When no fix exists inside the window**, the clock does not pause. Before
the deadline, the maintainers either apply a mitigation that removes the
exposure (for example, removing or disabling the affected component, or
showing that the vulnerable code is not in any built artifact), or record a
dated exception as below. The weekly scan re-checks open findings.

Image findings that the Grype gate does not fail on (Medium and Low, and any
severity with no fix yet) are governed by the same windows. They are tracked
as code scanning alerts. One that is accepted instead of fixed is either
added to `.github/grype.yaml` under the exception rule below, or dismissed in
the Security tab with a reason that names the mitigation and a review date.
Meeting these deadlines is a maintainer commitment; CI does not enforce it.

**Exceptions** (an advisory that is ignored instead of fixed) are allowed only
when they meet the same standard as the existing `.cargo/audit.toml` entry:

- they name the exact advisory or vulnerability ID (RUSTSEC, CVE or GHSA)
  and, for images, the exact package;
- they carry a non-empty `# Reason:` saying why no built artifact is
  affected, or why no fix can be taken and what mitigates it;
- they are guarded in CI where that is possible (for example, a check that
  fails if the affected crate enters the build graph);
- they carry a `Review-by: YYYY-MM-DD` date.

An exception replaces the remediation window for that finding for as long as
it is valid. It is re-reviewed at least every **30 days for a Critical or High**
advisory and every **90 days for a Medium or Low** one: the Review-by date is
at most that far ahead, and at each review the exception is re-justified with
a new date, or removed and the finding fixed.

`.github/scripts/check_pins.py` fails CI when an exception has no ID,
package (images) or reason, when its Review-by date has passed, or when the
date is more than 90 days ahead. Each exception records the advisory's
severity in a `# Severity:` comment (rating, source, date checked), but CI
does not parse it, so the 30-day limit for Critical and High is a review
rule that CI does not check.

If a required check is red for an unrelated reason (for example an expired
Review-by date) when a security fix is ready, the cause is fixed in the same
pull request as the security fix; a required check is never waived.

Rust exceptions live in `.cargo/audit.toml` (and, if one is ever needed
there, `deny.toml`, under the same rule); image exceptions live in
`.github/grype.yaml`, which every Grype run in CI and in the weekly scan uses.
Because every run applies it, an accepted image exception does not appear in
SARIF; each CI and weekly run lists the active exceptions in its job summary
instead. A Grype config at the repository root, which Grype would pick up on
its own, fails CI. CI checks that detection runs and that exceptions expire.
Meeting each deadline is a maintainer commitment, which CI does not measure.
