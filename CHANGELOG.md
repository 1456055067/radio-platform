# Changelog

All notable changes are recorded here. The format follows Keep a Changelog.

## [Unreleased]

Supply-chain hardening of CI, the image build and the vulnerability
policy (POA&M items 8, 9 and 12). **Operators: nothing changes.** The
gateway and agent code, configuration keys, REST API, agent wire
protocol, migrations, audit actions, Helm chart and systemd unit are the
same, and so are the images apart from their base images, which are now
pinned by digest. **Not yet proven on GitHub:** the new and changed jobs
have been checked locally only (guard self-tests, actionlint, the pin
checks offline and online). Items marked *(not yet run)* are proven only
after merge.

### Added
- **Image vulnerability scan in CI.** The `container` job builds the
  gateway and agent images natively on amd64 and arm64 and scans them
  with Grype (v0.118.0, from `anchore/scan-action` v7.4.2). It fails on a
  fixable High or Critical finding. Every finding is kept as SARIF: a
  workflow artifact on pull requests, and an upload to the Security tab by
  `container-sarif` on pushes to `main` *(not yet run)*. The same job
  checks that BuildKit attaches an SBOM and a provenance attestation to
  both images. It writes them to a local OCI layout and pushes nothing.
- **Weekly security scan** (`security-scan.yml`, Mondays and on manual
  dispatch) *(not yet run)*:
  - `cargo audit`, `cargo deny check advisories` and `npm audit` on the
    latest release tag and on `main`;
  - for each architecture of the latest release images: an exact-identity
    `cosign verify`, a check that the SBOM and provenance are present, and
    a Grype gate;
  - Grype on the pinned BuildKit builder and SBOM generator images;
  - an upstream check of every action pin.

  Any finding fails the run, and its SARIF goes to the Security tab. A red
  run against the current release can lead to a patch release with
  refreshed base images.
- **npm license check (NIST 800-53 CM-10)** in the `frontend` job.
  `.github/scripts/check_npm_licenses.py` checks every package in
  `frontend/package-lock.json`, dev packages included, against the
  `deny.toml` allow-list plus three additions: `0BSD`, `BlueOak-1.0.0`,
  and `MPL-2.0` for the dev-only `lightningcss*` packages only. It also
  compares each installed `package.json` with the lockfile.
- **Supply-chain guards** (`.github/scripts/check_pins.py`, stdlib
  Python, with self-tests in `test_guards.py`). The `supply-chain guards`
  job runs offline. It fails CI when any of these happens:
  - an action is not pinned to a full commit SHA;
  - a base, builder or SBOM-generator image is not pinned by digest;
  - a `cargo install` has no version or no `--locked`;
  - the three Rust version pins disagree;
  - the Grype gate is weakened or removed;
  - an advisory or Grype exception, or a manual pin, is past its
    `# Review-by:` date.

  A separate job, `supply-chain pins (online)`, checks each SHA against
  its upstream tag. It is advisory and not meant to be a required check.
- **Remediation timelines** in `SECURITY.md`: Critical 15 days, High 30,
  Medium and Low 90, counted from public disclosure. Each exception must
  name the advisory and give a reason, a severity and a review-by date.

### Changed
- **Contributors: the Rust toolchain is pinned to 1.100.0** in
  `rust-toolchain.toml` (it was `stable`), the same version the image
  build uses. Run `rustup toolchain install` in the repository root once.
  The profile is `minimal`: editors that need `rust-src` or
  `rust-analyzer` must add those components to 1.100.0 themselves.
- **Contributors: fuzzing uses a dated nightly**, `nightly-2026-11-14`
  from `fuzz/rust-toolchain.toml`. Run `rustup toolchain install` and
  then `cargo fuzz …` from `fuzz/`, without `+nightly`. CI uses
  cargo-fuzz 0.13.2.
- **Contributors: expired review dates now fail CI**, including the
  required `supply-chain guards` check, so an unrelated pull request goes
  red until the pin is bumped. The first such date is 2027-01-12 (the fuzz
  nightly). The bump list is in `docs/operations.md`, "Pinned versions
  and how to bump them".
- **GitHub Actions are pinned by full commit SHA**, each with a
  `# vX.Y.Z` comment that Dependabot updates. `actions/checkout` no longer
  keeps the token in the checkout. CI no longer uses
  `dtolnay/rust-toolchain`: it installs the toolchain from the toolchain
  files and checks that `rustc` matches. cargo-audit 0.23.0, cargo-fuzz
  0.13.2 and helm v4.3.2 are pinned, and helm's download is
  checksum-verified.
- **Container base images are pinned by multi-arch index digest**:
  `node:22-bookworm-slim`, `rust:1.100.0-bookworm` and
  `distroless/cc-debian13:nonroot`. The `RUST_VERSION` and `NODE_VERSION`
  build arguments no longer choose the base image, so do not pass them to
  `docker build`. Dependabot refreshes the digests and does not propose a
  new Node major. A Dependabot `rust` tag bump fails `supply-chain guards`
  on purpose: finish it on the same branch by updating
  `rust-toolchain.toml` and `ARG RUST_VERSION`.
- **`images.yml`**:
  - the BuildKit builder and the SBOM generator are pinned by digest
    (`attests:` replaces `sbom: true`; provenance stays `mode=max`);
  - it publishes only from a tag or from `main`;
  - it validates the digests it handles.

  *(Not yet run: the next publishing run is the first proof.)*
- **CI check names:** `container` is now `container (amd64)` and
  `container (arm64)`. New checks: `supply-chain guards`,
  `supply-chain pins (online)` and
  `container scan to code scanning (amd64|arm64)` (pushes to `main` only).
- `.cargo/audit.toml`: the RUSTSEC-2026-0459 ignore (lockfile-only
  `libsqlite3-sys`) now records a reason, a severity (Medium, from
  GHSA-72w2-rjgg-q729) and the review-by date 2027-01-28.

### Security
- **Runtime base moved to Debian 13** (`gcr.io/distroless/cc-debian13`,
  pinned by digest). The first CI image scan found libssl3 3.0.20 in
  `cc-debian12:nonroot` with one fixable Critical and four fixable High
  CVEs (fixed in Debian 3.0.22, not yet in a distroless rebuild). The
  gateway and agent do not link OpenSSL. **The published 0.3.0 images
  contain that libssl3**; the weekly release scan reports them until a
  patch release is built on the new base. Binaries are still built on
  Debian 12 (glibc 2.36) and run on Debian 13 (glibc 2.41).
- The SBOM generator is pinned to `docker/buildkit-syft-scanner` 1.13.0
  (taken early under the High/Critical exemption). Three findings in the
  pinned BuildKit builder v0.35.1, the newest release, have dated
  exceptions in `.github/grype.yaml` (review by 2026-12-29); the builder
  runs only in CI.
- Dependabot alerts and Dependabot security updates are enabled for the
  repository (2026-11-29). Security updates skip the 14-day cooldown. A
  release that fixes a High or Critical advisory may also be taken by hand
  at once, with the advisory and the review recorded in the pull request.

## [0.3.0] - 2026-11-28

Security logging release: authentication failures and rate-limit refusals
are now written to a throttled security event log (ADR 0013). No breaking
change to configuration, the REST API, the agent wire protocol or the
database; see Changed for two log-format notes for SIEM parsers. Still
tested against `sds-simulator` only; **not verified on SDS200 hardware**.

### Added
- **Security event log** (ADR 0013, NIST 800-53 AU-2/AU-3/AU-12). The
  gateway writes one structured JSON line per authentication failure or
  rate-limit refusal on the `tracing` target `security`, on stdout beside
  the general log: 401s on the REST/WebSocket API (`missing`, `malformed`,
  `expired`, `invalid`, `claim` with the claim name), 429s
  (`rate_limited_ip`, `rate_limited_principal`), `expired` at
  authorization, and agent-listener refusals (`agent_identity`,
  `agent_unregistered`). Lines carry the source IP (same trusted-proxy
  derivation as the rate limiter), method, route template and listener,
  plus the verified subject/tenant or agent id where one exists. Tokens,
  unverified claims, headers, query strings, cookies and raw paths are
  never written. Identity-provider outages (503) are not security events.
  - **Always on:** written at `WARN` whatever `RUST_LOG` says (`off`,
    `error` and `security=off` do not silence it).
  - **Throttled per source** (IPv4 address, IPv6 /64): at most 10 lines
    per source and 300 unauthenticated plus 60 verified-identity lines
    per replica per 60 s; the rest are counted and reported in
    `event=suppressed` summary lines (`scope=source|global`).
  - The field schema, reason values, example lines and SIEM guidance are
    in `docs/operations.md` ("Security event log (SIEM)"). The platform
    keeps no copy: collect it into your SIEM and set retention and
    integrity there. These events are not in the tenant audit log and
    `/audit/verify` does not cover them.
- Documentation site (Zensical, published to GitHub Pages by the `docs`
  workflow, with an internal link check), including an overview for new
  readers and a reference section summarising Uniden's public SDS200
  remote-command and RTSP documents.
- Metrics (on the metrics listener):
  `radio_security_events_total{reason}` (counter, every reason always
  rendered, counts suppressed events too),
  `radio_security_log_suppressed_total` (counter) and
  `radio_security_log_tracked_sources` (gauge).
- No configuration key, REST API, agent wire protocol, migration or audit
  action changed for this; agents and the Helm chart need no change.

### Fixed
- The stored telemetry snapshot (`GET /api/v1/scanners/{id}/telemetry`)
  could stay up to 30 s behind the scanner. The gateway writes it at most
  once per second per scanner and dropped the write for a snapshot that
  arrived inside that second; with no further change, the next write came
  only with the agent's 30 s heartbeat. The live stream was not affected.
  Such snapshots are now written when the second has passed, and on agent
  disconnect.

### Changed
- Dependency updates (supersede Dependabot PRs #1-8 and #10-15):
  jsonwebtoken 11, x509-parser 0.18, tower-http 0.7, tokio-tungstenite
  0.29, utoipa 6, base64 0.23; react-router 8 and the npm minor group;
  actions/cache v6, actions/setup-node v7, docker/login-action v4,
  docker/setup-buildx-action v4, docker/build-push-action v7,
  azure/setup-helm v5. No code changes were needed.
- The console now needs Node 22.22 or later (react-router 8).
- Dependency updates (Dependabot PRs #19, #24-30): jsonwebtoken 12 (still
  the aws-lc-rs backend; three RustCrypto crates leave the tree), toml
  1.2.3, jsdom 31.0.1; actions/checkout v7, actions/setup-python v7,
  actions/upload-artifact v7, actions/download-artifact v8,
  actions/upload-pages-artifact v5. No code changes were needed; the image
  workflow was run on `main` with the new artifact actions before release.
- Dependabot no longer proposes `@types/node` majors beyond the Node
  version CI runs, or majors from the `/fuzz` entry (they edited the root
  `Cargo.toml` without its lockfile and broke the `--locked` image build).
- **Gateway log format (SIEM parsers):** general-log timestamps now come
  from an explicit UTC RFC 3339 timer (`tracing-subscriber` feature
  `time`, crate already in the tree). They are still UTC with a `Z`
  suffix, but the number of fractional-second digits can vary (before:
  always 6). Parsers with a fixed-width timestamp pattern must accept
  variable fractional digits.
- **Gateway log message removed:** the `WARN` line
  `connection from unregistered agent refused` is replaced by the
  security event `reason=agent_unregistered` (target `security`, field
  `agent`). Update any alert keyed on the old message. A storage failure
  during the agent lookup is now logged at `ERROR` (`storage failure`);
  the response is still 403.

### Security
- OIDC: a token whose `iss` is not a single string, or whose `aud` is not
  a string or an array of strings, is now refused. jsonwebtoken 10 and 11
  accepted `"iss": ["<issuer>"]`; the signature and issuer value were
  still checked, so this was a conformance gap, not a bypass.
  jsonwebtoken 12 now also checks these types and refuses tokens with
  unknown critical header extensions (`crit`); the platform's own check
  stays.
- Tests pin the JWT registered-claim checks, the agent identity taken
  from a client certificate (x509-parser 0.18 skips malformed SAN entries
  instead of failing the extension), and a 404 for `/assets/<file>/`.
- Failed token verification and rate-limit refusals were counted only in
  metrics; they are now recorded in the security event log (see Added;
  closes POA&M item 4 in part: AU-2 stays Partial). Residuals: the
  throttle is per replica; rustls handshake/CRL failures are not logged;
  the per-IP limiter is keyed by full IPv6 address; verified events
  share their source's slot behind NAT; one verified principal can use up
  the 60-line verified budget (lines still counted in metrics and
  summaries). Do not run production gateways at `RUST_LOG=debug`: the
  general log's request span then carries the raw URI and query string.

## [0.2.0] - 2026-11-26

PostgreSQL transport security release. **Breaking:** an off-loopback
database URL without `sslmode=verify-full` now stops the gateway (see
below and ADR 0012). Still tested against `sds-simulator` only; **not
verified on SDS200 hardware**.

### Changed — BREAKING
- **Off-loopback PostgreSQL now requires `sslmode=verify-full`.** The
  gateway refuses to start (and `--check-config` exits 2) when the database
  URL actually used (`DATABASE_URL`, else `[database] url`) points at a host
  that is not `localhost`, `127.0.0.0/8` or `::1` and does not set
  `sslmode=verify-full`. `disable`, `allow`, `prefer`, `require`,
  `verify-ca` and a missing `sslmode` (the sqlx default `prefer`) are all
  refused. Loopback and Unix-socket databases are unaffected. `hostaddr` /
  `PGHOSTADDR` decide the destination, and the check is lexical (no DNS):
  any other name counts as remote, even one that resolves to loopback.
  - Opt-out: `[database] insecure_transport = true` in `gateway.toml`, or
    `database.insecureTransport=true` in the Helm chart. The gateway then
    starts and logs a warning at every start (also in `--check-config` and
    Helm NOTES).
  - **Helm default fails closed:** `database.insecureTransport` defaults to
    `false`, so an upgrade with an in-cluster plaintext PostgreSQL
    (for example `postgres://…@pg.db.svc.cluster.local/radio`) will not
    start. Before upgrading, either enable TLS on PostgreSQL and use
    `?sslmode=verify-full&sslrootcert=/etc/radio/database-ca/ca.crt` with
    `secrets.databaseCa`, or set `database.insecureTransport=true`.
    Run `api-gateway --check-config` with the production `DATABASE_URL` to
    check in advance.
  - The URL is now checked strictly: unknown query parameters, duplicate
    destination/TLS parameters and `sslrootcert=system` are rejected
    (previously ignored or misread by sqlx).
  - Use `verify-full`, not `verify-ca`: `sslrootcert` adds to the built-in
    Mozilla roots rather than replacing them. Rotating the database CA or
    server certificate needs a gateway restart.

### Added
- TLS to PostgreSQL (rustls with AWS-LC; no OpenSSL, no native-tls), with
  certificate and hostname verification and a private CA through
  `sslrootcert`. The cluster bus LISTEN connection uses the same TLS
  settings. New crate: `webpki-roots` (via sqlx).
- Helm: `database.insecureTransport` (default `false`) and
  `secrets.databaseCa` (optional Secret with key `ca.crt`, mounted at
  `/etc/radio/database-ca/ca.crt`).
- CI: the `postgres` job runs a TLS PostgreSQL with a throw-away test CA
  (verify-full, wrong CA, name mismatch, TLS on the LISTEN backend); the
  `helm` job checks that the rendered config refuses an in-cluster
  plaintext database by default and accepts it with the opt-out.
- Secure engineering workflow (`.claude/skills/radio-workflow`, nine agents
  in `.claude/agents`): plan, build, QA, parallel security / NIST 800-53 /
  protocol / performance review, fix loop, compliance docs, release gate.
- `docs/nist-800-53-controls.md`: NIST SP 800-53 Rev 5 control matrix (51
  controls) with cited implementations, tests and a POA&M list.
- `cargo deny` policy (`deny.toml`: licenses, crates.io only, OpenSSL
  banned) with a CI job, and weekly Dependabot updates with a 14-day
  cooldown.
- Playwright browser end-to-end tests (`frontend/e2e`, 13 tests) against
  `radio-devstack`, and an `e2e` CI job that uploads traces on failure.
- Console code-splitting: each page is loaded when first visited, React
  and the router are a separately cached chunk, and `oidc-client-ts` loads
  only in OIDC mode. A page whose chunk cannot be loaded (for example after
  a redeploy) offers a reload.

### Fixed
- The gateway served `index.html` (200, `text/html`) for a missing file
  under `/assets/`; it now answers 404, so a stale chunk fails cleanly.
- A TOML syntax error in the gateway or agent configuration no longer
  echoes the offending source line, which could contain a database URL
  with its password (SEC-003). Both binaries, at start-up and in
  `--check-config`, now report only `line L, column C: <message>`.

## [0.1.0] - 2026-11-26

First release. Tested against `sds-simulator` only; **not verified on
SDS200 hardware** (see `docs/hardware-signoff.md`).

### Added — Phase 6 (hardening)
- Authorization matrix test over every documented route.
- Tamper-evident audit log (ADR 0011, migration 0005): per-tenant SHA-256
  chain, append-only trigger, `GET /audit/verify`, audit filters, audited
  `GET /audit/export` (JSON Lines or CSV), hourly chain-head log lines.
- Prometheus metrics on a separate `[metrics]` listener.
- `--check-config` for both binaries; gateway start-up validation.
- Container images (distroless, non-root), Helm chart, sandboxed systemd
  unit for agents, image workflow (multi-arch, SBOM, provenance, cosign),
  nightly fuzzing, chart and container CI jobs.
- Criterion benchmarks (`radio-benches`), opt-in hardware audio tests, the
  simulator's `--audio` flag.
- Docs: operations (metrics, alerts, upgrades, backup, incidents),
  benchmarks, hardware sign-off, threat model T49–T53.
- Console: audit filters, chain verification, export.

### Fixed
- Both binaries now shut down gracefully on SIGTERM (previously only
  Ctrl-C).

### Added — Phase 5 (transcription, search, retention, analytics; simulator and stub only)
- `scanner-transcription`: Ogg Opus decode to 16 kHz WAV, a Whisper-compatible
  HTTP client (`openai` and `whisper_cpp` request styles), configuration
  checks (HTTPS off loopback, key from the environment, no redirects).
- `scanner-audio`: Ogg Opus reader with checksum and size limits.
- Gateway:
  - `[transcription]` and `[retention]` (both off by default);
  - transcription worker with a durable queue on transmissions, claim
    leases, backoff and an attempt cap;
  - retention sweeper with holds and per-tenant audit records;
  - endpoints: transcript search (`q`), `recorded` and `transcription`
    filters, re-transcribe, hold, delete recording, transcription status,
    retention status, analytics activity and top;
  - transcript fields removed without `audio_listen`.
- Store: transcription queue, holds, retention and analytics methods on
  both backends; migration `0004_transcription_retention.sql`.
- Simulator: stub Whisper service that names the simulator's tone.
- Console: transcript search and display, re-transcription, holds and
  deletion, Analytics page, transcription and retention status, the
  per-scanner transcription switch.
- Devstack: stub transcription on the recording scanner, and a sample
  retention policy.
- Fuzz target `ogg_opus`. ADR 0010.

### Fixed
- `RecordingStore::delete` treats a missing object as deleted, so
  concurrent sweeps cannot fail each other.

### Added — Phase 3 (audio; simulator-verified only)
- `scanner-audio`:
  - RTSP client: sans-I/O messages, strict request order, TEARDOWN on
    every path, cooldown and backoff supervisor;
  - RTP parser and jitter buffer with loss statistics;
  - G.711 µ-law, Opus (libopus) encoder, Ogg Opus writer.
- Simulator audio server: RTSP plus PCMU RTP tones, one client at a time,
  the lock-up model, and loss and reorder faults.
- Agent:
  - per-scanner audio workers (on demand, linger, local `audio_ports`
    policy, `AudioState` reports);
  - binary Opus media frames;
  - `[audio]` settings.
- Wire protocol v3: `ScannerAssignment.audio`, `GatewayMessage::Audio`,
  `AgentMessage::AudioState`, `wire::media`.
- `media-gateway`: `MediaHub` with listener demand, and `WebRtcServer`
  (str0m, AWS-LC, WHEP, Opus only, limits).
- `scanner-recorder`: segmenter (pre-buffer, post-roll, cap), Ogg
  encoding, and S3, local or memory storage.
- Gateway:
  - `[media]` and `[recording]` (both off by default);
  - WHEP listen and hang-up endpoints, audio status, recording playback,
    media status;
  - scanner `audio_enabled`, `recording_enabled` and `rtsp_port` (migration
    0003);
  - cluster forwarding of WHEP offers;
  - `limits.audio_ports`;
  - CSP `media-src 'self' blob:`.
- Console: live listening (WHEP), recording playback, audio and recording
  settings, and dashboard media status.
- Tests:
  - simulator audio-client tests;
  - WebRTC test with a str0m client;
  - an end-to-end audio test (live listening, recording, playback,
    permissions, teardown without lock-up);
  - segmenter and recorder tests;
  - frontend WHEP test.
- Fuzz targets: `rtsp_response`, `rtp_jitter`, `media_frame`.
- ADR 0009.

### Added — Phase 2 completion
- **Multiple gateway replicas** (ADR 0008, supersedes 0006):
  - control leases in PostgreSQL (`scanner_leases`, atomic upsert;
    migration `0002`);
  - `MessageBus` with `PgBus` (`LISTEN`/`NOTIFY`, spill table for large
    payloads) and `MemoryBus`;
  - the gateway `Cluster`: presence, request forwarding, live fan-out,
    configuration pushes;
  - `[cluster] enabled`.
- **Scanner groups API:** `/api/v1/groups`, membership endpoints and
  scope-aware listings.
- **Scanner discovery:**
  - `POST /api/v1/sites/{id}/discover`, using read-only `MDL` probes from
    the site agent;
  - double policy enforcement, a 1024-host cap, pacing, and enrolled or
    managed endpoints never probed;
  - wire protocol v2 (v1 agents still accepted; discovery returns 501 for
    them);
  - a console **Discover** dialog that prefills enrollment.
- **Durable agent journal** (`state_dir`): restarts keep unacknowledged
  events and the session id.
- **Agent certificate revocation:** `agents.client_crl` with strict
  checking, hot reload and forced re-verification.
- **Per-IP rate limiting before authentication:**
  `limits.requests_per_minute_per_ip` and `limits.trusted_proxies`.
- The devstack runs an unenrolled simulator for trying discovery.
- Tests:
  - lease conformance on both stores (including concurrency);
  - Postgres bus delivery, inline and spilled;
  - two-replica end-to-end, in-process and over PostgreSQL;
  - agent restart durability;
  - discovery policy;
  - real-handshake CRL tests;
  - groups and per-IP limit API tests.

### Fixed
- `deployments/examples/agent.example.toml` placed `max_buffered_events`
  and `max_scanners` under `[telemetry]`, where they were silently ignored.
  The agent configuration now rejects unknown keys.

### Removed
- `scanner_controller::LeaseManager`; leases now live in the store.

### Added — Phase 4 (web console)
- `frontend/`: React 19 + TypeScript + Vite + Cloudscape console.
  - Dashboard:
    - fleet counts and scanner health;
    - live active transmissions;
    - sites, with a relative-position map;
    - agent status;
    - platform services, with later-phase services shown as "not
      available".
  - Virtual scanner:
    - live display and channel information;
    - control ownership: take, renew, release and admin revoke;
    - volume and squelch;
    - hold, resume and quick-search tune;
    - front-panel keys labelled by provenance.
  - Device administration: scanners, sites and agents.
  - Transmission explorer:
    - filters, timeline and detail view;
    - CSV/JSON export with formula-injection guarding.
  - Events and audit log pages.
  - OIDC authorization code with PKCE, tokens in memory only.
  - One shared live WebSocket with backoff and re-authentication.
  - 25 Vitest/Testing Library tests.
- Gateway:
  - `GET /api/v1/me`;
  - `GET /api/v1/agents` (`Store::list_agents` on both backends, in the
    conformance suite);
  - live `agent_connected` and `control` in `GET /api/v1/scanners`;
  - optional static UI serving (`[http.ui]`) with `/ui-config.json`, a
    strict CSP, security headers on all responses, `no-store` on the API
    and HSTS when the gateway terminates TLS.
- `tests/devstack` (`radio-devstack`), development only:
  - four simulators (one offline), two mTLS agents, the gateway and a
    test issuer;
  - enrollment through the real API;
  - invented radio traffic;
  - loopback only.
- CI: a `frontend` job (npm ci, audit, typecheck, tests, build).

### Changed
- `scanner_admin` users now receive `control.lease_id`, so revocation is
  possible. Previously the API allowed revoking but never revealed the id.
  Commands are still checked against the lease holder.

### Added — Phase 2
- `platform-common`:
  - shared IDs, telemetry, events and commands;
  - `NetworkPolicy`;
  - the agent wire protocol.
- `scanner-telemetry`: snapshot conversion, single-receiver transmission
  detector, and a push/poll collector.
- `scanner-controller`: agent scanner registry, command mapping and
  exclusive operator leases.
- `platform-auth`: OIDC JWT verification (JWKS discovery, rotation, static
  JWKS) and ABAC.
- `platform-storage`:
  - the `Store` trait;
  - PostgreSQL (sqlx 0.9, static SQL) and in-memory backends;
  - migrations and a conformance suite.
- `api-gateway`:
  - v1 REST API and live WebSocket;
  - mTLS agent listener;
  - leases, audit, rate limiting and OpenAPI.
- `scanner-agent`: mTLS 1.3 client, outage buffering with replay,
  reconnection, and local network-policy enforcement.
- End-to-end tests; CI jobs for PostgreSQL and a lockfile-advisory guard;
  ADRs 0004–0007; example configurations.

### Added — Phase 1
- Rust 2024 workspace with strict lints (`unsafe` forbidden; no unwrap,
  expect or panic in production code).
- `uniden-protocol`:
  - typed SDS command set with `Effect` and `Provenance` metadata;
  - datagram and multi-part XML frame assembler;
  - safe bounded XML parser;
  - typed `ScannerInfo` and `GLT` decoding.
- `uniden-sds`:
  - async per-scanner UDP actor with serialized execution;
  - timeouts, plus retries with backoff for read-only commands only;
  - bounded queue;
  - health tracking, statistics, PSI subscription, capability probing and
    graceful shutdown.
- `sds-simulator`: UDP SDS200 simulator with fault injection, and a CLI.
- Unit, property-based, integration, fuzz and opt-in hardware test suites.
- Protocol research and documentation: `docs/protocol-compliance.md`,
  architecture, security, threat model, roadmap and ADRs.
