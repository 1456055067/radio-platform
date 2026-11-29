# syntax=docker/dockerfile:1.7
# Multi-stage build for the gateway (with the web console) and the site
# agent. Build from the repository root:
#   docker buildx build -f deployments/container/Dockerfile --target gateway -t radio-gateway .
#   docker buildx build -f deployments/container/Dockerfile --target agent -t radio-agent .
# Multi-arch: add --platform linux/amd64,linux/arm64 (CI builds each
# architecture natively; see .github/workflows/images.yml).
# Base images are pinned by index (multi-arch) digest. Dependabot updates
# them. The Rust tag is bumped by hand together with rust-toolchain.toml and
# ARG RUST_VERSION below (docs/operations.md, "Pinned versions and how to
# bump them"); .github/scripts/check_pins.py keeps the three equal.
# NIST 800-53 Rev5: SR-4 (base image provenance), SA-15 (pinned toolchain)

FROM docker.io/library/node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS ui
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
# .npmrc sets ignore-scripts=true: no dependency install hooks run.
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM docker.io/library/rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
ARG RUST_VERSION=1.100.0
# libopus is compiled from source (cmake); aws-lc-sys needs a C compiler.
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake \
 && rm -rf /var/lib/apt/lists/*
# Use the image's toolchain rather than whatever rust-toolchain.toml resolves.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION} CARGO_TERM_COLOR=never
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p api-gateway -p scanner-agent \
 && mkdir /out \
 && cp target/release/api-gateway target/release/scanner-agent /out/

# Runtime: distroless (glibc, CA certificates, no shell, no package
# manager), non-root user 65532.
# Debian 13: the cc-debian12 image carried libssl3 3.0.20 with fixable
# Critical/High CVEs (Grype, 2026-11-29). Binaries built on bookworm
# (glibc 2.36) run on trixie (glibc 2.41). The binaries do not link OpenSSL.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS gateway
LABEL org.opencontainers.image.title="radio-platform gateway" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/api-gateway /usr/local/bin/api-gateway
COPY --from=ui /src/frontend/dist /usr/share/radio-platform/ui
USER 65532:65532
EXPOSE 8443 9443 9464
ENTRYPOINT ["/usr/local/bin/api-gateway"]
CMD ["/etc/radio/gateway.toml"]

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2 AS agent
LABEL org.opencontainers.image.title="radio-platform site agent" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/scanner-agent /usr/local/bin/scanner-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/scanner-agent"]
CMD ["/etc/radio/agent.toml"]
