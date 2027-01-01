# Stirling-PDF (Open-Source MIT Core) on Debian 13 (trixie)

[![Daily CI](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/daily.yml/badge.svg)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/daily.yml)
[![OpenSSF Scorecard Workflow](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/scorecard.yml/badge.svg)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/scorecard.yml)
[![Gitleaks Secret Scan](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/gitleaks.yml)
[![Public Content Check](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/public-check.yml/badge.svg)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/public-check.yml)
[![Static Security](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/static-security.yml/badge.svg)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/static-security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/dgcosenza/stirling-pdf-docker/badge)](https://scorecard.dev/viewer/?uri=github.com/dgcosenza/stirling-pdf-docker)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17172/badge)](https://www.bestpractices.dev/projects/17172)

[![Trivy + Grype CVEs](https://img.shields.io/endpoint?url=https%3A%2F%2Fdgcosenza.github.io%2Fbadges%2Fstirling-pdf%2Fcves.json&logo=trivy&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/security/code-scanning)
[![Supply Chain: Cosign + SLSA L3 + SBOM](https://img.shields.io/endpoint?url=https%3A%2F%2Fdgcosenza.github.io%2Fbadges%2Fstirling-pdf%2Fsupply-chain.json)](https://github.com/dgcosenza/stirling-pdf-docker/attestations)
[![Rootless Runtime](https://img.shields.io/endpoint?url=https%3A%2F%2Fdgcosenza.github.io%2Fbadges%2Fstirling-pdf%2Frootless.json&logo=linux&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/Dockerfile)
[![SBOM: SPDX + CycloneDX](https://img.shields.io/badge/SBOM-SPDX%20%2B%20CycloneDX-0A7BBB?logo=spdx&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/releases/latest)
[![Base OS](https://img.shields.io/badge/base-Debian%2013%20(trixie--slim)-A81D33?logo=debian&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/Dockerfile)
[![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64-007ec6?logo=linux&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker#supported-architectures)
[![Healthcheck: CI Verified](https://img.shields.io/badge/healthcheck-CI%20verified-brightgreen?logo=docker&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker#healthcheck)
[![Renovate Enabled](https://img.shields.io/badge/renovate-enabled-1A1F6C?logo=renovate&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/renovate.json)
[![Dependabot Enabled](https://img.shields.io/badge/dependabot-enabled-025E8C?logo=dependabot&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/.github/dependabot.yml)
[![Daily Rebuilds](https://img.shields.io/badge/rebuilds-daily-2088FF?logo=githubactions&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/actions/workflows/daily.yml)

[![Latest Release](https://img.shields.io/github/v/release/dgcosenza/stirling-pdf-docker?label=version&logo=github)](https://github.com/dgcosenza/stirling-pdf-docker/releases/latest)
[![Release Date](https://img.shields.io/github/release-date/dgcosenza/stirling-pdf-docker?label=released&logo=github)](https://github.com/dgcosenza/stirling-pdf-docker/releases/latest)
[![Last Commit](https://img.shields.io/github/last-commit/dgcosenza/stirling-pdf-docker?logo=github)](https://github.com/dgcosenza/stirling-pdf-docker/commits/main)
[![Docker Pulls](https://img.shields.io/docker/pulls/dgcosenza/stirling-pdf?logo=docker&logoColor=white)](https://hub.docker.com/r/dgcosenza/stirling-pdf)
[![Docker Image Size](https://img.shields.io/docker/image-size/dgcosenza/stirling-pdf/latest?logo=docker&logoColor=white)](https://hub.docker.com/r/dgcosenza/stirling-pdf)
[![Registries: Docker Hub + GHCR + GitLab](https://img.shields.io/badge/registries-Docker%20Hub%20%2B%20GHCR%20%2B%20GitLab-2496ED?logo=docker&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/pkgs/container/stirling-pdf)
[![Packaging License: MIT](https://img.shields.io/badge/packaging-MIT-blue?logo=opensourceinitiative&logoColor=white)](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/LICENSE)
[![Upstream License](https://img.shields.io/badge/upstream-MIT-green?logo=opensourceinitiative&logoColor=white)](https://github.com/Stirling-Tools/Stirling-PDF/blob/main/LICENSE)
[![GitHub Issues](https://img.shields.io/github/issues/dgcosenza/stirling-pdf-docker?logo=github)](https://github.com/dgcosenza/stirling-pdf-docker/issues)
[![FNX Labs Catalog](https://img.shields.io/badge/catalog-FNX%20Labs-0b1020?logo=githubpages&logoColor=white)](https://dgcosenza.github.io/)
[![Retention Policy](https://img.shields.io/endpoint?url=https%3A%2F%2Fdgcosenza.github.io%2Fbadges%2Fcatalog%2Fretention.json)](https://dgcosenza.github.io/#retention-policy)

> **What it is for (Cloud, Docs & Files):** Self-hosted web Swiss-army-knife for PDFs to merge, split, compress, OCR, sign, convert, redact, and watermark documents locally without uploading sensitive files to the cloud.

A hardened, multi-arch, rootless **open-source MIT core** **Stirling-PDF** container image compiled from official upstream release tags (`STIRLING_FLAVOR=core`, `DISABLE_ADDITIONAL_FEATURES=true`, `BUILD_PORTAL=false`) on **Debian 13 (`trixie-slim`)** with **Adoptium Temurin 25 JRE**, OCR/PDF CLI tooling (`tesseract-ocr`, `qpdf`, `poppler-utils`, `unpaper`, `pngquant`), and an opt-in **100% MIT-licensed built-in Rust Argon2id login gate (`stirling-auth-gate`)**, maintained by **Daniel G. Cosenza from FNX Labs**.

- **Docker Hub:** [`dgcosenza/stirling-pdf`](https://hub.docker.com/r/dgcosenza/stirling-pdf)
- **GitHub Container Registry (GHCR):** [`ghcr.io/dgcosenza/stirling-pdf`](https://github.com/dgcosenza/stirling-pdf-docker/pkgs/container/stirling-pdf) (identical signed multi-arch digest)
- **GitLab Container Registry:** [`registry.gitlab.com/dgcosenza/containers/stirling-pdf`](https://gitlab.com/dgcosenza/containers/container_registry/13089917) (identical signed digest)
- **Source Repository:** [`dgcosenza/stirling-pdf-docker`](https://github.com/dgcosenza/stirling-pdf-docker)
- **Upstream Application:** [`Stirling-Tools/Stirling-PDF`](https://github.com/Stirling-Tools/Stirling-PDF) (`MIT` core)

> **License boundary:** This image builds **exclusively the MIT-licensed open-source core** of Stirling-PDF. Upstream proprietary directories (`app/proprietary/src`, `app/saas`, `engine`) are purged before compilation and never redistributed. For private or internet-facing deployments, enable the built-in MIT-licensed Rust Argon2id login gate (`REQUIRE_LOGIN=true`) documented below.

---

## Current Versions

<!-- versions:start -->
| Component | Resolved Version |
| --- | --- |
| Stirling-PDF (MIT core) | `3.6.3` |
| Java Runtime | `openjdk version "25.0.5.1" 2026-11-17 LTS` |
| Base OS | `Debian 13.8 (trixie-slim)` |
| Architectures | `linux/amd64, linux/arm64` |
| Uncompressed size (per arch) | `amd64: 456.8 MB, arm64: 839.1 MB` |
| Last verified build (UTC) | `2027-01-01` |
| Published multi-arch digest | `dgcosenza/stirling-pdf@sha256:761cff6eb5e7b8104b83bbc885761263f43e0d166ec63cee7762083117c17440` |
| GHCR mirror | `ghcr.io/dgcosenza/stirling-pdf@sha256:761cff6eb5e7b8104b83bbc885761263f43e0d166ec63cee7762083117c17440` |
| GitLab mirror | `registry.gitlab.com/dgcosenza/containers/stirling-pdf@sha256:761cff6eb5e7b8104b83bbc885761263f43e0d166ec63cee7762083117c17440` |
| Supply chain | Cosign OIDC signed + SPDX & CycloneDX SBOM attestations + SLSA Build L3 provenance |
| Security gate (Trivy + Grype on SBOM) | **0 fixable findings of any severity** (54 upstream-unfixed) |

**Recent upstream changes:**
- **Stirling-PDF:** `3.6.3` -> `3.6.3`
- **Upstream version changed:** `no`
- Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
- A smaller release this time, mostly improvements and fixes across the app!
- Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
<!-- versions:end -->

---

## Supported Tags & Tag Policy

Identical multi-arch OCI digests are published to **Docker Hub** (`dgcosenza/stirling-pdf`), **GHCR** (`ghcr.io/dgcosenza/stirling-pdf`), and **GitLab Container Registry** (`registry.gitlab.com/dgcosenza/containers/stirling-pdf`), accompanied by an automated signed [GitHub Release](https://github.com/dgcosenza/stirling-pdf-docker/releases):

| Tag | Policy | Description |
| --- | --- | --- |
| `<version>-<YYYYMMDD>` (e.g. `3.6.3-20261227`) | **Immutable** | Date-stamped daily rebuild pinning the Stirling-PDF release and UTC build date. |
| `sha-<short>` | **Immutable** | Packaging repository Git commit tag. |
| `<version>` (e.g. `3.6.3`) | Moving | Latest verified Debian 13 security rebuild of that Stirling-PDF release. |
| `latest` | Moving | Latest verified build tracking the newest official Stirling-PDF release. |

**Retention policy:** Floating/series tags (`latest`, version series) and GitHub Releases are kept indefinitely; current + 2 prior upstream versions are protected; daily `*-YYYYMMDD` snapshots are retained for **30 days** (min 14) and `sha-*` tags for **14 days** (min 7), pruned weekly on Sundays. See the [FNX Labs Retention & Cleanup Policy](https://dgcosenza.github.io/#retention-policy).

**Production pinning:** Pin by immutable registry digest rather than an unpinned moving tag:

```yaml
image: dgcosenza/stirling-pdf:latest@sha256:<digest>
# or via GitHub Container Registry (identical digest):
image: ghcr.io/dgcosenza/stirling-pdf:latest@sha256:<digest>
# or via GitLab Container Registry (identical digest):
image: registry.gitlab.com/dgcosenza/containers/stirling-pdf:latest@sha256:<digest>
```

---

## Supported Architectures

| Architecture | Status | Verification |
| --- | --- | --- |
| `linux/amd64` | **Published & natively tested** | Built, smoke-tested (`--cap-drop ALL`, UID 1000, default + Argon2id gate), Dive-gated, Syft/Trivy/Grype-scanned, and Cosign-signed on native x86_64 CI runners. |
| `linux/arm64` | **Published & natively tested** | Built, smoke-tested (`--cap-drop ALL`, UID 1000, default + Argon2id gate), Dive-gated, Syft/Trivy/Grype-scanned, and Cosign-signed on native ARM64 CI runners. |

---

## Built-In MIT Rust Argon2id Login Gate (`REQUIRE_LOGIN=true`)

This image bundles **`stirling-auth-gate`** (`/usr/local/bin/stirling-auth-gate`), a compact 100% MIT-licensed Rust reverse-proxy authentication gate built right into the container:

- **Zero overhead by default:** When `REQUIRE_LOGIN` is unset or `false`, `/scripts/entrypoint.sh` executes Stirling-PDF directly on `0.0.0.0:${SERVER_PORT:-8080}` with 100% backwards compatibility.
- **Process isolation when enabled (`REQUIRE_LOGIN=true` or `1`):** Stirling-PDF Java is bound strictly to `127.0.0.1:8081` (unreachable outside the container, with credential env vars stripped from its environment) while `stirling-auth-gate` listens on `0.0.0.0:${SERVER_PORT:-8080}` and streams authenticated HTTP multipart uploads/downloads and WebSockets without full-body buffering.
- **RFC 9106 Argon2id (`m=65536 KiB`, `t=4`, `p=1`):** Prefers zero-plaintext `PASSWORD_HASH_FILE` or `PASSWORD_HASH` (with backwards-compatible `PASSWORD_FILE` / `PASSWORD` hashed once on startup and zeroized in memory).
- **Hardened controls:** Constant-time username or email alias verification with anti-timing dummy Argon2id hash, optional WebAuthn Passkeys (Conditional UI + Signal API), optional RFC 6238 2FA TOTP with local SVG QR codes and 8 single-use recovery codes (managed at `/auth/security`), bounded concurrency semaphore + waiter queue (`503` + `Retry-After: 2`), persistent SQLite WAL (`0600`) for IPv4 / IPv6 `/64` rate limiting (`10` attempts / `300s`) and restart-persistent session revocation (`POST /auth/logout`), strict CSRF (`Sec-Fetch-Site` + `Origin`/`Referer`), user-selectable session duration (`1d`, `7d` default, `14d`, `30d`), `__Host-stirling_session` HTTPS cookie (stripped before proxying upstream), strict CSP (`script-src 'self'; script-src-attr 'none'; style-src 'self'`), and unauthenticated `/api/v1/info/status` healthcheck passthrough.

### 1. Generate an Argon2id password hash (zero plaintext on disk)

```bash
mkdir -p ./secrets && chmod 0700 ./secrets
printf '%s\n' 'replace-with-a-strong-passphrase' \
  | docker run --rm -i dgcosenza/stirling-pdf:latest --hash-password \
  > ./secrets/password_hash
chmod 0600 ./secrets/password_hash
```

### 2. Enable in Docker Compose

```yaml
services:
  stirling-pdf:
    image: dgcosenza/stirling-pdf:latest
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp/stirling-pdf:nosuid,size=512m
      - /home/stirlingpdfuser:nosuid,size=64m
    environment:
      - REQUIRE_LOGIN=true
      - USERNAME=admin
      - PASSWORD_HASH_FILE=/run/secrets/password_hash
      - TRUST_PROXY=true
      # Optional custom login page branding:
      # - AUTH_TITLE=My PDF Workspace
      # - AUTH_SUBTITLE=Self-Hosted PDF Toolkit
      - SYSTEM_DEFAULTLOCALE=en-GB
      - SPRINGDOC_APIDOCS_ENABLED=false
      - SPRINGDOC_SWAGGERUI_ENABLED=false
      - JAVA_TOOL_OPTIONS=-XX:MaxMetaspaceSize=256m
    secrets:
      - password_hash
    volumes:
      - ./trainingData:/usr/share/tesseract-ocr/5/tessdata
      - ./extraConfigs:/configs
      - ./customFiles:/customFiles
      - ./logs:/logs
    ports:
      - "127.0.0.1:8080:8080"

secrets:
  password_hash:
    file: ./secrets/password_hash
```

To sign out from a browser, submit `POST /auth/logout` or open `/auth/logout` to revoke the session token in persistent SQLite WAL storage. Signed-in users can also open `/auth/security` to configure an optional login email alias, register or manage WebAuthn Passkeys, and enable or disable optional 2FA TOTP.

---

## Quick Start (Default Unauthenticated Mode)

### Docker CLI (hardened, rootless)

```bash
docker run -d --name stirling-pdf \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /tmp/stirling-pdf:nosuid,size=512m \
  --tmpfs /home/stirlingpdfuser:nosuid,size=64m \
  -p 127.0.0.1:8080:8080 \
  -e SYSTEM_DEFAULTLOCALE=en-GB \
  -e SPRINGDOC_APIDOCS_ENABLED=false \
  -e SPRINGDOC_SWAGGERUI_ENABLED=false \
  -v stirling_configs:/configs \
  -v stirling_logs:/logs \
  -v stirling_custom:/customFiles \
  dgcosenza/stirling-pdf:latest
```

See [`docker-compose.example.yml`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/docker-compose.example.yml) for a full hardened Docker Compose template.

---

## Configuration

### Environment Variables

| Variable | Description | Default |
| --- | --- | --- |
| `REQUIRE_LOGIN` | Enable built-in MIT Rust Argon2id login gate (`true` or `1`) | `false` |
| `PASSWORD_HASH_FILE` / `PASSWORD_HASH` | RFC 9106 Argon2id PHC hash (takes priority; zero plaintext password) | unset |
| `PASSWORD_FILE` / `PASSWORD` | Fallback plaintext password hashed once with Argon2id on startup | unset |
| `USERNAME_FILE` / `USERNAME` | Optional username (when unset, gate runs in password-only mode unless an email alias is set) | unset |
| `AUTH_USER_EMAIL` / `STIRLING_AUTH_EMAIL` | Optional initial login email alias (also editable at `/auth/security`) | unset |
| `AUTH_TITLE` | Custom title rendered on `/auth/login`, `/auth/logout`, and `/auth/security` (max 80 chars, HTML-escaped) | `Stirling-PDF` |
| `AUTH_SUBTITLE` | Custom subtitle rendered below the title on `/auth/login` (max 120 chars, HTML-escaped) | `Self-Hosted PDF Toolkit` |
| `AUTH_WEBAUTHN_RP_ID` / `STIRLING_AUTH_RP_ID` | Optional WebAuthn Relying Party ID override (derived dynamically from request host when unset) | auto |
| `SESSION_SECRET_FILE` / `SESSION_SECRET` | HMAC-SHA256 signing secret (>= 32 chars); auto-persisted at `/configs/.auth-session-secret` (`0600`) if unset | auto |
| `TRUST_PROXY` | Honor `CF-Connecting-IP`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` from a trusted reverse proxy (`true` or `1`) | `false` |
| `AUTH_STATE_DB` | SQLite WAL database path for rate limits, revoked sessions, passkeys, and optional 2FA (`0600`) | `/configs/auth-state.sqlite` |
| `ARGON2_MAX_CONCURRENCY` | Maximum concurrent Argon2id verifications (`1..8`) | `2` |
| `AUTH_DEFAULT_DURATION` | Default login dropdown duration (`1d`, `7d`, `14d`, `30d`) | `7d` |
| `SYSTEM_DEFAULTLOCALE` | Default UI locale (e.g. `en-GB`, `en-US`) | unset |
| `LANGUAGE` | Locale preference | unset |
| `SPRINGDOC_APIDOCS_ENABLED` | Enable OpenAPI JSON docs endpoint | `true` (set `false` in production) |
| `SPRINGDOC_SWAGGERUI_ENABLED` | Enable Swagger UI | `true` (set `false` in production) |
| `JAVA_TOOL_OPTIONS` / `JAVA_CUSTOM_OPTS` | Additional JVM flags | `""` |
| `STIRLING_AOT_ENABLE` | Enable Project Leyden AOT cache | `false` |
| `PUID` / `PGID` | Runtime user/group IDs | `1000` / `1000` |
| `UMASK` | Default file creation mask | `022` |
| `TESS_BASE_PATH` | Tesseract traineddata directory | `/usr/share/tesseract-ocr/5/tessdata` |

### Volumes, Ports, and UID/GID

| Path / Port | Mode / Owner | Purpose |
| --- | --- | --- |
| `/configs` | `1000:1000` | Persistent Stirling-PDF config (`settings.yml`), `auth-state.sqlite` (`0600`), and `.auth-session-secret` (`0600`) |
| `/logs` | `1000:1000` | Application logs |
| `/customFiles` | `1000:1000` | Custom branding/static overrides |
| `/usr/share/tesseract-ocr/5/tessdata` | `1000:1000` | Additional Tesseract OCR language files |
| `8080/tcp` | Non-root HTTP | Stirling-PDF web interface and API (or `stirling-auth-gate` when `REQUIRE_LOGIN=true`) |

Runs as non-root **`stirlingpdfuser:stirlingpdfgroup` (UID/GID `1000:1000`)** under `tini` as PID 1, compatible with `cap_drop: [ALL]`, `no-new-privileges:true`, and `read_only: true` (with writable volumes and `tmpfs`).

---

## Healthcheck

```bash
curl -fsS --max-time 10 http://127.0.0.1:8080/api/v1/info/status
```

When `REQUIRE_LOGIN=true`, `GET /api/v1/info/status` passes through unauthenticated so Docker `HEALTHCHECK` and uptime monitors remain healthy while every other route stays protected.

---

## Upgrade and Migration from Upstream `frooodle/s-pdf`

1. **Authentication migration:** Because this image excludes Stirling-PDF's proprietary login module (`app/proprietary`), replace `DOCKER_ENABLE_SECURITY=true` / `SECURITY_ENABLE_LOGIN=true` / `SECURITY_INITIALLOGIN_PASSWORD` with the built-in MIT Rust Argon2id gate (`REQUIRE_LOGIN=true`, `USERNAME`, `PASSWORD_HASH_FILE=/run/secrets/password_hash`, and `TRUST_PROXY=true` behind TLS reverse proxies).
2. Back up `/configs` and `/customFiles` and tag the outgoing image locally for rollback.
3. Ensure host-mounted `/configs`, `/logs`, and `/customFiles` are writable by UID/GID `1000:1000`.
4. Replace the image reference with `dgcosenza/stirling-pdf:latest@sha256:<digest>` (or GHCR) and recreate the service.

---

## Supply-Chain Verification

Every published digest (multi-arch index and per-architecture manifests) across Docker Hub, GHCR, and GitLab Container Registry is keyless-signed with **Sigstore Cosign** (GitHub OIDC), attested with **SPDX** and **CycloneDX** SBOMs, and backed by **SLSA Build L3** provenance (`actions/attest-build-provenance`).

### Verify image signature with Cosign

```bash
cosign verify \
  --certificate-identity-regexp="^https://github\.com/dgcosenza/stirling-pdf-docker/\.github/workflows/daily\.yml@refs/heads/main$" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  ghcr.io/dgcosenza/stirling-pdf:latest

# Or against Docker Hub (identical digest):
cosign verify \
  --certificate-identity-regexp="^https://github\.com/dgcosenza/stirling-pdf-docker/\.github/workflows/daily\.yml@refs/heads/main$" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  dgcosenza/stirling-pdf:latest

# Or against GitLab Container Registry (identical digest):
cosign verify \
  --certificate-identity-regexp="^https://github\.com/dgcosenza/stirling-pdf-docker/\.github/workflows/daily\.yml@refs/heads/main$" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  registry.gitlab.com/dgcosenza/containers/stirling-pdf:latest
```

### Verify SPDX / CycloneDX SBOM attestations and SLSA Provenance

```bash
cosign verify-attestation \
  --type spdxjson \
  --certificate-identity-regexp="^https://github\.com/dgcosenza/stirling-pdf-docker/\.github/workflows/daily\.yml@refs/heads/main$" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  ghcr.io/dgcosenza/stirling-pdf@sha256:<arch-digest>

gh attestation verify oci://ghcr.io/dgcosenza/stirling-pdf:latest --owner dgcosenza
```

---

## Security & Build Policy

- **Preflight gates:** Every push and PR runs **Hadolint** (blocking on warning+), **ShellCheck**, **Zizmor**, **Gitleaks** secret scanning across git history, and **public-content/attribution** checks.
- **Vulnerability scan policy (all severities with a fix):** Every build generates **SPDX** and **CycloneDX** SBOMs with **Syft** per architecture, scans with **Trivy** (OS + Java JAR libraries: table, JSON, SARIF upload, blocking `--ignore-unfixed` gate) and **Grype** scanning the SPDX SBOM (`--only-fixed --fail-on negligible`), and enforces a **Dive** efficiency gate (`>= 95%`, `<= 5%` wasted user bytes).
- **Current status:** **0 fixable vulnerabilities of any severity** across Debian 13 OS packages, Rust dependencies, and compiled Java dependencies.
- **Daily rebuilds:** [`.github/workflows/daily.yml`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/.github/workflows/daily.yml) rebuilds daily on native `linux/amd64` and `linux/arm64` runners, runs full default + Argon2id smoke tests (`tests/smoke.sh`), verifies pushed rootfs cryptographic parity, signs with Cosign + SLSA L3, and mirrors identical digests to Docker Hub, GHCR, and GitLab.
- See [`SECURITY.md`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/SECURITY.md) for private disclosure instructions.

---

## Build Locally

```bash
docker buildx build --platform linux/amd64 --load \
  --build-arg STIRLING_VERSION=3.6.3 \
  -t dgcosenza/stirling-pdf:local .
```

---

## License

This repository follows a clear packaging-vs-upstream license split:

- **Container packaging, built-in `stirling-auth-gate`, CI workflows, scripts, and documentation (`packaging: MIT`):** Licensed under the [MIT License](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/LICENSE), copyright **Daniel G. Cosenza from FNX Labs**.
- **Bundled upstream software, Stirling-PDF Open-Source Core (`upstream: MIT`):** Built exclusively from MIT-licensed core code under the [Stirling-PDF MIT License](https://github.com/Stirling-Tools/Stirling-PDF/blob/main/LICENSE) (all proprietary upstream directories are removed prior to compilation).

Full third-party notices are maintained in [`THIRD-PARTY-NOTICES.md`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/THIRD-PARTY-NOTICES.md). Release history is maintained in [`CHANGELOG.md`](https://github.com/dgcosenza/stirling-pdf-docker/blob/main/CHANGELOG.md).

## Credits

- [Stirling-Tools/Stirling-PDF](https://github.com/Stirling-Tools/Stirling-PDF)
- [Eclipse Adoptium Temurin](https://adoptium.net/)
- [Debian Project](https://www.debian.org/)

Maintained by **Daniel G. Cosenza from FNX Labs**.
