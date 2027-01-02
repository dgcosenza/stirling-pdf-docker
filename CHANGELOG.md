# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

Maintained by **Daniel G. Cosenza from FNX Labs**.

## [Unreleased]

### Security
- Fix CVE-2026-59171 (`org.json:json` `20231013`) in both places: pin the transitive library to the latest Maven Central release (resolved by CI on every run) via an explicit core-module dependency, and rebuild the copy shaded inside `com.posthog.java:posthog:1.2.0` from the patched release sources. Verify the patched versions are bundled in the bootJar.

<!-- changelog:auto -->

## [3.6.3] — 2027-01-02

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (54 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:e7a7cf13437bd65aa43ad676cdf853d6637bcf990a5bfe5bf44df80e3bd094d2` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.3] — 2027-01-01

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (54 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:761cff6eb5e7b8104b83bbc885761263f43e0d166ec63cee7762083117c17440` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.3] — 2026-12-31

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (54 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:fbdee37cef8f6d87a04a4c2057c2b2c41a27a9653325135b61943f67e104b430` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.3] — 2026-12-30

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:9003bcd1f0b22928d4e309f265ab22b7a6032c145942c89f2b8f1d235551c5e2` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.3] — 2026-12-29

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:b5377ee117d6ea03496c7f1635dc2a6cf820e36a9fc9e523d99d9dda9115770d` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.3] — 2026-12-28

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:0ce3840f085af2d5adaaf6ab426d433aac53f3795c06a3567e71ff700fd1d862` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.3] — 2026-12-27

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:5e060d94e405972dba2ba3a306c2142aebb5ebc665e620d51d6ef864dbc6f8f5` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.3] — 2026-12-26

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.3` -> `3.6.3`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:c24f54123b5864a7adb7a0f2803abcc139c73de4149b29a4b4fda5f2e73a1a6f` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.3] — 2026-12-25

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.3`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.3`
  - **Upstream version changed:** `yes`
  - Official Stirling-PDF v3.6.3 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.3).
  - A smaller release this time, mostly improvements and fixes across the app!
  - Shared signing has been brought up to date with the Sign with Certificate redesign from 3.6.0:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:32d999ff7d0a67a446f70041f4301ab17dc48c758377ddc8738dc7859ee30dbd` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.2] — 2026-12-24

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:f081be52e36e7ae60fafd8d04889b024fec3f1315fe51b6c589bd4b0ee4fdbce` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.2] — 2026-12-23

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (53 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:a6a80bfbe86fe360295078d3c4af9a2dc398cf077baa5016075d94625f87a05d` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.2] — 2026-12-22

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (52 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:de257c24cd9ebb508455649dadf701d8bb9b119cd3dd5ec8f0f1e1212196a7fd` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.2] — 2026-12-21

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (50 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:595a40ff1b3508d073353709f9b045ff892843fd631fb50b47bbb2b13483f0ea` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.2] — 2026-12-20

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (50 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:54bee523f6fdb461eb22c9e54a84cbfe0a7239cd3167048f520481f5b5826b10` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.2] — 2026-12-19

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.2` -> `3.6.2`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (50 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:cee3e8e484e427bdd9e60262d3f9a295220403eb44b6052fecadadad66f72e2f` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.2] — 2026-12-18

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.2`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.1` -> `3.6.2`
  - **Upstream version changed:** `yes`
  - Official Stirling-PDF v3.6.2 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.2).
  - This release is mostly reading order customisation for PDF/UA and minor improvements and fixes across the app!
  - The accessibility editor from 3.6.0 got some good additions:
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (48 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:0f7e1e0aaba6c7d1875d1a7b48f09532be67c29c10201ddb7a8072381f99ae88` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.1] — 2026-12-17

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.1`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.1` -> `3.6.1`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.1 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.1).
  - Quick hotfix for the following bugs:
  - Windows desktop printing bug
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (48 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:e1867a1f09bf9b2a9476a6201b50f7b68b4f0d4e669dc22ade6e2447e074acf9` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.1] — 2026-12-16

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.1`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.1` -> `3.6.1`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.1 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.1).
  - Quick hotfix for the following bugs:
  - Windows desktop printing bug
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (46 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:ac49eb32db081601d6d16bdd49f25eb5da3e694372a417b84c060f05e5954029` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.1] — 2026-12-14

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.1`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.0` -> `3.6.1`
  - **Upstream version changed:** `yes`
  - Official Stirling-PDF v3.6.1 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.1).
  - Quick hotfix for the following bugs:
  - Windows desktop printing bug
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:7f10227e9160dfc3a2e17a52b7fa3d26fb08c499c6ad5bb7ba6f272bbbea10ad` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.6.0] — 2026-12-13

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.6.0` -> `3.6.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.6.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.0).
  - We have a brand new PDF accessibility tool! It checks your PDFs against PDF/UA and lets you fix and tag them directly in the viewer. This is our first big step towards a much gr...
  - We have also changed Team plan pricing from 100 user blocks to per user pricing! It is now $1 per user per month or $10 per user peryear (on top of the existing free users), so...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:2b77485f262577b6105baf9d70f1c84be779964d8b73d35d77c68ae0fb6ced1c` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.6.0] — 2026-12-12

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.6.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.6.0`
  - **Upstream version changed:** `yes`
  - Official Stirling-PDF v3.6.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.6.0).
  - We have a brand new PDF accessibility tool! It checks your PDFs against PDF/UA and lets you fix and tag them directly in the viewer. This is our first big step towards a much gr...
  - We have also changed Team plan pricing from 100 user blocks to per user pricing! It is now $1 per user per month or $10 per user peryear (on top of the existing free users), so...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:499c4730accaea074e0995835e15fbff408ebd40b75b69bbd01feb22fc22e945` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-11

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:fbbfdd479b28b64a515fc1e4bcc6273b674b90f61d747508ff361006b9fb6f0a` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-10

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:5f14045408743e55dcbfa6718131b3fc142804914c20d34ec4f7eaa9e138a642` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-08

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:d7843c05928cfd068f5dab8e7109b5f8bc589f7013becda8eacdc6173881e85c` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-07

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (45 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:fbdb9ae9a5cce3fc6e4444e9fc7d071851a745bd13e0463aa66c5daf975148c8` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-06

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- CVEs resolved since previous scan: `CVE-2026-125201`, `CVE-2026-125202`, `CVE-2026-125203`, `CVE-2026-125204`, `CVE-2026-125209`, `CVE-2026-125212`, `CVE-2026-125213`, `CVE-2026-125214`, `CVE-2026-125229`, `CVE-2026-125233`, `CVE-2026-125244`, `CVE-2026-125250`, `CVE-2026-125259`, `CVE-2026-125262`, `CVE-2026-125267`, `CVE-2026-135706`, `CVE-2026-135709`, `CVE-2026-135722`, `CVE-2026-135723`, `CVE-2026-135725`, `CVE-2026-135734`, `CVE-2026-135736`, `CVE-2026-135737`, `CVE-2026-135738`, `CVE-2026-135739`, `CVE-2026-135740`, `CVE-2026-135742`, `CVE-2026-135743`, `CVE-2026-137907`, `CVE-2026-58049`, `CVE-2026-64830`, `CVE-2026-64832`, `CVE-2026-64833`, `CVE-2026-64834`, `CVE-2026-64835`, `CVE-2026-66036`, `CVE-2026-66039`, `CVE-2026-66040`, `CVE-2026-66041`, `CVE-2026-70628`, `CVE-2026-70632`, `CVE-2026-75141`, `CVE-2026-75142`, `CVE-2026-75143`, `CVE-2026-75144`, `CVE-2026-75146`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:ba7a59ac93a6c37506eb87012e26bd5e44e65e9b862136e2ba5c547219ee32dc` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-05

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- CVEs resolved since previous scan: `CVE-2026-107494`, `CVE-2026-124709`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:8ad5c96444f2a779fd75007036a2d1f32ab5912a16f4de99e2fbc8491504387d` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-04

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (91 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:3deedbbcbc84539a27191d8705a7e94311da8d0f7ff745c16bc4124b6d61453a` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-03

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- CVEs resolved since previous scan: `CVE-2026-36849`.
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:0cd3fe1e77ff31fd495056d57f0af7bc6b8e58d200f6c05b5103081d39de7951` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-12-01

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (80 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR + GitLab): `dgcosenza/stirling-pdf@sha256:36826d65326ae3e78b6eac476db8456e8151a3d04d5c5ad04d6b6984cb64a277` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.5.0] — 2026-11-30

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- CVEs resolved since previous scan: `CVE-2026-86139`.
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:614c569e16a073dea119b4abaf87a45a9e8c0b4e6a3fb96e716854dcb019f5af` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-11-29

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:c5b2a782d43c336c747ae9043a24e58a13df7da181fcb94631ce17060e8d44c2` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-11-28

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:0ebd9335450158186f4a8b9e5d857f98622cf5c3e12c7dc6c665e4cdf64e718b` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).

---

## [3.5.0] — 2026-11-27

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:4b51599cb8ab973e9f9c485f11defd9cf56aa34428abbcb0373aa4cade2a7794` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.5.0] — 2026-11-26

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable findings of any severity** in Trivy and Grype (SBOM scan) (76 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:8c5c5ae636bfb30ea2c8cf37a2ada9f656121f55a3f2f4a0dbc739688b45f939` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

## [3.5.0] — 2026-11-25

### Automated Daily Build
- Verified components: Stirling-PDF (MIT core) `3.5.0`, Java Runtime `openjdk version "25.0.5.1" 2026-11-17 LTS`, Base OS `Debian 13.8 (trixie-slim)`.
- Architectures verified: `linux/amd64, linux/arm64` (native smoke tests + Dive efficiency gate).
- Upstream changes:
  - **Stirling-PDF:** `3.5.0` -> `3.5.0`
  - **Upstream version changed:** `no`
  - Official Stirling-PDF v3.5.0 release (https://github.com/Stirling-Tools/Stirling-PDF/releases/tag/v3.5.0).
  - Stirling Office Convert has now replaced Libreoffice in our docker containers!
  - Along with speed increases and better quality conversions it also means our docker going forward in 3.5.1 will be half the size!  Thank you to everyone who sent us example files...
- Vulnerability gate: **0 fixable Critical/High** in Trivy and Grype (SBOM scan) (74 upstream-unfixed).
- Published multi-arch digest (Docker Hub + GHCR): `dgcosenza/stirling-pdf@sha256:b8e235d99f030c21f871bb557d63ed62ca5905a184962a7f52b2705f94302af9` (Cosign OIDC signed + SPDX/CycloneDX SBOM + SLSA L3 provenance).
---

---

## [2026-11-24]

### Added
- Initial hardened open-source MIT core Stirling-PDF (`3.5.0`) image on Debian 13 (`trixie-slim`) with Adoptium Temurin 25 JRE and OCR/PDF CLI tools (`tesseract-ocr`, `qpdf`, `poppler-utils`, `unpaper`, `pngquant`).
- Explicit pre-build purge of upstream proprietary/SaaS source trees (`app/proprietary/src`, `app/saas`, `engine`) with `STIRLING_FLAVOR=core` and `-PbuildWithPortal=false` to ensure strict MIT license compliance.
- Non-root execution (`UID 1000`), `tini` PID 1, built-in healthcheck, functional smoke tests, multi-arch (`linux/amd64`, `linux/arm64`), Cosign OIDC signing, SPDX/CycloneDX SBOM attestations, SLSA Build L3 provenance, dual-registry publishing (GHCR + Docker Hub), and automated daily CI pipeline.

### Security
- Eliminated fixable Ubuntu 24.04 vulnerabilities present in upstream `frooodle/s-pdf:latest`; verified 0 fixable Critical/High in Trivy and Grype.
