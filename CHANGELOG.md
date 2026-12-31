# Changelog

All notable changes to this project are documented here. This project adheres
to [Semantic Versioning](https://semver.org/).

## Unreleased

- **Run times no longer display hours off** (reported from a live
  deployment): timestamps are stored as naive UTC, and the API emitted them
  without an offset, so browsers parsed them as local time ("5h from now").
  Every timestamp the API emits — REST responses, live-stream events,
  exports, audit detail — now carries the UTC offset, and the frontend
  additionally treats any zone-less timestamp (old rows, replayed events)
  as UTC. The dashboard also shows "—" instead of "null ms" when the
  latest completed run has no latency samples.

## v1.5.1

- **API docs gated behind sign-in**: `/api/docs` and `/api/openapi.json`
  now require authentication like the API they describe (sec-context
  audit follow-up); the Swagger page carries its own scoped CSP for its
  CDN assets.

## v1.5.0

- **PostgreSQL support is now proven in CI** (#5): every build runs the
  full backend suite against a real PostgreSQL service (per-test isolated
  databases via `OCSPWEB_TEST_DATABASE_URL`), alongside the SQLite matrix.
  The compose stack already ships Postgres as the default engine; all 127
  tests pass against it unchanged.
- **OCSP signature verification made cryptographically sound** — found by
  the new signed-responder tests (#4). The manual verification chain
  accepted any well-formed response (presence of "Signature Algorithm:"
  counted as valid, and a 4-of-5 structural parse could also "pass" it),
  while its structure gate failed everything on OpenSSL 3 ("Responder Id"
  vs 1.x "Responder ID") and delegated-EKU detection missed OpenSSL 3's
  "OCSP Signing" spelling. Verification now requires OpenSSL's real
  "Response verify OK" against the issuer trust anchor; structural checks
  are diagnostics only.
- **Signed mock OCSP responder in the test suite** (#4): a local responder
  serving properly signed responses (CA-signed and delegated signers,
  nonce echo, revoked status, stale windows) turns the signature, nonce,
  delegated-EKU and freshness paths into positive assertions — 7 new tests.
- **Weekly self-heal now covers HIGH CVEs too**: the scheduled image scan
  rebuilds (or raises its issue) for fixable CRITICAL *and* HIGH findings,
  matching the release gate's bar — so a HIGH can no longer sit in `latest`
  all week and ambush the next release at tag time.
- **Security headers everywhere** (#33): every response now carries a strict
  Content-Security-Policy, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`/`frame-ancestors 'none'`, `Referrer-Policy` and
  `Permissions-Policy`, set by the app itself so any reverse proxy inherits
  them; HSTS is sent automatically once requests arrive over HTTPS. The
  shipped nginx configs gain a ready-to-uncomment TLS block.

## v1.4.0

- **Python 3.11 is now the minimum** for source installs (the Docker image,
  on 3.14, is unaffected). Dropping 3.10 lets the starlette (>=1.10.0,
  advisory-fixed line) and SQLAlchemy (>=2.1.8) floors land — both require
  Python >=3.11. CI now tests 3.11/3.12/3.14.
- **Dependency floors**: uvicorn >=0.54.0 and pydantic >=2.14.1 (supersedes
  Dependabot #189/#190/#203). The starlette >=1.10 and SQLAlchemy 2.1.x floor
  bumps (#228/#204/#230) cannot land while Python 3.10 is supported — both
  require Python >=3.11 — so those floors stay, documented in
  backend/requirements.txt; 3.11+ environments already resolve the newer
  releases within the existing ranges.

## v1.3.2

- **GitHub Actions majors landed** after verification: setup-python 7 and
  setup-node 7 (exercised directly by CI; Python 3.10 confirmed still in
  the v7 manifest), docker/build-push-action 7.3 (no changes to the
  inputs/outputs this pipeline uses), dependency-review-action 5, and
  dependabot/fetch-metadata 3.1 — every SHA pin verified against its
  upstream tag. Replaces Dependabot #110/#111/#113/#126/#129.
- **Audited scan exceptions** (`.trivyignore.yaml`): the v1.3.1 gate paused
  on setuptools 70.3.0 — pip's own vendored version pin, whose vulnerable
  module (`PackageIndex`, CVE-2025-47273) pip does not even ship, and which
  every current pip still pins. The ignore file documents that verdict and
  is applied by the gate and the image scans; finding tables now include a
  "where" column so vendored ghosts are visible at a glance.

## v1.3.1

### Security

- **cryptography 50** (floor 50.0.2): clears CVE-2026-69247, which the
  v1.3.0 release gate flagged. The 49→50 major needed one code fix: hash
  algorithm instances are no longer valid as shared dataclass defaults.
- **setuptools floor 78.1.1** in the image, clearing CVE-2025-47273 (the
  base image ships an older setuptools than the advisory fix).
- **Hands-off release prep**: `release-cut` now pushes the prep branch and
  opens/auto-merges the prep PR with `RELEASE_TOKEN` instead of the
  workflow token, so the PR gets CI without a manual "Approve and run" and
  its merge triggers the tag push. The PAT needs *Contents* and
  *Pull requests: Read and write*.

## v1.3.0

- **Release CVE gate**: every tagged release image is scanned for fixable
  critical/high CVEs before the GitHub Release publishes. Clean releases
  ship automatically; findings pause the release in the `release-approval`
  environment for a human approve/reject, with an issue listing the CVEs.
- **Self-healing images**: the weekly scan dispatches a rebuild of `latest`
  when fixable critical CVEs appear (pip re-resolves patched packages; a new
  `apt-get upgrade` layer pulls patched Debian packages), and every
  published image is re-scanned immediately after it builds.
- **Self-healing loop fixes**, found when the loop first fired for real: the
  CVE rebuild now skips the Docker layer cache (a fully cached rebuild
  reused the vulnerable pip layer) and dispatches its own re-scan (a
  bot-dispatched rebuild emits no `workflow_run` event, so the issue-closing
  scan never ran). A `certifi>=2026.10.18` floor clears GHSA-6q48-6c7w-9gw2,
  the fixable critical CVE the scan found in the published image — which
  lived in two places: site-packages (fixed by the floor) and the copy
  vendored inside the base image's pip, which the image SBOM exposes and a
  new pip self-upgrade in the Dockerfile keeps current.

- **One-click releases**: a manually-triggered `release-cut` workflow bumps
  the version, sections the CHANGELOG, and opens an auto-merging prep PR;
  on merge, `release-tag` pushes the tag and the existing pipeline ships
  images and the GitHub Release.
- **Opt-in unattended host updates**: a Watchtower service in
  docker-compose (`--profile auto-update`) pulls new app images daily when
  running the published GHCR image.
- **CI-health watchdog**: a red `build` run on `main` now opens a
  `ci-health` issue (closed automatically on the next green run), after a
  SQLAlchemy 2.1 greenlet regression silently held the update queue for
  six weeks. Fixed via the `SQLAlchemy[asyncio]` extra.

## v1.2.1 — UI naming and version reporting

- The UI is now titled **OCSP CRL Testing** (sidebar, login, page title),
  and the footer/API version now reports the real release (every prior
  release displayed `v1.0.0`).
- Releases now **fail if the version constant was not bumped** to match the
  tag, so a stale version string can never ship again.
- New README with a full project tour and screenshots captured from a live
  seeded instance.

## v1.2.0 — Security hardening and supply-chain trust

### Fixed

- **Federal PKI responder detection** matched agency domains as URL
  substrings, so a hostname like `evildhs.gov.example.com` (or a `dhs.gov`
  path segment) was misclassified as a DHS responder. Detection now parses
  the URL hostname and requires an exact or subdomain match.

### Changed

- **Run ids are validated at the API boundary**: every `/api/test-runs/{id}`
  route (including streams, cancel, delete, and exports) now rejects
  malformed ids with a **422** before any handler code runs; well-formed but
  unknown ids still return 404. Run ids have always been server-generated
  UUIDs, so no valid client is affected.
- User-supplied values (URLs, profile names, run ids, worker-derived status)
  are CR/LF-escaped before logging, so crafted input cannot forge log lines.
- Dependency floors raised past all published 2025-26 advisories
  (authlib 1.6.12, starlette 1.3.1, python-multipart 0.0.31; pytest 9 for
  the dev suite).

### Supply chain & CI

- Published images now carry **SLSA provenance and an SPDX SBOM**, and
  `main`/tag images get a GitHub-signed attestation — verify with
  `gh attestation verify oci://ghcr.io/jgoodloe/ocspcrltesting:1.2.0 --owner jgoodloe`.
- Docker base images are digest-pinned and every GitHub Action is pinned to
  a commit SHA, with pinning enforced in CI from now on (zizmor).
- New scanners reporting to the Security tab: **Trivy** (image OS packages +
  IaC misconfigurations), **hadolint** (Dockerfile), **OpenSSF Scorecard**
  (repo posture), **zizmor** (workflow security), alongside CodeQL now on
  the `security-extended` suite.
- A daily **security digest** mirrors all open alerts into a single tracked
  issue; green Dependabot minor/patch updates **auto-merge** after CI.

## v1.1.0 — Runtime, dependency, and automation refresh

### Dependencies & runtimes

- Docker image now builds on **Python 3.14** (`python:3.14-slim`) and
  **Node 26** (`node:26-alpine`); CI tests the same runtimes.
- **cryptography 49**, SQLAlchemy/uvicorn/aiosqlite/asyncpg/requests and
  friends raised to current releases.
- Frontend: **React 19**, **react-router-dom 7**, **Vite 8**, and
  **TypeScript 7** — each verified end-to-end, including under a subpath
  (`/ocsp/`) deployment.

### Project infrastructure

- Dependabot updates for pip, npm, Docker base images, and GitHub Actions (#41).
- CodeQL code scanning for Python and JavaScript/TypeScript (#42).
- GitHub Releases are now published automatically from the tag's CHANGELOG
  section on `v*` pushes, including the GHCR pull line (#44).
- Dependency-review gate on pull requests (#45).
- Vulnerability disclosure policy: private reporting instructions in
  `docs/SECURITY.md` plus a root `SECURITY.md` pointer (#46).
- Scheduled cleanup of stale GHCR branch-preview images, plus immediate
  cleanup when a branch is deleted (#47).
- Issue forms (bug / feature / security hardening) and a pull request
  template (#48).
- README status badges (#49).
- Weekly scheduled CI run to catch dependency and toolchain drift; scheduled
  runs never publish images (#50).

## v1.0.0 — Initial release

**OCSP/CRL Testing Web** is a self-hostable web application (with a companion
CLI) for testing and monitoring OCSP responders and CRL endpoints. It exercises
certificates and revocation infrastructure against RFC 6960 (OCSP), RFC 5280
(certificate/CRL profile and path validation), and U.S. Federal PKI / Federal
Bridge requirements, and reports what passed, what failed, and why.

### What it does

Point it at an OCSP responder URL (and optional CRL URLs), give it the
certificates to test, and it runs the selected suites:

- **OCSP protocol** — GET/POST transport, DER encoding, response structure,
  nonce handling, and hash-algorithm support.
- **Certificate status** — good / revoked / unknown / unauthorized responses.
- **CRL** — distribution-point discovery, fetch and parse, signature and
  freshness checks, and CRL-vs-OCSP consistency.
- **Path validation (RFC 5280)** — signature and name chaining, validity
  periods, basic constraints, key usage, path-length, and policy processing,
  with AIA-based chain discovery and PKCS#7 (`.p7c`) bundle handling.
- **Federal PKI / Federal Bridge** — policy mapping, delegated-responder EKU,
  and agency response handling.
- **Performance** — latency sampling and optional load testing.
- **Security & error handling** — response signature validation and
  unauthorized/malformed/`sigRequired` request handling.
- **IKEv2** — informational OCSP-in-IKEv2 checks.

Results stream live, one per test, with a pass / fail / warn / skip / error
status, the relevant RFC references, and per-test diagnostics (the HTTP
exchanges and commands that ran). Runs can be exported as JSON or CSV.

### Ways to use it

- **Web UI** — interactive runs, live progress, and run history.
- **REST API** — for automation and CI, authenticated with per-user bearer
  tokens (see `docs/API.md`).
- **CLI** (`cli.py`) — local or scripted runs.

### Multi-user

- Organize work into **workspaces** with **viewer / member / admin** roles;
  runs, profiles, and saved certificates are isolated per workspace.
- Sign in with **OIDC SSO** (e.g. authentik) or local username/password; OIDC
  groups can map to workspace roles.
- Mint **API tokens** scoped to a workspace and capped to a role.

### Certificates & profiles

- Keep a **saved CA library** (upload, fetch by URL, or import well-known
  Federal PKI CAs) and reference it in runs instead of re-uploading files.
- Inspect a saved certificate's details and v3 extensions — Subject Alternative
  Names, key usage, extended key usage, certificate policies, AIA, CRL
  distribution points, and key identifiers — download its PEM, or share it into
  another workspace.
- Save run configurations as reusable **profiles**, and share them across
  workspaces.

### Running it

- **Requirements:** Docker (recommended), or Python 3.12 + Node for a source
  build; the engine uses the `openssl` CLI. PostgreSQL is recommended for
  multi-user deployments; SQLite is fine for single-user or development.
- **Quick start:** `docker compose up` — see `README_WEB.md` and
  `docs/DEPLOYMENT_HOMELAB.md` / `docs/DEPLOYMENT_NGINX.md`.
- **Authentication:** configure auth before exposing the app on a network. With
  no auth configured it runs "open" (single anonymous admin) and will refuse to
  start unless you explicitly opt into that mode.
- **Reverse proxy:** serves cleanly behind a proxy, including under a subpath.
- **Outbound safety:** because it fetches user-supplied URLs, it enforces an
  SSRF policy by default — loopback, private, link-local, and cloud-metadata
  targets are blocked; a lab mode can relax this for internal testing.

### Documentation

- `README_WEB.md` — overview and setup
- `docs/API.md` — REST API reference
- `docs/AUTH.md` — authentication and workspaces
- `docs/DEPLOYMENT_HOMELAB.md`, `docs/DEPLOYMENT_NGINX.md` — deployment guides
- `docs/SECURITY.md` — security model
