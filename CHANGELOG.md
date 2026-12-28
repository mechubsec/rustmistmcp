# Changelog

All notable user-facing changes are recorded here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This file starts at 0.2.0. Earlier tags (0.1.0, 0.1.1) predate it and are
recoverable from `git log` and the release tags — noted so the omission is
visible rather than looking like those versions never existed.

## [Unreleased]

## [0.8.3] - 2026-12-28

### Fixed

- The named search tools now accept their own `next_cursor` as `search_after`. It used to be sent
  to Mist as is, which returned page 1 again with no warning. A cursor from another operation,
  organization, site or filter set is refused (#286).

### Known limits

- `search_after` still takes the raw value from Mist. Only alarm searches and organization device
  events refuse an invalid one. The other searches pass it to Mist, which can return page 1 again.
  Use the tool's own `next_cursor`: it works for all ten searches.

## [0.8.2] - 2026-12-26

### Security

- An approval given by `--lab-mode` no longer works once lab mode is off. Plan the change again.
- `--approval-timeout-secs` now limits how long a plan can be approved and applied. It was always
  one hour, whatever the setting said.
- A refused apply is recorded as failed in the audit trail. It could look like an attempt with an
  unknown outcome.
- One very long line that repeats a word such as `authentication-key` tens of thousands of times
  no longer overflows the stack, which stopped the whole server.
- A PEM private key in text output is masked wherever it starts on a line. A key opened inside a
  quoted value had only its first line masked, and a key on a single line was not masked at all.
  **If a client read text with such a key, treat the key as seen and replace it.**

### Changed

- Dependency: mecmcp v0.41.0 -> v0.42.0.

## [0.8.1] - 2026-12-25

### Security

- An update no longer replaces the object's stored secrets with the literal `[REDACTED]` in the
  body it sends. The internal reads behind plan, drift check and verification were redacted
  before they were merged. This affects updates planned with 0.4.0 to 0.8.0; creates and reads
  are not affected. Those releases also had the `Content-Type` bug below, so their updates
  probably never changed anything in Mist.
- A secret changed in Mist between plan and apply is now detected as drift.
- An update is refused when the stored object already holds the literal placeholder, unless
  the patch supplies the real value. The refusal lists the fields. To look for such objects
  yourself, use the Mist portal or API: this server shows real secrets as `[REDACTED]` too.
- `plan_digest` and `preview_digest` are salted per plan, so they cannot be used to confirm
  or search for a stored secret. Two plans for the same change now have different digests.

  The change-set state file (mode 0600) again holds the object as Mist returned it, secrets
  included, for as long as the change set is kept. Protect it and its backups accordingly.

### Fixed

- Creates and updates now send `Content-Type: application/json`. No earlier release did, and
  in a live test Mist did not apply an update without it. **Approved changes that used to end
  as `failed` now take effect.**
- `apply_mist_change_set` checks the HTTP status Mist returns. A write that Mist refuses is
  reported with its status or cause, and a server error or lost reply as an unknown outcome.
- A write that landed is no longer reported as `failed` because Mist changed `modified_time`.
  When a write did not land, `unverified_fields` names the fields that differ.
- A pending change whose stored copy holds `[REDACTED]`, planned with an affected release, is
  refused at apply and settled as `failed`. Plan it again.

## [0.8.0] - 2026-12-25

### Added

- SIGHUP reloads the listener's TLS certificate and key, so a renewal no longer needs a
  restart (mechubsec/mecmcp#697). New handshakes get the new pair and open connections
  stay up. If the new pair is unusable the old one keeps serving and an error is logged.

### Changed

- Dependency: mecmcp v0.39.0 -> v0.41.0.
- Dependency updates: junos-catalog v3.2.2, jsonschema 0.67 and other minor/patch bumps;
  GitHub Actions and base image bumps.

## [0.7.1] - 2026-12-20

### Changed

- Bump junos-catalog to v3.2.1. `plan_mist_change` checks raw Junos lines in `additional_config_cmds` against this catalog, so lines using keyword-less `as-number`, `ipaddr`, `pool-name` or `source` values are no longer wrongly flagged as unknown paths (rustjunosmcp #771).
- Dependency updates: jsonschema 0.66, rustls 0.23.49 and other minor/patch bumps; GitHub Actions bumps.
- CI: `release-sign-tarball` waits up to 60 minutes for `release.yml` (#267).

## [0.7.0] - 2026-12-13

### Changed

- Bump mecmcp to 0.39.0 (russh 0.66, key-rsa, aws-lc-rs).
- TLS crypto provider switched from ring to aws-lc-rs; TLS now offers the X25519MLKEM768 hybrid post-quantum key exchange by default (#259).

### Documentation

- README: `Install with your agent` prompt and `guides/agent-install.md` (verified, user-approved install steps for an AI agent).

## [0.6.3] - 2026-12-11

### Changed

- Dependency and CI maintenance only: serde_json yank bump, rustls 0.23.48 (ring provider deprecation allowed, tracked in #259), jsonschema 0.65.0, junos-catalog pinned at 3.0.3, base image and GitHub Actions bumps, gitleaks allowlist for vendor OpenAPI examples. No behaviour change.

## [0.6.2] - 2026-12-07

### Security

- Bump serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650). Lockfile-only.

## [0.6.1] - 2026-12-06

### Changed

- Bump mecmcp to 0.38.3 (crates, CI and release workflow pins). BFD `| display xml` output is no longer masked by the redactor (mecmcp#678).

## [0.6.0] - 2026-12-05

### Changed

- Bump mecmcp to 0.38.2 (from 0.38.0). `ApprovalRecord` gains `plan_digest`; no change needed here. Not adopted: skills feature, `check_tool_descriptions`, cross-server plan approval. The approval state schema becomes 10 only on the first plan-bound approval.

### Added

- `plan_mist_change` validates `additional_config_cmds` lines on gateway templates and device profiles against the embedded Junos API catalog (`junos-catalog` 3.0.0), using the model and release of the org's gateways (first 100). It refuses the plan, with nearest-path suggestions, only when every gateway resolves to one family and train and a `set` path is unknown there; otherwise it adds `junos_catalog_warnings` to the plan. Fixes #238.
- `search_mist_device_events` (`searchOrgDeviceEvents` / `searchSiteDeviceEvents`) and
  `search_mist_marvis_actions` (`searchSiteMarvisConfigActions`): read-only named tools
  with `start`/`end`/`duration`, `limit` and paging. `invoke_mist_read` already allowed
  these operation IDs. Device event `pcap_url` signed links are redacted.

## [0.5.3] - 2026-11-23

### Security

- The container image runs on `distroless/base-nossl-debian13`, with `libgcc_s.so.1`
  staged from the digest-pinned `cc-debian13`, so `libssl3t64` and its unfixed
  CVE-2026-124709 are no longer in the image. The binary is rustls-only.
- Both distroless pins (`base-nossl-debian13` runtime, `cc-debian13` source of
  `libgcc_s.so.1`) move to digests carrying glibc `2.41-12+deb13u5`. The 0.5.2
  image ships `deb13u4`, which has 14 fixed CVEs (CVE-2026-18374, -19499,
  -19542, -5435, -6238, -6368, -6791, -77117, -80489, -8674, -86805, -89092,
  -95818, -97399) on both platforms.
- `url` 2.5.8 to 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on
  nested `blob:` URLs) and `cookie` 0.18.2 to 0.18.3 (RUSTSEC-2026-0594, private
  cookie nonces can repeat in processes that fork).

### Changed

- Each release image leg now runs `scripts/smoke-oci.sh` against the digest it
  pushed, on its own native runner. Until now only an amd64 build was ever
  started, so an arm64 image that could not boot would still have been tagged.
- The LXC guide extracts the binary with `docker create --platform linux/amd64`,
  and the skip-build hint names the platform matching the packaging target, so
  an arm64 workstation gets the binary the package expects instead of a refusal.

## [0.5.2] - 2026-11-13

### Changed

- The release image is now multi-arch (`linux/amd64` and `linux/arm64`), each
  platform built on a native runner and joined into one manifest list, so
  `docker pull` works on Apple Silicon. The recorded immutable digest is the
  manifest-list digest (mechubsec/rustjunosmcp#648).
- Dependencies: jsonschema 0.61 (#215); toml 1.2 and uuid 1.29.2 (#214); the
  builder image moves to Rust 1.99.1 (#211).

## [0.5.1] - 2026-11-09

### Security

- The container image's `distroless/cc-debian13` runtime base moves to
  `cc66d22`, which carries zlib `1.3.1-1+deb13u1` for CVE-2026-76844 and
  CVE-2026-85091. The 0.5.0 image's base is affected (#204, #209).
- `rmcp` 3.9.0 for RUSTSEC-2026-0462 (#208). The advisory is in rmcp's
  Streamable HTTP client, which this server does not use.

### Dependencies

- `rustix` 1.1.5 -> 1.1.6 (#205).
- The tarball-signing and registry-publish workflows move to mecmcp v0.32.0,
  and the package-conformance action to a later mecmcp commit with the same
  action content (#206, #207).

## [0.5.0] - 2026-10-29

### Added

- `examples/mcp.json.example` and a README stdio section: client config for
  the native binary and the OCI image, and the stdio trust model (#192).
- `--mist-connect-timeout-secs` (env `MIST_CONNECT_TIMEOUT_SECS`, default 10,
  1-300), `--mist-request-timeout-secs` (`MIST_REQUEST_TIMEOUT_SECS`, default
  30, 1-600), `--mist-max-429-retries` (`MIST_MAX_429_RETRIES`, default 2,
  0-5) and `--mist-max-retry-wait-secs` (`MIST_MAX_RETRY_WAIT_SECS`, default
  30, 1-120) configure the outbound Mist client; defaults match the previous
  hard-coded values (#192).
- `--tool-mode full|compact` (env `MCP_TOOL_MODE`, default `full`): `compact`
  lists only the catalog dispatchers the caller may see (`search_mist_operations`,
  `get_mist_operation_schema`, `invoke_mist_read`, and
  `invoke_mist_privileged_read`). The list is still scope-filtered: stdio
  callers and wildcard-scope tokens see three, and
  `invoke_mist_privileged_read` appears only for a token that explicitly
  allows it. Listing only; every tool stays callable within the token's scope
  (#192).

### Changed

- **mecmcp 0.28.1 -> 0.30.1** (#192). Behaviour is unchanged unless the new
  upstream options are used, and none are enabled. User-visible upstream
  effects that reach this binary: every per-call audit record gains
  `identity_mechanism` (`token`, `oauth`, `oidc-step-up`, `none`) and empty
  `oauth_issuer=`, `oauth_subject=`, `oauth_client_id=` fields, so audit
  parsers must tolerate them (operational `target: "audit"` events are
  unchanged); `token list` and `token set-scopes` show `device_selectors`; the
  state file only moves to version 9 if `--require-verified-proposer` is used,
  and rustmistmcp does not expose that flag.
  **Upgrade note:** mecmcp 0.29.0 reserves the `oauth:` token-name prefix. A
  `tokens.json` containing any token named `oauth:*` now fails to load as a
  whole, so every token is refused. Run `rustmistmcp token list` and rename any
  `oauth:*` bearer token before upgrading.
  **Do not use `token add --device-selector` with rustmistmcp.** It is newly
  accepted, but rustmistmcp supplies no device-attribute source, so a selector
  token reaches no org or site (it fails closed). Rolling back to 0.4.0 makes
  that binary ignore `device_selectors` and grant the broad `devices` scope.
- The outbound Mist client's 429 retry ceilings are lowered to 5 retries and a
  120 s single wait (see the timeout flags above), and a 429 retry wait holds a
  Mist concurrency permit, so long waits reduce throughput (#192).
- Catalog path parameters are now expanded with `mecmcp_openapi::expand_path`:
  each value is percent-encoded into exactly one segment. Values that would
  break the segment (`/`, `\`, `%2F`, `?`, `#`, `.`, `..`, empty, control
  characters), unknown parameters and unfilled placeholders are refused with
  `InvalidRequest`. **Wire change:** sub-delims, `:`, `@`, `+` and `%` in path
  values are now percent-encoded (`%` becomes `%25`), so a caller that
  pre-encodes a value now has it taken literally. `pagination.rs` is
  unchanged: Mist continuation uses page-number / `search_after` cursors, not
  the `from`/`size` offset paging of `mecmcp_openapi::page` (#192).

### Removed

- Unused `mecmcp-inventory` and `mecmcp-job` dependencies (#192).

### Fixed

- **`--lab-mode` starts on a non-loopback listener again** (#193). 0.4.0's
  refusal blocked networked lab deployments that serve over TLS with bearer
  tokens. Off-loopback callers must still authenticate (`--allow-no-auth` stays
  loopback-only), and the startup `lab mode enabled` WARN still fires. This
  matches rustsdcmcp.

## [0.4.0] - 2026-10-12

### Security

- **Startup reports every loose credential-file mode in one pass** (MEC-2233,
  #168). `mist.json` is checked as a no-secret config (`0640`, so `0600` still
  passes) because it holds an endpoint, an org allowlist, and a credential
  path or environment-variable name, not the API token. The credential file
  named by that profile, `tokens.json`, the audit HMAC key, and the
  approval-digest key are secrets (`0600`). A missing credential file does
  not fail a fresh install that has not created one yet. `tokens.json` stays
  `/var/lib/rustmistmcp/tokens.json`, and the legacy
  `/etc/rustmistmcp/tokens.json` fallback still applies only to that exact
  path. Stdio still does not require the bearer store.
  **Upgrade note:** earlier releases did not check `mist.json`'s mode. An
  install whose profile is group- or world-writable, or world-readable (for
  example `0644`), now refuses to start. Run `chmod 0640
  /etc/rustmistmcp/mist.json` (the startup error names the exact file and
  mode to fix).
- **Redacts secret-bearing fields from Mist tool responses** (MEC-709, #137).
- **Ensures the audit log is always keyed in container deployments** (MEC-978, #152).
- **Hardens authorization checks on read paths** (#157).

### Added

- **First Docker Hub image: `docker.io/mechub/rustmistmcp`** (#169). Release
  builds now dual-push to GHCR and Docker Hub from the same digest
  (`linux/amd64`); a missing or unscoped `DOCKERHUB_USERNAME`/
  `DOCKERHUB_TOKEN` skips the Docker Hub push with a warning instead of
  failing the release.
- Official MCP Registry metadata: `server.json` for the stdio container
  invocation, and the `io.modelcontextprotocol.server.name` image label.
- **Threat model and token-role guidance docs** (#120). `docs/THREAT_MODEL.md`
  documents trust boundaries, security principals, and the blast radius of a
  compromised MCP token, compromised Mist API token, or compromised agent
  against a real Mist org, plus mitigations in place vs. planned.
  `docs/TOKEN_ROLE_GUIDANCE.md` recommends a dedicated, least-privilege Mist
  organization API token over a personal or super-admin token.
- **Optional environment-variable credential source** (#159), alongside the
  existing file-based source, for the Mist API token. Stdio startup never
  touches the bearer-token store or requires either credential source.
- **Per-token Mist API rate-limit budget with a human reserve** (#126).
  Mist enforces 5,000 calls/hour per token, shared by agent loops and human
  operators; a tracked budget charges every call before it reaches the
  network, retries `429`s honoring `Retry-After` with a bounded exponential
  backoff, and reserves headroom only a verified-human caller can draw from.
  Tool output surfaces `budget_remaining`.
- **Org-scope and count coverage for alarm search, plus
  `list_mist_alarm_definitions`** (#129). `search_mist_alarms` gains the
  `org_id`/`site_id` mutually-exclusive scope and records/count mode already
  used elsewhere; `list_mist_alarm_definitions` exposes the scope-free
  constant alarm catalog.

### Changed

- The container image is published for `linux/amd64` only; the `linux/arm64`
  build and its QEMU setup are dropped.
- **Release tarball and checksum are now uploaded to the GitHub release and
  cosign-signed** (MEC-2158). The CI-built, attested LXC-style release
  archive previously only reached a CI artifact; a new workflow triggered on
  release publication now attaches `*.tar.gz`/`*.sha256` to the release and
  signs the tarball via mecmcp's shared keyless-cosign workflow, matching
  rustjunosmcp's release process.
- **Archive SBOM switched from SPDX to CycloneDX** (MEC-2158), generated via
  `cargo-cyclonedx` instead of `anchore/sbom-action`, for consistency with
  the org-wide SBOM standard (mecmcp's `docs/RELEASE-WORKFLOWS.md`) used by
  every other repo's SBOM job. The SBOM is not yet attached to the GitHub
  release itself; that is blocked on a shared mecmcp workflow landing and
  will follow in a separate change.
- **Re-pinned the `mecmcp-*` crates from `v0.23.0` to `v0.24.1`, then to
  `v0.25.0`, then to `v0.26.0`** (MEC-408, MEC-1236, closes #116). Brings in
  mecmcp's human-approver gate (`ChangesetCoordinator::approve_change_set`
  now takes an `approver_actor_type: mecmcp_audit::ActorType` and refuses
  anything but `Human`), `LimitsConfig::default()` rate-limiting by default,
  `Profile` extension hooks for vendor-specific redaction rules, and a fix
  for a reachable panic in `mecmcp-redact`'s text redaction path. This
  crate's existing denylist-driven redaction coverage already subsumed the
  local Mist-specific rules removed in #147.
- **`approve_mist_change_set` now routes through mecmcp's
  `ChangesetCoordinator::approve_change_set`** instead of writing approval
  state itself. A change set cannot commit until a human-actor-type approver
  echoes back the exact `plan_digest`; an agent or unattributed (stdio)
  caller is refused, and a mismatched digest is refused. `approve_mist_change_set`
  gained a required `plan_digest` argument for this.
- **`--lab-mode` now refuses to start on a non-loopback listener.** Lab mode
  waives the approval gate for every caller that reaches the listener, so it
  is refused fast at startup unless `--host` resolves to loopback
  (`127.0.0.0/8` or `::1`).
- **Container images now publish to `ghcr.io/mechubsec/rustmistmcp`** —
  the repo moved to the mechubsec organization, and images are renamed to
  match. Older tags were copied from the previous name.

### Fixed

- **Stale "read-only" server instructions and dev-guidance wording** (#120).
  The MCP `get_info` instructions string and `CLAUDE.md`'s cloud-control-plane
  guidance called this server read-only after the batch-1 WAN edge
  change-set write lifecycle had already landed. Both now describe the
  plan → approve → apply mutation path.
- **Site-scoped tools (`get_mist_site`, `list_mist_rogues`, and others) no
  longer fail in production** (#123). Startup discovers each allowlisted
  org's sites via `listOrgSites` instead of handing the handler an empty
  site map, and refreshes on a background interval
  (`--site-refresh-interval-secs`, default 300s) so added or removed sites
  are picked up without a restart.
- **Pagination cursors now advance instead of re-fetching the first page**
  (#122). `build_url` previously ignored a stored cursor's value entirely.
  Both pagination modes Mist uses (`page`/`limit` headers and
  `search_after`) now derive and apply the next cursor correctly, and
  `page`/`limit`/`total` are surfaced to the tool caller.
- **`search_mist_operations` no longer requires execution scope to find an
  operation** (#125). It filtered results through the same
  caller-execution-scope check `get_mist_operation_schema` had already
  dropped in #98, so a token scoped only to search could not discover
  operations it had no separate grant to invoke. Authorization at the point
  of actually invoking an operation is unchanged.
- **Audit log now reopens on `SIGHUP`** (MEC-779, #140), and a rename-mode
  `logrotate` fragment is shipped for it. Previously nothing retained the
  `AuditFileSink` returned at startup, so no signal could make the server
  pick up a rotated audit file.

## [0.3.2] - 2026-09-24

### Added

- **"Did you mean" suggestions for unknown operation IDs** (#99, closes #96).
  An operation ID not in the catalog now returns up to three similar real IDs
  (e.g. `listOrgInventory` -> `getOrgInventory`), and says when a suggestion
  needs a different dispatcher. Nonsense IDs get no suggestions; the threshold
  and cap keep this from becoming an enumeration aid.

### Fixed

- **Response-schema validation no longer rejects real Mist responses** (#100,
  #102, #95). Three vendor-drift cases captured from the live API on
  2026-09-22, each relaxed for *responses only* — requests stay strict:
  - `searchOrgInventory` / `searchOrgDevices` return fractional epoch seconds
    where the spec declares `integer`; responses now accept `number`.
  - `getOrgStats` declares 15 required properties but Mist never sends
    `orggroup_ids`; `required` is dropped for responses.
  - `searchOrgDevices` failed on any non-empty result: removing enum
    constraints erased the `type` discriminator between `oneOf` branches, so
    records matched several. Responses now use `anyOf`.
- **Validation errors name the failing field** (#98, #95). Messages include the
  field path, expected type, and actual value, capped at five errors.
- **`get_mist_operation_schema` describes any catalog operation** (#98, #97).
  Introspection no longer requires the execution grant; tool-level
  authorization still applies.
- **Scope errors say what is actually wrong** (#98, #97). `list_mist_wan_edges`
  given only a `site_id` no longer reports "organization is not configured or
  authorized"; org-not-allowlisted, unknown site, and site-in-unconfigured-org
  are now distinct. `invoke_mist_read`'s description documents that `path` and
  `query` are maps.

### Changed

- **MSRV raised to 1.89** (#94) — family-wide decision.
- Build toolchain 1.98.0 -> 1.98.1 in full (#103): Dockerfile, release
  workflow, OCI smoke script, `rust-toolchain.toml`.
- `clap` 4.6.6 -> 4.6.7, `rustix` 1.1.4 -> 1.1.5; CI actions
  `docker/setup-qemu-action` 4.4.0, `docker/setup-buildx-action` 4.4.1,
  `docker/build-push-action` 7.4.0.


## [0.3.1] - 2026-09-16

### Security

- **rustls 0.23.45, closing RUSTSEC-2026-0285** (#85). TLS 1.3 handshake
  messages accepted across encryption-level boundaries, medium severity, CVSS
  5.3. This server was on 0.23.44, which was still vulnerable. Lockfile-only
  change to 0.23.45, which contains the fix.

### Fixed

- **Audit flags moved to ENTRYPOINT so they cannot be silently lost** (#84).
  Docker replaces CMD entirely when arguments are supplied, but appends to
  ENTRYPOINT. The image carried audit configuration in CMD, so any real
  deployment — which must override `--host` to expose the port — silently lost
  the audit format, redaction rules, and HMAC key. The container started and
  served normally with no indication that the audit log was unkeyed and
  unredacted.
  
  The image now splits CMD and ENTRYPOINT: ENTRYPOINT holds config paths,
  credentials, and security-relevant flags (device-mapping, tokens-file,
  audit-format, audit-redact, audit-hmac-key-file); CMD holds only
  operator-tunable flags (transport, host, port). Operators passing `--host`
  overrides now retain audit configuration. A CI regression test asserts the
  resulting argv contains all three audit flags after a typical override.

- **Dockerfile trailing newline restored** (#88). The file lost its final
  newline in an earlier edit.

### Changed

- Re-pinned the `mecmcp-*` crates from `v0.21.0` to `v0.23.0` via rmcp
  3.4.0 (#87), which renamed `ServerInfo` to `ServerConfig`. Call sites and
  literals updated accordingly.
- `jsonschema` bumped from 0.52.1 to 0.55.0 (#83).
- `toml` bumped from 1.1.4+spec-1.1.0 to 1.1.5+spec-1.1.0 (#79).
- `docker/setup-qemu-action` bumped from 4.2.0 to 4.3.0 in the release workflow (#80).
- `distroless/cc-debian13:nonroot` base image updated to a newer digest (#86).

### Added

- **Packaging documentation** (#77). Added `docs/HOW-TO-SETUP-LXC.md`, which
  documents how to build a rustmistmcp LXC and how to package a CI binary
  without forging BUILD-INFO, completing the setup guides for both Docker and
  LXC deployment methods.

## [0.3.0] - 2026-09-01

### Changed

- **Systemd unit documentation** (mecmcp#354). Added a comment explaining the
  fleet seccomp posture: `SystemCallErrorNumber=EPERM` returns EPERM rather than
  raising SIGSYS and killing the process mid-request, which is what happened to
  rustunifimcp during a change-set state write (mecmcp#351). An EPERM denial is
  silent at the systemd layer and can become visible only if the application
  stops discarding the errno.

### Added (from RC)

- **An approval now binds the preview it was shown.** mecmcp 0.23.0 adds a v5
  approval digest that carries the stored preview's digest, and this server does
  store a preview, so approvals are signed with v5 rather than v4. An approver
  now vouches for the exact preview they saw, not merely for the plan, and the
  coordinator refuses any later write that swaps or drops that preview.

### Changed

- Re-pinned the `mecmcp-*` crates from `v0.21.0` to `v0.23.0`, spanning two
  minors, and updated the pinned upstream revision in the workspace contract
  test from `dbae2e38` to `d61867d7`.
- The apply takes `claim_change_set_for_apply` instead of writing
  `Approved -> Applying` itself. 0.22.0 made the claim the only legal route onto
  that edge -- it does the read and the write under one lock, so two applies
  cannot both read `Approved` and both issue the write -- and the plain
  `update_change_set` this used is now refused outright. `ApplyHandle::None`,
  because a Mist write is synchronous and returns no pollable handle: a crash
  mid-apply leaves an outcome only the service knows, which is what
  `apply_without_handle` records honestly.
- The drift-detection path claims before settling. It wrote `Approved -> Failed`
  directly, which 0.22.0's transition policy refuses; the refusal was swallowed
  into an audit line, so a drifted change set stayed `Approved` and its stale
  approval remained spendable. It now claims first -- nothing has been sent to
  Mist at that point -- which gives the settle a legal `Applying -> Failed` and
  spends the approval, so a drifted plan cannot be retried. That claim uses
  `ApplyHandle::Expected`, the opposite of the apply path, and for the opposite
  reason: the marker decides how a crash is read back, and on this branch
  nothing was sent, so recovering to `Failed` states the truth. Handleless would
  strand a record known not to have run.
- `ChangeSetRecord` literals carry the new `apply_without_handle` field.
- `jsonschema` bumped from 0.50.1 to 0.51.0.
- `toml` bumped from 0.8.23 to 1.1.4+spec-1.1.0, and the workspace-contract
  test now uses `toml::from_str` instead of `str::parse`, as toml 1.x changed
  the `FromStr` implementation on `Value` to stop after the first table header.

### Performance

- **Compiled JSON Schema validators are now cached** (#59). Request and response
  validation previously compiled the schema on every call — roughly 2.2 MB cloned
  from the components registry, then compiled, then dropped. Measured against the
  pinned catalog (1059 operations, 4.6 MB source):

  | stage | before | after |
  |---|---|---|
  | per call, uncached | 63.25 ms | 1.14 us |
  | first call | ~100 ms | ~100 ms |

  **Per-call validation drops from 63 ms to 1 us**, a ~55,000x speedup for cached
  validators. The catalog is immutable once parsed, so compiled validators are
  memoised. Cache misses race harmlessly: concurrent compilations of the same
  schema may occur, with the first insert winning. Compile failures are not cached,
  keeping catalog defects visible rather than frozen.

  The cache key includes operation name, parameter location and name, and for
  responses both status code and media type, ensuring distinct schemas never
  share a cache entry. This addresses the known issue (#59) noted in v0.2.0.

### Fixed

- **Dependabot no longer attempts to bump the git-pinned mecmcp crates** (#69).
  Weekly cargo runs were failing because dependabot advanced the mecmcp-* refs
  from pinned tags to mecmcp main, but the exact version requirements then
  refused the untagged commits. The mecmcp version is deliberately moved by hand
  in a single chore/mecmcp-<version> PR that re-pins every file at once, so
  dependabot is now configured to ignore those crates.

### Security

- **Moved off the yanked chacha20 0.10.1.** The supply-chain gate went red when
  chacha20 0.10.1 was yanked upstream. This is a transitive dependency through
  `rand -> rmcp -> mecmcp-server`, so nothing here selects it directly. The
  lockfile now pins the compatible 0.10.2 release.

### Upgrading

- **A binary-only rollback to a build pinned at mecmcp v0.21.0 will refuse to
  start once any change set has been approved under this one.** A v5 approval
  forces the change-set state file to schema 6, which the v0.21.0 reader does
  not accept -- correctly, since it cannot verify what it cannot parse. Roll the
  state file back with the binary, or restore a pre-upgrade snapshot.

## [0.2.0] - 2026-08-25

### Added

- **SSDF evidence pipeline** (mecmcp#292). Evidence is attributed to the
  applying request rather than to the change set, and receipts name the
  executor. An ambiguous write is reported as ambiguous, not as a failed
  write.

### Changed

- **The embedded catalog is parsed once instead of twice** (#39). It was
  parsed into a `serde_json::Value` to recompute fingerprints and again into
  the typed document. A 4.6 MB document costs roughly ten times its size as a
  `Value` tree, and glibc does not return that arena when the transient parse
  is dropped, so the cost was permanent resident memory:

  | stage | before | after |
  |---|---|---|
  | after `Catalog::embedded()` | 90.3 MB | 45.3 MB |
  | after `relaxed_components()` | 90.3 MB | 63.4 MB |

  **Resident drops 90.3 MB -> 63.4 MB, a 30% cut.**

  **Fingerprint verification moves from startup to the test gate.** Be precise
  about this: 0.1.1 recomputed every operation's `source_fingerprint` on each
  process start, and 0.2.0 does not — `Catalog::embedded` now uses
  `Fingerprints::Trust`. The check still runs, but under `cargo test` / CI, via
  `catalog_fingerprints_are_verified_for_the_embedded_bytes`, which drives the
  same bytes through the verifying `Catalog::from_json` path. It does **not**
  run at startup or during a plain `cargo build`.

  That trade is sound because `include_str!` freezes the catalog into the
  binary at compile time, so a shipped binary's fingerprints cannot drift — but
  operators should not infer a runtime enforcement that no longer exists.
  `Catalog::from_json`, the entry point for bytes of unknown provenance, still
  verifies every one.

- **`mecmcp` 0.11.0 -> 0.19.0.** That is the jump from the v0.1.1 baseline;
  0.17.0 existed only as an untagged intermediate commit.

### Upgrade note — rolling back needs the state file, not just the binary

`mecmcp-changeset` state carries a schema version. v0.1.1 links 0.11.0, whose
reader accepts **v1-v3 only**. 0.2.0 links 0.19.0, which accepts v1-v4 and
**stamps v4 on any write to a store holding a real approval**.

Once this release has written such a store, reinstalling the 0.1.1 binary alone
will not start — it rejects the file with `unsupported changeset state
version 4`. **Roll back with the Proxmox snapshot**, which restores `/var/lib`
along with the binary.
- `rmcp` 3.1.2 -> 3.1.4.
- Toolchain moved to 1.98.0 in full, not just the Dockerfile.
- `jsonschema` 0.37.4 -> 0.50.0, `getrandom` 0.2 -> 0.4.

### Security

- **Tier-2 hardening.** `tokens.json` migrates to `/var/lib` and the systemd
  unit is hardened.
- **The legacy token store is no longer shadowed by an empty one**, and the
  fallback is restricted to the canonical path. Token paths compare
  byte-for-byte rather than by `Path` equality.
- **An advisory scan never prevents startup.** A scan failure previously took
  the server down.
- Packaging probes real egress enforcement rather than implying it.

### Testing

- **Regression coverage for the audit-capture race**, not a behaviour change.
  `v0.1.1` already carried the global-subscriber/thread-local-writer
  implementation; the added guard pins it so the race cannot return. Upgrading
  does not change audit behaviour.
- `scripts/test-release-policy.sh` derives the expected version from
  `Cargo.toml` instead of hardcoding it. It had been pinned to `v0.1.1`, so
  every version bump silently turned both CI workflows red with "RC tag
  version X does not match Cargo version Y".

### Known

- **#59 — every request and response validation clones the whole components
  registry**, roughly 37 ms and 2.2 MB per call. That is the hot-path half of
  the memory story and is *not* addressed here.
