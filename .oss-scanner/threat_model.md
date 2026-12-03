# Threat model

See also `docs/THREAT_MODEL.md` and `SECURITY.md` in this repo.

## What this project does and where untrusted input enters
rustmistmcp is an MCP server for the HPE Juniper Mist cloud API. Most tools are reads. WAN-edge configuration mutations exist only behind a plan -> digest -> approve -> apply change-set lifecycle, where approval must come from a different principal than the planner. Catalog dispatchers accept operation IDs from a curated catalog, never HTTP methods or URLs. The server talks to one operator-configured Mist region over HTTPS.

Untrusted input:
- **MCP HTTP transport**: every request, including the bearer token, Host/Origin headers and body size/rate. Stdio transport has a single local principal and no bearer layer.
- **Tool arguments**: operation IDs, and the path/query/body parameters that are turned into Mist API requests; change-set plan patches and digests; org and site identifiers.
- **Mist API responses** parsed back into results (a compromised or spoofed endpoint can return hostile, oversized or stalling bodies). Mist data returned to an LLM client can itself carry prompt injection, so the server must never let model intent widen scope.
- **Local files**: the device/org mapping file, the Mist API token file, the MCP token store, the audit HMAC key and the change-set state file. These are operator-controlled, but parsing must fail closed.
- **Audit log** output and the change-set state file as integrity-sensitive artifacts.

## Components that matter most / least
Most:
- Bearer authentication and per-token scoping (tool, org, site, and grant/subject checks), enforced before any outbound Mist I/O. Restricted tools (change-set tools and privileged reads) must never be reachable via a wildcard grant.
- The operation-ID catalog allow-list and parameter-to-path construction (crates/rustmistmcp-core): no way to reach an operation, method or URL outside the catalog, or to inject path segments, query parameters or a different host through parameters.
- Separation of normal reads from privileged reads.
- The change-set lifecycle: digest binding, drift check at apply, terminal-state tracking, planner != approver, refusal of `mist_configured`, no delete operations.
- Secret handling and redaction: the Mist API token and MCP bearer secrets must not reach URLs, logs, audit records, errors, Debug output or tool results.
- Response size bounds.

Less important: packaging scripts, systemd/LXC/OCI packaging, examples and docs. Upstream `mecmcp-*` crates are pinned dependencies; report issues that surface through this repo's use of them, but the fix may belong upstream.

## How to exercise it
- `cargo test --workspace --locked` runs the unit and integration tests offline; `crates/rustmistmcp/tests` and `crates/rustmistmcp-core/tests` drive the tool router, scope checks, catalog and change-set paths with a mock Mist client.
- The binary is `rustmistmcp`; the catalog is `docs/mist-api/catalog.json`.
- No real Mist tenant is available; reason about outbound requests from the client contract and mocks.

## How you rate severity
- Critical: authentication bypass; bearer-token scope escape (tool, org or site); reaching an operation, method or URL outside the catalog; approval bypass or self-approval; request or path injection that reaches the Mist API (including selecting a different host).
- High: Mist API token or MCP bearer token leakage into logs, audit records, error messages or tool responses; audit tampering or suppression; applying a change set that differs from the approved digest.
- Medium: denial of service (unbounded memory, CPU or stalls from a request or a Mist response); bypass of request or response size bounds.
- Low or out of scope: issues requiring an already fully privileged token, or only reachable via documented insecure flags (`--lab-mode`, `--allow-insecure-bind`) unless they break a guarantee documented for that flag; stdio transport behaviour already described in docs/THREAT_MODEL.md.

## Anything to leave alone
- An over-privileged Mist API token is an operator decision, not a code flaw.
- Local-operator-controlled file contents (token and config files) being malicious is out of scope, except for secret leakage or fail-open parsing.
- Known tracked gaps listed in docs/THREAT_MODEL.md (for example uncorrelated transport/handler request IDs, unsigned images).
- Third-party dependency advisories already ignored in deny.toml with justification.

## Scanner image note
`target/` is removed after the in-image build and test (to fit the export size limit), so the first test run in the scanner recompiles from the offline cargo cache.
