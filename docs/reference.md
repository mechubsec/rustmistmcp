# rustmistmcp reference

[Back to the README](../README.md)

`rustmistmcp` exposes the **Juniper Mist cloud** — orgs, sites, APs, switches,
gateways, WLANs, clients, SLE, and Marvis — to MCP clients as a bounded,
auditable tool surface.

Where [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) talks
NETCONF to individual SRX devices and
[`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp) talks XML-API to
individual PAN-OS firewalls, this server talks to a **multi-tenant cloud control
plane**. One org-scoped call can reach every site and every access point in an
estate, so scoping, bounded responses, and change control are not garnish here;
they are the design.

The functional target is the Mist half of
[`nowireless4u/hpe-networking-mcp`](https://github.com/nowireless4u/hpe-networking-mcp),
reimplemented in Rust on the `mecmcp` foundation as a curated, individually
documented tool surface rather than a generated registry.

## Relationship to `mecmcp`

[`mecmcp`](https://github.com/mechubsec/mecmcp) is the vendor-neutral Rust
foundation shared by the mechub MCP server family. This repository is a
**consumer** of that foundation, not a fork of it:

| Concern | Where it lives |
|---|---|
| Token mint/digest/verify, `tokens.json`, scopes, grants, caller context | `mecmcp-auth` |
| Attribution, audit events, redaction, sinks | `mecmcp-audit` |
| Streamable-HTTP transport, host/Origin checks, rate + concurrency limits | `mecmcp-transport` |
| CLI skeleton, TLS bootstrap, signals, graceful shutdown | `mecmcp-runtime` |
| Plan → digest → approve → apply → verify change control | `mecmcp-changeset` |
| OpenAPI catalog path expansion (per-segment percent-encoding) | `mecmcp-openapi` |
| **Mist REST client, API-token auth, response models, tool surface** | **this repo** |

Everything that is *not* specific to the Mist API is upstream. If you find
yourself writing generic auth or transport code here, it belongs in `mecmcp`.
There is currently no temporary exception: the one the ledger at
[`UPSTREAM_COMPATIBILITY.md`](UPSTREAM_COMPATIBILITY.md) recorded — a
Mist-typed token lifecycle adapter — was deleted when its removal condition was
met. Any new exception must be recorded there with an objective removal
condition.

## The API

Mist publishes a versioned REST API under `/api/v1`, served from per-region
cloud endpoints. The org's home region determines the host:

| Region | Endpoint |
|---|---|
| Global 01 | `api.mist.com` |
| EU 01 | `api.eu.mist.com` |
| GovCloud | `api.gc1.mist.com` |

Additional regional clouds exist; the authoritative list is Juniper's *API
Endpoints and Global Regions* table, and the region must be operator-configured
rather than guessed.

The Mist vendor API supports API tokens and external OAuth 2.0. API tokens are
sent as `Authorization: Token <token>`, may be minted per user or organization,
and inherit the privileges of the account that created them. rustmistmcp v1 intentionally implements API-token authentication only; it does not accept OAuth
credentials. HTTP Basic authentication with Juniper Mist login credentials is
**deprecated as of September 2026** and will not be implemented here.

Primary references:

- [RESTful API Overview](https://www.juniper.net/documentation/us/en/software/mist/automation-integration/topics/concept/restful-api-overview.html)
- [Create API Tokens](https://www.juniper.net/documentation/us/en/software/mist/automation-integration/topics/task/create-token-for-rest-api.html)
- [Mist API Reference](https://www.juniper.net/documentation/us/en/software/mist/api/http/guides/overview/mist-apis)

## What is and is not verified

A lab deployment has reached a real Mist org. On 2026-08-10, through a
loopback-bound endpoint and a grant-scoped bearer token, `get_mist_self`,
`get_mist_org` and `list_mist_sites` returned tenant data (issue #11).

- **That run is not full packaging acceptance.** It was loopback-only with no
  TLS, one org, one token, three read tools. The checklist in
  [`PACKAGING_ACCEPTANCE.md`](PACKAGING_ACCEPTANCE.md) (TLS hostname and chain,
  anonymous and bad-bearer rejection, exact Host/Origin enforcement) is not
  complete, and no v1 release label may be claimed until it is.
- **No `/api/v1/self` startup identity probe.** The `get_mist_self` tool works;
  nothing calls `/self` during startup.
- **Writes have had very little live testing:** one temporary, unassigned
  gateway template ([#283](https://github.com/mechubsec/rustmistmcp/pull/283)).
- **Writes exist only for batch-1 WAN edge objects:** create and update for
  networks, services, service policies, gateway templates and device profiles.
  Deletes and device-profile assignment are not available.

## Outbound Mist timeouts and 429 retries

| Flag | Env | Default | Range |
|---|---|---|---|
| `--mist-connect-timeout-secs` | `MIST_CONNECT_TIMEOUT_SECS` | `10` | 1-300 |
| `--mist-request-timeout-secs` | `MIST_REQUEST_TIMEOUT_SECS` | `30` | 1-600 |
| `--mist-max-429-retries` | `MIST_MAX_429_RETRIES` | `2` | 0-5 (`0` disables retry) |
| `--mist-max-retry-wait-secs` | `MIST_MAX_RETRY_WAIT_SECS` | `30` | 1-120 |

The retry wait honors `Retry-After` but never exceeds `--mist-max-retry-wait-secs`.
Out-of-range values are rejected at startup. A 429 retry wait holds a Mist
concurrency permit, so long waits reduce throughput.

## Site discovery

Site-scoped tools refuse any site the handler does not already know (see
"The API"). At startup, the server calls `listOrgSites` for every allowlisted
org to populate that map before it begins serving. `--site-refresh-interval-secs`
(default `300`) controls a background task that repeats this walk on an
interval, so a site added or removed on the Mist side is picked up without a
restart; `0` disables the background task and discovers once at startup only.

This refresh is idle polling against the operator-configured Mist origin —
`listOrgSites` requests every `site-refresh-interval-secs`, independent of
tool traffic, over the same catalog-validated `MistClient` every other read
uses. It bypasses the per-tool audit trail, since it is a read that updates
internal server state rather than a client-initiated call. A request failure
or hitting the tracked-site ceiling for one org during a refresh keeps that
org's previously known sites rather than dropping them; it does not affect
other orgs' sites.

## Tool listing mode

`--tool-mode full|compact` (env `MCP_TOOL_MODE`, default `full`) controls what
`tools/list` advertises. `compact` lists only the catalog dispatchers the caller may see
(`search_mist_operations`, `get_mist_operation_schema`, `invoke_mist_read`,
`invoke_mist_privileged_read`) to keep the client's tool context small. The
list is still scope-filtered: stdio callers and wildcard-scope tokens see
three, and `invoke_mist_privileged_read` appears only for a token that
explicitly allows it. It is listing only: every tool stays callable, and token
tool/org/site scopes still authorize each call.

## stdio transport

`--transport stdio` runs the server as a child process of a local MCP client
(Claude Desktop, Claude Code, and similar), speaking MCP over stdin/stdout with
no listening socket. Use it for single-operator, same-machine setups; use
streamable-http for anything shared or remote.

- **No bearer-token layer.** `--tokens-file` is not read on stdio. The process
  boundary is the trust boundary: whoever can launch the process is the one
  caller, recorded in audit and change sets as the principal `stdio`. Tool,
  org and site scopes from the token store do not apply; the `allowed_orgs`
  list in `mist.json` still does. Because the planner and approver would both
  be `stdio`, self-approval is refused, so a stdio client can plan WAN edge
  changes but cannot apply them (see [THREAT_MODEL.md](THREAT_MODEL.md) before combining
  stdio with `--lab-mode`).
- **Restricted tools are hidden, not blocked.** `plan_mist_change`,
  `invoke_mist_privileged_read`, `get_mist_self`, `search_mist_audit_logs` and
  the rest of `RESTRICTED_TOOLS` (`crates/rustmistmcp/src/server/mod.rs`) are
  omitted from `tools/list` on stdio but remain callable by name.
- **Never combine stdio, `--lab-mode`, and a production-reaching Mist token.**
  Under `--lab-mode` a single stdio agent can plan and apply a WAN edge change
  against the real org ([THREAT_MODEL.md](THREAT_MODEL.md)).
- Native stdio audit is unredacted unless `--audit-redact` and
  `--audit-hmac-key-file` are given; the OCI image's entrypoint supplies both.
- The Mist API token still comes from the credential file (or env-var name)
  configured in `mist.json`, never from the client config.
- Outside a service install, pass `--state-file` with a path you can write;
  the default is under `/var/lib/rustmistmcp` and the server does not start
  without it. The native entry in `examples/mcp.json.example` needs it added.
- `examples/mcp.json.example` has two client entries: the native binary and the
  OCI image (arguments match `server.json`). Replace the placeholder paths.
- For clients with a small tool budget, add `"--tool-mode", "compact"` to
  `args` (see "Tool listing mode").

## WAN edge tools

The server registers 41 tools. It exposes a curated read surface covering
organizations, sites, devices, WLANs, clients, SLE, events, and diagnostics.
`RESTRICTED_TOOLS` (11 of them) are excluded from a `*` tool scope. The WAN edge subset listed below
targets SRX/SSR gateways and their overlay connectivity. See `KNOWN_TOOLS` in
`crates/rustmistmcp/src/server/mod.rs` for the full tool registry.

| Tool | Description |
|---|---|
| `apply_mist_change_set` | Apply an approved change set to Mist. Verifies approval, checks for drift, issues the mutation, and verifies the result. |
| `approve_mist_change_set` | Grant second-principal approval to a planned change set. The approver must be distinct from the owner. |
| `get_mist_change_set` | Inspect a staged change set, returning its state, owner, before/after, and approval status. Secret-bearing fields in `before`/`after` (PSKs, shared secrets, API keys/tokens) are redacted; structural fields and non-secret metadata are preserved. |
| `get_mist_sle_impact` | Get gateways, applications, or the summary impacted by one site SLE metric. |
| `get_mist_wan_config` | Get one WAN edge configuration object by ID. Secret-bearing fields (gateway-template tunnel PSKs, shared secrets, API keys/tokens) are redacted; structural fields and non-secret metadata are preserved. |
| `get_mist_wan_edge_stats` | Get WAN edge gateway metrics for a site, or insight metrics for one gateway. |
| `list_mist_applications` | List applications seen at a site, count them, or list the gateway application catalog. |
| `list_mist_wan_config` | List WAN edge configuration objects: networks, services, service policies, gateway templates, or device profiles. Secret-bearing fields (gateway-template tunnel PSKs, shared secrets, API keys/tokens) are redacted; structural fields and non-secret metadata are preserved. |
| `list_mist_wan_edges` | List WAN edge gateways (SRX/SSR) in an organization or site. |
| `plan_mist_change` | Stage a change set for a WAN edge configuration object (network, service, service policy, gateway template, or device profile). Returns a digest-bound plan ready for approval. Arrays replace wholesale; null deletes a field. Secret-bearing fields in the returned `before`/`after` are redacted (the plan/apply lifecycle itself operates on unredacted values). |
| `search_mist_device_events` | Search device events (port up/down, config changes, reboots) in an organization or site; `start`/`end`/`duration`, `limit` (max 100), `search_after` paging. `pcap_url` signed links are redacted. Retention observed on the lab tenant: 90 and 400 day windows are accepted (org scope reports `total` for the whole window), but the oldest record kept is not documented by Mist; treat anything older than 30 days as best-effort. |
| `search_mist_marvis_actions` | Search Marvis config actions at a site (for example `op=disable_port`, `src=marvis`, `reason`, `port_id`): ports Marvis auto-disabled or fixed. Retention is not documented by Mist; on the lab tenant the echoed window stayed at the last hour whatever `duration` or `start` was sent (no Marvis data to confirm), so verify the window in the response `start`/`end`. |
| `search_mist_bgp_peers` | Search WAN edge BGP peer stats in an organization or site, or count them. |
| `search_mist_peer_paths` | Search SD-WAN overlay peer path stats, or count them by a distinct field. |
| `search_mist_service_path_events` | Search WAN edge service path events for a site, or count them. |
| `search_mist_tunnels` | Search WAN edge IPsec tunnel stats, or count them by a distinct field. |

## Design commitments

- **Curated, not generated.** Tools are chosen and documented by hand. A
  thousand auto-registered endpoints is a search problem handed to the model,
  not a capability.
- **Read before write.** Every mutating tool is reachable only through a
  plan → digest → approve → apply lifecycle. No tool writes to an org on a
  single call. `--lab-mode` waives the second person, and records that it did.
- **Scoped tokens.** `token add` refuses a token with no `--devices` scope, and
  grants can narrow a token to orgs and sites.
- **Bounded I/O.** Request and response sizes are capped. A cloud control plane
  will happily hand back an estate-sized payload; the server will not.
- **Auditable by construction.** Attribution and redaction come from
  `mecmcp-audit`, so every call is traceable to a caller without leaking
  credentials into logs.
- **No secrets in the repo.** Mist API tokens live in operator-managed files
  outside version control. v1 does not accept OAuth client secrets.
- **Device secrets redacted before the model sees them.** WLAN PSKs, RADIUS/SNMP
  shared secrets, and API keys/tokens returned by Mist are stripped via
  `mecmcp-redact` at every model-facing read, change-set preview, and plan
  response. This is a denylist match on known credential-shaped fields, not a
  cryptographic guarantee -- it is best-effort against shapes the denylist
  does not yet cover, not a safe place to store secrets in a freeform field.

## `--lab-mode`

`--lab-mode` waives the second principal, for a single-operator lab where two-person control is theatre rather than a control. **It is off by default and should stay off anywhere the estate matters.**

What it does and does not change:

- The waiver is applied automatically when the change set is created. There is no waive tool, and the flow stays prepare → apply, identical to production.
- Planning, the plan digest, drift detection, and apply-time revalidation all still run. Lab mode removes the *second reviewer*, not the change record.
- **No approver is ever fabricated.** A waived change set records `approver: null` in the approval record alongside `waived: { reason: "lab-mode" }`. It is cryptographically distinguishable from a genuine two-person approval and cannot be relabelled afterwards — which matters if anyone later has to prove which changes had real separation of duties.
- The server warns loudly at startup whenever it is enabled.

If you want solo write-testing *without* waiving the control, mint two tokens with different names and use one to prepare and the other to approve: the principal is the token name, and self-approval is refused. That gives one person the complete lifecycle with the control intact, and is the better choice wherever the ceremony has any value.

### Enabling it

Add the flag to the service unit. On a package install, use a drop-in rather than editing the shipped unit, so an upgrade does not silently drop it:

```console
sudo systemctl edit rustmistmcp
```

Replacing `ExecStart` means restating it in full, so **copy the shipped command and append the flag** rather than writing a shorter one:

```ini
[Service]
# Clear the shipped ExecStart before replacing it; systemd appends otherwise.
ExecStart=
ExecStart=/usr/local/bin/rustmistmcp \
    --device-mapping /etc/rustmistmcp/mist.json \
    --transport streamable-http \
    --host 127.0.0.1 \
    --port 30030 \
    --tokens-file /var/lib/rustmistmcp/tokens.json \
    --audit-format json \
    --audit-journald \
    --audit-redact devices=hmac,host=hmac,name=hmac,basename=hmac,command=hmac,pfe_command=hmac \
    --audit-hmac-key-file /etc/rustmistmcp/audit-hmac.key \
    --lab-mode
```

```console
sudo systemctl daemon-reload && sudo systemctl restart rustmistmcp
```

Confirm it took effect by checking the audit log for the startup warning:

```console
sudo journalctl -u rustmistmcp --since "1 minute ago" | grep -i "lab mode"
```

You should see: `lab mode enabled: change sets are approved on creation with no second principal. Records carry approval_waiver=lab-mode. Do not run this against production devices.`

## Audit forwarding

This server follows the family
[audit forwarding standard](https://github.com/mechubsec/mecmcp/blob/main/docs/AUDIT-FORWARDING-STANDARD.md):
an audit record that exists only on the machine that produced it is not an audit
trail.

```
--audit-format json \
--audit-log-file /var/lib/rustmistmcp/audit.jsonl
```

JSON is the parse target; `text` is for reading in a terminal. The server never
truncates the file, so rotate it (`packaging/logrotate/`).

For delivery off the host, `--ssdf-audit-endpoint` turns on the hash-chained
SSDF evidence pipeline to ClickHouse, and `--audit-forward-endpoint` adds a
second, best-effort destination. `rustmistmcp --help` lists the flags each one
requires. Neither has been acceptance-tested from this repository.

In a record, `token_verified_fields` names the provenance fields the **token**
vouched for. `client_name`, `model_id` and `session_id` are otherwise asserted
by the client and authenticated by nothing.

## Pre-release packaging and deployment boundary

The checked-in Docker, archive, systemd, and LXC assets are **pre-release
packaging only**. See [What is and is not verified](#what-is-and-is-not-verified).

The OCI image is a multi-stage build with a digest-pinned Rust builder and a
digest-pinned distroless Debian 13 runtime. It runs only
`/usr/local/bin/rustmistmcp` as UID/GID `65532`; the runtime image has no shell,
package manager, or runtime fetcher. Its CA data comes from the distroless base.
Use an immutable image digest, never a mutable tag. The supplied compose example
is read-only, drops every capability, uses no-new-privileges, bounds PIDs and
`/tmp`, mounts `/etc/rustmistmcp` read-only, and mounts
`/var/lib/rustmistmcp` read-write. Do not place Mist or bearer secrets in image
layers, compose environment, or command arguments.

The checked-in service and OCI command use the shared CLI's exact loopback HTTP
contract: `/etc/rustmistmcp/mist.json`, the bearer store, port `30030`, JSON
audit with HMAC redaction, and direct journald delivery for systemd. OCI audit
goes to JSON stderr and does not mount the host journal socket. There is no
live-Mist readiness check; change-set state is set with `--state-file`. `--version` reports this
binary's name and version now that `mecmcp#159` has closed, so release identity
is verified with `--version`, `--help`, `BUILD-INFO`, and artifact/deployed
SHA-256 values.

The compose example is Linux-only: host networking makes the container's
`127.0.0.1:30030` listener reachable from the same host without exposing it on
an external interface. Before starting it, make the bind-mounted state and
secret files accessible to numeric UID/GID `65532`:

These commands are bash (`read -sp`); run them from a checkout:

```sh
install -d -m 0750 packaging/container/runtime
install -d -m 0700 packaging/container/state
cp examples/mist.example.json packaging/container/runtime/mist.json
printf '%s\n' '{"version":1,"tokens":[]}' > packaging/container/state/tokens.json
install -m 0600 /dev/null packaging/container/runtime/mist-api-token
# Populate this before starting Compose; it is mounted at the path referenced
# by mist.json and must never be put in an environment variable or command.
read -sp 'Mist API token: ' token && printf '%s' "$token" > packaging/container/runtime/mist-api-token && unset token
# Mint the bearer token into the state mount before starting Compose. The
# secret is printed once; store it in the client that will call this server.
rustmistmcp token add --tokens-file packaging/container/state/tokens.json \
  --name my-client --devices '*' --tools '*' \
  -f packaging/container/runtime/mist.json
# Set modes before ownership so the files remain 0600 after chown.
chmod 0600 packaging/container/runtime/mist-api-token packaging/container/state/tokens.json
sudo chmod 0640 packaging/container/runtime/mist.json
sudo chown root:65532 packaging/container/runtime/mist.json
sudo chown 65532:65532 packaging/container/runtime/mist-api-token \
  packaging/container/state/tokens.json
sudo chown -R 65532:65532 packaging/container/state
sudo chown root:65532 packaging/container/runtime
RUSTMISTMCP_IMAGE='ghcr.io/mechubsec/rustmistmcp@sha256:<verified-64-hex-digest>' \
  docker compose -f packaging/container/compose.example.yaml up
```

Populate the Mist API token before handing ownership to UID/GID `65532`, and
before `up`: once ownership moves, an unprivileged operator can no longer
write it, and the credential loader rejects an empty token at startup. Do
this without placing the value in an environment variable, command argument,
image layer, or Compose file.

Grant-bearing MCP bearer-token add/list/revoke/rotate is the shared
`token_cmd::run_with_grant`; the private Mist-typed adapter that once bridged it
is deleted. New tokens created by `token add` remain grantless; the shared
command preserves existing validated `MistGrant` values. This bearer-token store
is separate from the Mist API token used by the outbound client.

### Docker container guide

See [`HOW-TO-SETUP-DOCKER.md`](HOW-TO-SETUP-DOCKER.md) for step-by-step instructions on running rustmistmcp in Docker, including the audit configuration requirement and two-person vs lab mode setup.

### LXC operator prerequisites

See [`HOW-TO-SETUP-LXC.md`](HOW-TO-SETUP-LXC.md) for a step-by-step build guide.

### Security review documents

- [`THREAT_MODEL.md`](THREAT_MODEL.md) — trust boundaries, security
  principals, blast radius of a compromised token or agent against a real
  Mist org, and mitigations in place vs. planned.
- [`TOKEN_ROLE_GUIDANCE.md`](TOKEN_ROLE_GUIDANCE.md) — why the
  outbound Mist API token should be a dedicated, least-privilege organization
  token rather than a personal or super-admin token.

Deploy only in a dedicated **Debian 13 unprivileged LXC with `nesting=1`**.
`nesting=1` is required for the target systemd version to report healthy mounts.
The guest cannot prove the host-side unprivileged and nesting settings. Verify
them in authorized host inventory, then explicitly attest them to the installer
with `RUSTMISTMCP_LXC_HOST_PROOF=unprivileged=1,nesting=1`; it also refuses
non-Debian-13 and non-LXC hosts.
Do not contact Proxmox or a Mist tenant as part of package construction. The lab
acceptance gate, if separately authorized, must first prove that VMID 613 and
its address are unused and must target only a newly provisioned 613 LXC; never
operate VMID 612 or snapshot an unrelated guest.

The archive installer validates its checksum and full archive layout before any
mutation, refuses to clobber live configuration, secrets, state, or a customized
unit (unless `RUSTMISTMCP_FORCE_UNIT=1` is set), and does not enable the service.
Use `packaging/lxc/install.sh --validate-only ARCHIVE ARCHIVE.sha256` without
root for a non-mutating preflight.
It installs non-live examples as `/etc/rustmistmcp/mist.example.json` and
`/etc/rustmistmcp/tokens.example.json`. Configure live files manually:

| Path | Required ownership/mode | Purpose |
|---|---|---|
| `/usr/local/bin/rustmistmcp` | `root:root`, `0755` | Release binary |
| `/etc/rustmistmcp/mist.json` | `root:rustmistmcp`, `0640` | Service-readable Mist profile |
| `/etc/rustmistmcp/mist-api-token` | `rustmistmcp:rustmistmcp`, `0600` | v1 outbound Mist API credential |
| `/var/lib/rustmistmcp/tokens.json` | `rustmistmcp:rustmistmcp`, `0600` | Bearer-token store |
| `/etc/rustmistmcp/audit-hmac.key` | `rustmistmcp:rustmistmcp`, `0600` | Audit HMAC key |
| `/var/lib/rustmistmcp/changeset-state.json` | service-user state, `0700` parent | Durable state path |

Configure remote journal/SIEM forwarding before real traffic. File-audit startup is fail-closed
(`mecmcp#158`): an unopenable `--audit-log-file` fails startup rather than
degrading silently, and journald remains the delivery baseline. Graceful HTTP
shutdown (`mecmcp#156`) is wired — SIGTERM and SIGINT cancel the listener, which
waits up to 10 seconds for in-flight requests — but that is the configured
behaviour, not a drain verified under load. Any external bind requires TLS plus exact allowed Host and Origin
configuration; the default deployment posture is loopback only.

Release builds are described in [CONTRIBUTING.md](../CONTRIBUTING.md#release-builds).

## Still to do

1. Implement the `/api/v1/self` startup identity probe.
2. Finish [`PACKAGING_ACCEPTANCE.md`](PACKAGING_ACCEPTANCE.md): TLS,
   off-loopback Host/Origin enforcement, anonymous and bad-bearer rejection.
