# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustmistmcp from
https://github.com/mechubsec/rustmistmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against Mist orgs the user names. Never enable `--lab-mode` against
  a production org.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustmistmcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `rustmistmcp-v<version>-x86_64-unknown-linux-gnu.tar.gz` plus `.sha256` and `.cosign.bundle` |
| Image | `ghcr.io/mechubsec/rustmistmcp:<version>` (also `docker.io/mechub/rustmistmcp` when published). The image is **not** cosign-signed; pin it by digest |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30030/mcp` (HTTP) or stdio |
| Service user and unit | `rustmistmcp`, `rustmistmcp.service` |
| Config and secrets | `/etc/rustmistmcp/mist.json` (from `examples/mist.example.json`), Mist API token in `/etc/rustmistmcp/mist-api-token`, `/etc/rustmistmcp/audit-hmac.key`, bearer store `/var/lib/rustmistmcp/tokens.json` |
| Platform | Linux. The LXC installer needs an unprivileged Debian 13 LXC with `nesting=1` |
| Maturity | Pre-release packaging: read-only live-tenant acceptance has passed, no v1 claim, and no live-tenant WAN edge apply has been performed. Say this to the user up front |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required for the
tarball; if it is missing, stop and tell the user to install it. If you cannot
run shell commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustmistmcp --json tagName --jq .tagName)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustmistmcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir rmm-install && cd rmm-install
base="https://github.com/mechubsec/rustmistmcp/releases/download/$tag"
tarball="rustmistmcp-${tag}-x86_64-unknown-linux-gnu.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustmistmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker there is no image signature to check. Resolve the digest for that
version, tell the user it is unsigned, and run it by digest (the tag can move):

```sh
repo=ghcr.io/mechubsec/rustmistmcp
digest=$(docker buildx imagetools inspect "$repo:$version" | awk '/^Digest:/{print $2}')
image="$repo@$digest"
```

If a registry pull reports `DENIED` for a public image, a stale registry login
is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG` at an
empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected for the
  LXC install (verify against what you read; report any difference):
  - it validates the archive and its checksum sidecar, and refuses to run
    unless it is root, in a Debian 13 LXC guest, with
    `RUSTMISTMCP_LXC_HOST_PROOF=unprivileged=1,nesting=1` set by the operator;
  - system user and group `rustmistmcp` (sysusers), `/etc/rustmistmcp` (0750)
    and `/var/lib/rustmistmcp` (0700) (tmpfiles);
  - `/usr/local/bin/rustmistmcp`, `/etc/systemd/system/rustmistmcp.service`
    (kept if it already exists, unless `RUSTMISTMCP_FORCE_UNIT=1`), example
    files in `/etc/rustmistmcp`, and an empty `/var/lib/rustmistmcp/tokens.json`
    when no token store exists yet;
  - `apt-get install` of `ca-certificates` (plus `curl` when
    `RUSTMISTMCP_INSTALL_VERIFY_TOOLS=1`);
  - it removes a stale `mecmcp.conf` journald drop-in, restarts
    `systemd-journald`, and prints whether the unit's egress filter is
    enforced (it is normally not enforced in an unprivileged LXC);
  - no listening port of its own, and it does not start the service. The unit
    binds `127.0.0.1:30030`.
- `packaging/systemd/rustmistmcp.service`: the hardening flags, the bind
  address, and that it does not pass `--lab-mode`.
- The reference sections on [stdio](../docs/reference.md#stdio-transport) and
  [`--lab-mode`](../docs/reference.md#--lab-mode),
  [`docs/THREAT_MODEL.md`](../docs/THREAT_MODEL.md) and
  [`docs/TOKEN_ROLE_GUIDANCE.md`](../docs/TOKEN_ROLE_GUIDANCE.md). Summarize
  them.
- The token scope you intend to mint (see step 4).
- That the binary is the one the release built: `BUILD-INFO` carries
  `binary_sha256`; compare it with `sha256sum bin/rustmistmcp`.

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no bearer token, no listening port, runs as
     the user. Stdio carries no caller context, so token scopes do not apply to
     it (the `allowed_orgs` list in `mist.json` still does). The same principal
     plans and approves, so self-approval is refused and a stdio client cannot
     apply WAN edge changes.
   - *HTTP service in a Debian 13 LXC* (the release tarball; see
     [`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md)).
   - *HTTP service in Docker* (digest-pinned image and
     [`packaging/container/compose.example.yaml`](../packaging/container/compose.example.yaml);
     see [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
   **Port 30030 clashes with rust-junosmcp's default.** Check whether anything
   already listens on it (`ss -ltn 'sport = :30030'`) and ask before reusing
   it; use another `--port` in a drop-in if it is taken.
3. **Which Mist orgs and sites to add** and where the Mist API token comes from.
   The user writes `mist.json` (start from
   [`examples/mist.example.json`](../examples/mist.example.json): `endpoint` for
   the org's region and `allowed_orgs`) and the `mist-api-token` file
   themselves. The token file is mode `0600`; the Mist token is never an
   environment variable or command argument.
4. **Whether the Mist API token is read-only.** Recommend a dedicated,
   least-privilege organization token (see `docs/TOKEN_ROLE_GUIDANCE.md`);
   only read acceptance has passed on a live tenant.
5. **Access.** Start with a read-only bearer token: `--tools '*'` resolves to
   read-only tools only. Name write tools explicitly only if the user asks.
   Never enable `--lab-mode` against a production org.

Safety defaults you must keep and state to the user:

- The only writes are WAN edge objects, through plan, approve, apply, and the
  approver must be a different token from the planner. Do not pass `--lab-mode`.
- Never combine stdio, `--lab-mode` and a production-reaching Mist token.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<mist-api-token>`), and wait for the user's approval. Then check
the modes of the files the user wrote (`stat -c '%a %n'`); `mist-api-token`,
`audit-hmac.key` and `tokens.json` must be `600`, and `mist.json` `640` (LXC) or
as the Docker guide says.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`, and
confirms the guest is unprivileged with `nesting=1`. This creates the service
user and unit and leaves the service stopped:

```sh
pct push <vmid> "$tarball" "/tmp/$tarball"
pct push <vmid> "$tarball.sha256" "/tmp/$tarball.sha256"
pct exec <vmid> -- bash -lc "cd /tmp && sha256sum -c $tarball.sha256 && tar xzf $tarball && cd rustmistmcp-${tag}-x86_64-unknown-linux-gnu && RUSTMISTMCP_INSTALL_VERIFY_TOOLS=1 RUSTMISTMCP_LXC_HOST_PROOF=unprivileged=1,nesting=1 bash ./packaging/lxc/install.sh /tmp/$tarball /tmp/$tarball.sha256"
```

Then follow sections 5 to 7 of
[`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md) to place `mist.json`,
`mist-api-token`, `audit-hmac.key` and `tokens.json`, set owners and modes, and
write the site drop-in (a non-loopback `--host` needs `--allowed-host` and
`--allowed-origin`). Do not edit the shipped unit.

**Docker.** Create the directories and mounts exactly as in
[Pre-release packaging](../docs/reference.md#pre-release-packaging-and-deployment-boundary) or
[`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md), with `$image`
from step 2 (by digest). The Mist token is a file the user writes, never an
environment variable.

**Stdio.** Copy `bin/rustmistmcp` from the verified tarball to a user-owned
path with mode 0755. Start from the native entry in
[`examples/mcp.json.example`](../examples/mcp.json.example) and point
`--state-file` at a path the user can write. Check the flags
with `rustmistmcp --help` before registering.

**Mint the read-only bearer token (HTTP).** Pass `-f` to point at `mist.json`.
Scope `--devices` to the orgs the user approved in step 4, not `'*'`, unless the
user explicitly approves every org in `mist.json`; `allowed_orgs` limits orgs,
not sites.
Redirect stdout to a `0600` file (`umask 077`) so the secret never enters your
context, do not read that file, and tell the user its path. The user copies the
secret into their client's secret store or an environment variable.

```sh
(umask 077; rustmistmcp token add --tokens-file /var/lib/rustmistmcp/tokens.json \
    -f /etc/rustmistmcp/mist.json --name my-client --devices <approved-orgs> --tools '*' > ./my-client.token)
```

In an LXC, run the `token add` inside the guest as the service user (for example
`pct exec <vmid> -- runuser -u rustmistmcp -- rustmistmcp token add ...`, with
stdout redirected to a `0600` file on the host) so `tokens.json` keeps its owner.
Then start the service:

```sh
pct exec <vmid> -- systemctl daemon-reload
pct exec <vmid> -- systemctl enable --now rustmistmcp.service   # LXC, first start
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `MIST_MCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30030/mcp"` and
  `"headers": {"Authorization": "Bearer ${MIST_MCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.mist]`, with
  `url = "http://127.0.0.1:30030/mcp"` and `bearer_token_env_var = "MIST_MCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: the entries in [`examples/mcp.json.example`](../examples/mcp.json.example).

Restart or reload the client. The server is on a loopback address; for remote
clients use an SSH tunnel or a TLS reverse proxy with `--allowed-host` and
`--allowed-origin`.

## 7. Verify and report

- This server has no dedicated status tool. Call `list_mist_orgs`, then one
  read-only tool such as `list_mist_sites` against **one** org the user named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30030/mcp -H 'content-type: application/json' -d '{}'` where
  the server's loopback is: on the Docker host, or inside the guest for LXC
  (`pct exec <vmid> -- curl ...`; the install command above sets
  `RUSTMISTMCP_INSTALL_VERIFY_TOOLS=1`, which installs `curl` there). It should print `401` (up,
  rejecting unauthenticated callers). `000` means nothing is listening and
  `421` means the allowed-host list is wrong.
- Check `rustmistmcp --version` (via `pct exec` for LXC) matches the release.
- Re-check that `mist-api-token`, `audit-hmac.key` and `tokens.json` are mode
  `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rustmistmcp token list ...` shows names and scopes,
  never secrets), the safety mode, and how to uninstall: stop and disable
  `rustmistmcp.service`, remove `/usr/local/bin/rustmistmcp`, the unit,
  `/etc/rustmistmcp` and `/var/lib/rustmistmcp`, and the `rustmistmcp` user
  (LXC); remove the container and its state directory (Docker); or delete the
  client config entry and the binary (stdio).

Verify only with the org and Mist API token the user authorized for this install
(the server needs a valid token to serve data), keep them out of chat, and run
read-only calls only. Never use real customer data or other credentials.
