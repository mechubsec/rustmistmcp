<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustmistmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustmistmcp/releases"><img alt="rustmistmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustmistmcp?label=rustmistmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustmistmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustmistmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

A Model Context Protocol (MCP) server for the HPE Juniper Mist cloud, written in Rust. It reads orgs, sites, devices, clients, SLE, events and more, and can change some WAN edge objects through plan, approve and apply steps, so it is not read-only. It is [alpha](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp): run it in a lab, not against a production Mist organization.

## How to install

### Manual

You need x86_64 Linux with glibc 2.34 or newer, `curl`, [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) and a Mist API token (use a dedicated, [least-privilege](docs/TOKEN_ROLE_GUIDANCE.md) organization token). The Mist vendor API supports API tokens and external OAuth 2.0. rustmistmcp v1 intentionally implements API-token authentication only.

Download and verify the release. Both checks must pass before you unpack it:

```bash
tag=v0.8.3   # the latest release, see the badge above
name=rustmistmcp-$tag-x86_64-unknown-linux-gnu
mkdir rmm-install && cd rmm-install
for f in $name.tar.gz $name.tar.gz.sha256 $name.tar.gz.cosign.bundle; do
  curl -fsSLO https://github.com/mechubsec/rustmistmcp/releases/download/$tag/$f
done
sha256sum -c $name.tar.gz.sha256
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustmistmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref refs/tags/$tag \
  --bundle $name.tar.gz.cosign.bundle $name.tar.gz
```

```bash
tar xzf $name.tar.gz
install -D -m 0755 $name/bin/rustmistmcp ~/.local/bin/rustmistmcp
```

Write the config and the token file (bash). Set `org` to your organization's UUID, and use your region's endpoint, for example `api.eu.mist.com`:

```bash
org=YOUR-ORG-UUID
mkdir -p -m 0700 ~/.config/rustmistmcp && cd ~/.config/rustmistmcp
printf '{"version":1,"endpoint":"https://api.mist.com/","credential_file":"%s/mist-api-token","allowed_orgs":["%s"]}\n' "$PWD" "$org" > mist.json
chmod 0640 mist.json
read -rsp 'Mist API token: ' token && (umask 077; printf '%s' "$token" > mist-api-token); unset token
```

For a shared service, use [Docker](docs/HOW-TO-SETUP-DOCKER.md) or a [Debian 13 LXC](docs/HOW-TO-SETUP-LXC.md). Packaging is pre-release: TLS, Host/Origin and bad-bearer rejection have [not passed acceptance](docs/PACKAGING_ACCEPTANCE.md). The LXC install expects:

| Path | Owner and mode |
|---|---|
| `/etc/rustmistmcp/mist.json` | `root:rustmistmcp`, `0640` |
| `/etc/rustmistmcp/mist-api-token` | `rustmistmcp:rustmistmcp`, `0600` |
| `/var/lib/rustmistmcp/tokens.json` | `rustmistmcp:rustmistmcp`, `0600` |
| `/etc/rustmistmcp/audit-hmac.key` | `rustmistmcp:rustmistmcp`, `0600` |

### With an AI agent

Paste this into your AI coding agent:

```text
Install rustmistmcp from https://github.com/mechubsec/rustmistmcp for local stdio use, in a lab only.
It needs x86_64 Linux with glibc 2.34 or newer, curl and cosign. Ask me before installing anything.
Follow "How to install > Manual" in the README of that repository, using the newest release tag:
download the tarball, .sha256 and .cosign.bundle, run "sha256sum -c" and "cosign verify-blob" with the
identity flags shown there, stop if either fails, then install bin/rustmistmcp to ~/.local/bin.
Ask me for my Mist region and organization UUID, and write ~/.config/rustmistmcp/mist.json (mode 0640).
I will write the API token into ~/.config/rustmistmcp/mist-api-token (mode 0600) myself. Never ask me
to paste a token or password, never print one, and never turn off TLS checks.
Check with "rustmistmcp --version". Stop for my approval before you start the server (it connects to
Mist), register it with a client, or change anything. Never use --lab-mode.
```

For a service install by an agent, see [the agent install guide](guides/agent-install.md).

## How to use

Add it to Claude Code as a local (stdio) server. Other clients use the same command and arguments:

```bash
claude mcp add rustmistmcp -- ~/.local/bin/rustmistmcp \
  -f ~/.config/rustmistmcp/mist.json \
  --state-file ~/.config/rustmistmcp/changeset-state.json
```

Then ask it to run `list_mist_orgs` and `list_mist_sites`. Outside a service install, `--state-file` is required: the default is under `/var/lib/rustmistmcp`. A stdio client can plan WAN edge changes but not apply them.

To serve over HTTP on this computer, mint a bearer token (printed once) and start the server:

```bash
cd ~/.config/rustmistmcp
~/.local/bin/rustmistmcp token add -f mist.json --tokens-file "$PWD/tokens.json" \
  --name my-client --devices YOUR-ORG-UUID --tools '*'
~/.local/bin/rustmistmcp -f mist.json -t streamable-http --tokens-file "$PWD/tokens.json" \
  --state-file "$PWD/changeset-state.json"
```

Clients connect to `http://127.0.0.1:30030/mcp`. Grant-bearing MCP bearer-token add/list/revoke/rotate is under `rustmistmcp token`.

| Flag | What it does |
|---|---|
| `-f`, `--device-mapping <file>` | The Mist config (`mist.json`) |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `-H`, `--host` and `-p`, `--port` | Where to listen. Default `127.0.0.1` and `30030` |
| `--tls-cert`, `--tls-key` | Serve over HTTPS |
| `--allowed-host`, `--allowed-origin` | Host names and web origins to accept off this computer |
| `--tool-mode compact` | List only the catalog tools, for clients with a small tool budget |

`--tools '*'` covers the 30 ordinary read tools. The other 11 of the 41 must be named: the privileged reads and `plan_mist_change`, `get_mist_change_set`, `approve_mist_change_set` and `apply_mist_change_set`. The approver must be a different token from the planner. `--lab-mode` removes that second approval; never use it on a production organization.

| Concern | Where it lives |
|---|---|
| Token auth, audit, HTTP transport, change control | [`mecmcp`](https://github.com/mechubsec/mecmcp) |
| **Mist REST client, API-token auth, response models, tool surface** | **this repo** |

The [reference](docs/reference.md) covers the tools, settings, change control, packaging and security design. See also [operations](docs/OPERATIONS.md) and the [threat model](docs/THREAT_MODEL.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise or Juniper Networks. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
