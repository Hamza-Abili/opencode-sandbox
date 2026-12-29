# opencode-sandbox

[![CI](https://github.com/Hamza-Abili/opencode-sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Hamza-Abili/opencode-sandbox/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40hamzaabili/opencode-sandbox)](https://www.npmjs.com/package/@hamzaabili/opencode-sandbox)
[![npm downloads](https://img.shields.io/npm/dt/%40hamzaabili/opencode-sandbox)](https://www.npmjs.com/package/@hamzaabili/opencode-sandbox)
[![GitHub stars](https://img.shields.io/github/stars/Hamza-Abili/opencode-sandbox?style=social)](https://github.com/Hamza-Abili/opencode-sandbox/stargazers)
[![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/Hamza-Abili/opencode-sandbox/blob/main/LICENSE)

**Fail-closed, zero-dependency native command sandbox for OpenCode V1 and V2.**

Agent shell commands run inside the OS sandbox by default:
[bubblewrap](https://github.com/containers/bubblewrap) on Linux and
**Seatbelt** (`sandbox-exec`) on macOS. V2 also covers the terminal shell; V1
covers the agent's bash tool. The trusted policy can authorize exact commands
through `unsandboxedCommands`, or the global `mode: "permissive"` opt-out can
disable the sandbox. The workspace is writable, the system is read-only,
`$HOME` is synthetic, ambient secrets are cleared, and the network is denied by
default. **Fail-closed in enforce mode**: if the sandbox cannot be created,
commands are refused — never silently run unsandboxed.

Zero runtime dependencies. No helper daemon. No TLS interception. No SRT.
When shell egress is genuinely needed, the trusted policy can name exact DNS
hosts and a small host-side proxy enforces that list; direct network stays
denied (see [Network allowlist](#network-allowlist)).

Security policy comes from a **trusted file outside the workspace**. A
repository's `opencode.json` can only tighten it, never set `network: "allow"`,
add `~/.ssh` as readable, pass a provider token, or disable the tool guard
(once the plugin is loaded; see the plugin-removal limitation below).
OpenCode/Git configuration and execution hooks (`.opencode`, `opencode.json`,
`.git/hooks`, `.git/config`, `core.hooksPath` targets such as Husky, lefthook
and pre-commit configs, editor/MCP config, `.envrc`) are read-only inside the
sandbox, so a prompt-injected command cannot plant code that the host runs
after a restart or `git commit` (residual windows are listed under
limitations). On Linux, where bubblewrap can only protect
existing paths, the plugin creates inert placeholders for the missing OpenCode
config and hook paths before the first command. Platform limits (macOS
hardlinks, approval-gated loaders, workspace contents you run yourself) are
documented below.

On V2, an in-process tool guard applies the same workspace policy to OpenCode's
file tools and `webfetch`, including a hostname allowlist. It is a policy layer,
not a second OS sandbox; see [Tool guard](#tool-guard-v2).

V2 also gives the agent a sanctioned way out instead of a reason to disable
the sandbox: `sandbox_escalate` re-runs **one** command with network (or, if
the trusted policy allows it, unsandboxed) after **you** approve that exact
command. Sandboxed failures get a one-line hint, agents such as `plan` can be
given a read-only workspace, `/sandbox` shows the live state, and local MCP
servers can be wrapped. See [Escalation](#escalation-v2).

The V2 path uses `ctx.shell.hook("create.before")` and replaces **only the
shell executable** with a generated wrapper. The command, working directory,
timeout, permission rules and session history keep their original values.
The V1 path uses the legacy `tool.execute.before` hook; see [V1](#opencode-v1)
for its documented limitations.

## Contents

- [Requirements](#requirements)
- [Install (OpenCode V2)](#install-opencode-v2)
- [Install (OpenCode V1)](#install-opencode-v1)
- [Trusted policy](#trusted-policy)
- [Guided setup](#guided-setup)
- [Network allowlist](#network-allowlist)
- [Escalation (V2)](#escalation-v2)
- [Read-only agents (V2)](#read-only-agents-v2)
- [Failure hints and `/sandbox` (V2)](#failure-hints-and-sandbox-v2)
- [What is sandboxed](#what-is-sandboxed)
- [Tool guard (V2)](#tool-guard-v2)
- [What is not sandboxed](#what-is-not-sandboxed)
- [Why this one](#why-this-one)
- [OpenCode sandbox without Docker](#opencode-sandbox-without-docker)
- [Whole-process sandboxes](#whole-process-sandboxes-nono-openshell)
- [Verification](#verification)
- [Diagnostics](#diagnostics)
- [Audit log](#audit-log)
- [MCP servers](#mcp-servers)
- [Enterprise and managed hosts](#enterprise-and-managed-hosts)
- [Support](#support)

## Requirements

- **Linux**: `bubblewrap` installed system-wide. Debian/Ubuntu:
  `sudo apt install bubblewrap`.
  On Ubuntu 24.04+ unprivileged user namespaces are restricted by AppArmor.
  If `doctor` reports the AppArmor/user-namespace hint, enable the
  `bwrap-userns-restrict` profile shipped in `apparmor-profiles`:

  ```bash
  sudo apt install apparmor-profiles
  sudo install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict \
    /etc/apparmor.d/bwrap-userns-restrict
  sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
  ```

  Do **not** disable the restriction globally with
  `kernel.apparmor_restrict_unprivileged_userns=0`. See
  [bubblewrap-on-ubuntu](https://github.com/dfaerch/bubblewrap-on-ubuntu)
  for background and a patched 24.04 profile if Flatpak apps regress.
- **macOS**: built-in `/usr/bin/sandbox-exec` (Seatbelt). Works on current
  macOS releases. Hosted macOS CI is not gated (GitHub's arm64 runners were
  repeatedly unavailable); run the real Seatbelt integration tests locally on
  a Mac with `SANDBOX_REQUIRE_SANDBOX_EXEC=1 SANDBOX_TEST_INTERNET=1 bun run ci`.
- **Windows**: run OpenCode inside **WSL2**. The WSL distro is a normal Linux
  host, so bubblewrap and this plugin work unchanged. Keep projects under the
  Linux filesystem (`~/...`, not `/mnt/c/...`) for correct permissions and
  performance. Native Windows (PowerShell) is not supported and fails closed;
  it would need a native helper backend, which is outside this zero-dependency
  package.

The plugin probes a **real** sandbox at startup and reports the exact failure
instead of assuming the binary is usable. The sandbox binary is resolved from
fixed root-owned absolute locations, never through `PATH`.

### Windows via WSL2

Native Windows is not supported. Use WSL2, where OpenCode is a normal Linux
process:

1. Install OpenCode **inside the WSL distro**, not on Windows.
2. `sudo apt install bubblewrap`. On Ubuntu 24.04+, if the doctor probe
   fails with a user-namespace denial, enable the `bwrap-userns-restrict`
   AppArmor profile (commands in [Requirements](#requirements)).
3. Keep projects under the Linux filesystem (`~/src/...`), not `/mnt/c/...`.
4. Verify with `bunx --bun @hamzaabili/opencode-sandbox doctor`.
5. Start OpenCode from the WSL shell. If you use the Desktop app, point it at
   the WSL server as usual; the sandbox runs where the server runs.

The startup log adds `wsl=<distro>` when it detects WSL. `doctor` reports the
same and points at the AppArmor/userns check when the probe fails with a
user-namespace denial.

## Install (OpenCode V2)

```bash
opencode plugin add @hamzaabili/opencode-sandbox
```

That writes the plugin to your global OpenCode config. To enable it for one
project instead, or on an OpenCode build without `plugin add`, add it to that
project's `opencode.json`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["@hamzaabili/opencode-sandbox"]
}
```

Security options do **not** belong in this config; see
[Trusted policy](#trusted-policy).

Restart OpenCode. On load the plugin logs:

```
[opencode-sandbox] ready (platform=linux, sandbox=bwrap, network=deny, mode=enforce, toolGuard=enforce,
webfetch=deny, workspace=/path/to/project, protected=28, denied=0, unsandboxed=0)
```

If you run OpenCode inside WSL2, the same line adds `wsl=<distro>`.
`protected` and `denied` count policy entries, not necessarily active mounts
(Linux cannot bind a missing protected path).

## Install (OpenCode V1)

V1 uses the same package; the default export exposes both `setup()` for V2 and
`server()` for V1. Enable it with the V1 plugin list:

```jsonc
{
  "plugin": ["@hamzaabili/opencode-sandbox"]
}
```

### OpenCode V1

V1 has no shell-executable hook. The adapter rewrites the command string to

```
'/path/to/opencode-sandbox-wrapper' -c '<original command>'
```

The sandbox boundary is identical, and the wrapper re-validates the real
working directory. The limitation is V1's own parser: OpenCode V1 evaluates
its permission rules and records history against the rewritten command string,
not the original one, so command-level deny/ask rules on the original command
are not preserved. The V1 tool guard checks file arguments (including
`apply_patch`) and the initial `webfetch` URL, but V1 has no redirect hook.
Use V2 when permission-rule fidelity matters. The adapter is tested against
OpenCode 1.19.5. The V2 path is contract-checked against the OpenCode v2 plugin
API (tested on 2.7.0; the package declares `>=1.19 <2 || >=2.0`). A V1 wrapper
replay is identified by OpenCode's call ID, not by trusting a command string
that merely starts with the wrapper prefix.

## Trusted policy

Security-widening settings are read only from files outside the workspace:

| Scope | Path |
| --- | --- |
| User | `$OPENCODE_CONFIG_DIR/opencode-sandbox.json`, or `$XDG_CONFIG_HOME/opencode/opencode-sandbox.json`, or `~/.config/opencode/opencode-sandbox.json` |
| Project (optional) | `<config dir>/sandbox/projects/<sha256(realpath workspace)[0:16]>.json` |
| System (Linux) | `/etc/opencode/opencode-sandbox.json` |
| System (macOS) | `/Library/Application Support/opencode/opencode-sandbox.json` |

The project file is selected by the canonical workspace path, not by a name a
repository can choose. When it exists it **replaces** the user file for that
workspace (it is not merged), and the system file still caps the result. A
malformed project file fails safe to the secure defaults instead of falling
back to a wider user file; `status` and `doctor` show which file is active.

The system file must be root-owned; user and system files must not be
group/world-writable or inside the workspace. Keep the user file outside paths
the sandbox can write (on macOS, not under `/tmp` or `/var/folders`). Invalid
JSON, unknown keys, and malformed values make the plugin **ignore that file**.
If a **system** policy is present but invalid, the user file is ignored too and
the secure defaults apply, so an administrator typo cannot silently remove the
cap. Errors are logged. The file is strict JSON (no comments).

The user file may widen the defaults; the system file is a complete baseline
that caps the user file; plugin options can only tighten the result. This is
the precedence:

```
defaults (deny network, enforce, cleared env)
  → project trusted file     replaces the user file for this workspace
  → user trusted file        used when no project file applies
  → system trusted file      may only cap
  → plugin options           may only tighten
```

A `network: "allow"`, `mode: "permissive"`, `toolGuard: "off"`, `writablePaths`,
`readablePaths`, `passEnv`, `shell`, `deniedPaths`, or
`unsandboxedCommands` in a repository's `opencode.json` is ignored with a
warning. To use one, put it in the trusted file.

Example `~/.config/opencode/opencode-sandbox.json`:

```json
{
  "network": "allow",
  "writablePaths": ["/tmp/build-cache"],
  "readablePaths": ["~/.config/gh"],
  "passEnv": ["NODE_OPTIONS"]
}
```

### Guided setup

`opencode-sandbox init` generates the user policy, validates every mount and
denied path with the same layout code used by the sandbox (using the selected
project for relative paths), and writes atomically with mode `0600`. It refuses
to overwrite an existing file without `--force`, refuses symlink targets and
targets inside a writable mount, and never edits the system policy. It reports
a failure if the runtime would ignore the written file.

With no options on a TTY it runs a short wizard. Flags make it scriptable:

```bash
bunx --bun @hamzaabili/opencode-sandbox init
bunx --bun @hamzaabili/opencode-sandbox init --preset auto
bunx --bun @hamzaabili/opencode-sandbox init --network-allow registry.npmjs.org
bunx --bun @hamzaabili/opencode-sandbox init --project --preset node
bunx --bun @hamzaabili/opencode-sandbox init --webfetch deny --denied .env --print
```

`--preset node|python|rust|go|auto` adds the toolchain's **existing** cache
directories as writable mounts and its public registry hosts to
`networkAllowlist`; `auto` detects toolchains from lockfiles and manifests.
Missing caches are reported and skipped, never created. `--project` writes the
per-project policy instead of the user file. `--network-allow HOST[:PORT]`
adds a shell egress host (same syntax as `networkAllowlist`). The wizard asks
whether to enable `webfetch` (denied by default) and whether to restrict it to
a hostname list.

`--print` writes the JSON to stdout without touching the config, so you can
review it or adapt it into a root-owned system policy. `--workspace` selects
the project used for validation (default: the current directory); mount paths
are written as absolute paths, while `deniedPaths` stay relative to each
workspace. `init` only offers the common policy settings; `mode`, `toolGuard`,
`shell` and `unsandboxedCommands` remain deliberate manual edits.

### Migrating from 0.2.x

If a repository or your OpenCode config used `network: "allow"`,
`mode: "permissive"`, `toolGuard: "off"`, `writablePaths`, `readablePaths`,
`passEnv`, `shell`, `deniedPaths` or `unsandboxedCommands` in the plugin entry,
move those values to the trusted user file. From 0.3.0 they are ignored with a
warning; tightening values (`network: "deny"`, `mode: "enforce"`,
`toolGuard: "enforce"`, `webfetch: "deny"`, `webfetchAllowlist`) keep working
in the plugin entry. A symlinked `.git/hooks` directory must be replaced with a
real directory; it is rejected at setup.

From **0.5.0**, `webfetch` defaults to `"deny"` (was `"allow"`), and
`networkAllowlist` is a trusted-only setting. Add `"webfetch": "allow"` (or a
`webfetchAllowlist`) to your trusted file if you rely on `webfetch`. Existing
`network: "allow"` keeps working; prefer `networkAllowlist` for narrow shell
egress. See [docs/migration.md](docs/migration.md) for details.

### Options

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `network` | `"deny" \| "allow"` | `"deny"` | `deny` removes the network namespace (Linux) / denies all network operations (macOS). `allow` shares the host network. Prefer `networkAllowlist` for narrow egress; it keeps direct network denied. `webfetchAllowlist` is a separate application-level filter for the `webfetch` tool, not shell egress. |
| `networkAllowlist` | `string[]` | `[]` | DNS hostnames reachable through the host proxy. A non-empty list keeps direct network denied and routes the shell through the proxy. Entries are `host`, `*.host` or `host:port`; no port means 80 and 443; IP literals are rejected. See [Network allowlist](#network-allowlist). Trusted policy only. |
| `mode` | `"enforce" \| "permissive"` | `"enforce"` | `enforce` refuses shell commands when the sandbox is unavailable. `permissive` runs shell commands unsandboxed with a warning. Explicit opt-out only. |
| `writablePaths` | `string[]` | `[]` | Extra host paths read-write inside the sandbox. Must exist; canonicalised (symlinks resolved); `/`, the host home and its ancestors, credential directories and host system paths are rejected. A path cannot also be listed in `readablePaths`. |
| `readablePaths` | `string[]` | `[]` | Extra host paths read-only inside the sandbox. Root, host home and ancestors are rejected; explicit credential/system paths are allowed read-only as a trust decision. A more specific readable path overrides a broader writable mount; the workspace and any path also listed as writable are rejected. |
| `passEnv` | `string[]` | `[]` | Environment variables copied from the plugin process into the sandbox. Reserved keys (`HOME`, `PATH`, `TMPDIR`, `XDG_*`, …) cannot be overridden. |
| `shell` | `string` | `/bin/bash` (or `/bin/sh`) | Absolute shell used **inside** the sandbox. |
| `toolGuard` | `"enforce" \| "off"` | `"enforce"` | V2 in-process policy for file tools and `webfetch`. It reuses the same workspace, `writablePaths` and `readablePaths`, resolves symlinks and denies paths outside that policy. `off` disables the whole in-process layer; `webfetch: "deny"` and `webfetchAllowlist` then require `"enforce"` and are rejected. This is a policy layer, not an OS boundary; see [Tool guard](#tool-guard-v2). |
| `webfetch` | `"allow" \| "deny"` | `"deny"` | `deny` blocks every `webfetch` call (default, matching the network policy). Set `"allow"` explicitly, or list hosts in `webfetchAllowlist` (a non-empty list implies allow). Requires `toolGuard: "enforce"`. |
| `webfetchAllowlist` | `string[]` | `[]` | If non-empty, only these hostnames are allowed. `*.example.com` matches the apex and subdomains. The `webfetch` tool checks every redirect through the same hook on V2; `image_generate` checks only its initial image URL. Requires `toolGuard: "enforce"`. |
| `deniedPaths` | `string[]` | `[]` | Paths hidden from the sandbox. Existing files are masked (including files in system roots such as `/etc/hosts`), existing directories become empty tmpfs mounts (writes there are ephemeral), and the tool guard denies reads and writes, including missing paths resolved through the nearest existing ancestor and broken final symlink targets. Relative paths resolve against the workspace. On Linux a missing or broken target cannot be masked until it exists; the tool guard still denies it. Trusted policy only. |
| `escalation` | `"off" \| "network" \| "host"` | `"network"` | Highest level `sandbox_escalate` may request (V2). Every call needs your approval. `host` must be set explicitly. `off` removes the tool. See [Escalation](#escalation-v2). Trusted policy only; plugin options can only lower it. |
| `readOnlyAgents` | `string[]` | `[]` | Agents (for example `plan`) whose shell commands see the workspace and `writablePaths` read-only (V2). Plugin options can add agents, never remove trusted ones. |
| `sandboxMcp` | `boolean` | `false` | Start enabled local MCP servers through `opencode-sandbox mcp` (V2). See [MCP servers](#mcp-servers). |
| `sandboxMcpExclude` | `string[]` | `[]` | MCP server names left unwrapped when `sandboxMcp` is on. Trusted policy only. |
| `unsandboxedCommands` | `string[]` | `[]` | Exact commands or `prefix *` patterns that run outside the sandbox. A `prefix *` pattern authorizes **all arguments** of that command, and the command runs with the host environment and cwd; keep entries exact where possible. The matcher rejects `;`, `&`, `\|`, backtick, `$`, `(`, `)`, `<`, `>`, and newlines, so an entry cannot authorize a chained command. Logged in `OSB_TRACE` by pattern index. Trusted policy only. |

Plugin options (the `options` object on the plugin entry) are still accepted
for **tightening only**: `network: "deny"`, `mode: "enforce"`,
`toolGuard: "enforce"`, `webfetch: "deny"`, `webfetchAllowlist`, a lower
`escalation`, extra `readOnlyAgents` or `sandboxMcp: true`. Everything else is
ignored with a warning. Put security policy in the trusted file.

Paths are canonicalised when the layout is built. Missing paths are an error,
not a silent skip: a sandbox with a mistyped mount would otherwise look
protected while the path is invisible. Writable host system paths are rejected;
projects under `/opt`, `/usr/local`, `/System`, `/Library`, `/nix/store`, `/run`
or a protected `/var` subtree must be moved (read-only access can be granted
with `readablePaths`). `/tmp`, `/var/tmp`, `/private/var/tmp`, `/var/folders`,
`/private/var/folders` and `/var/www` are the explicit writable exceptions.
`/var/www` is a convenience exception: do not mount it writable if a host web
server executes files from that tree.

Mounts are applied from the broadest to the narrowest path. A more specific
mount wins: the workspace and `writablePaths` are read-write, `readablePaths`
are read-only, including when they are a subdirectory of the workspace. A
readable path that is only an ancestor of the workspace does not make the
workspace read-only. The same path cannot be both writable and readable, and
the workspace cannot be listed as readable; such a configuration is rejected
at setup.

## Network allowlist

`network` stays `"deny"` by default. If a project needs package registries or
an internal API, the trusted policy can name exact DNS hosts instead of
opening the whole network:

```json
{
  "networkAllowlist": ["registry.npmjs.org", "*.github.com", "localhost:8080"]
}
```

A non-empty list keeps direct egress denied. The host OpenCode process runs a
small HTTP/CONNECT + SOCKS5 proxy (Node built-ins, no dependencies) and the
sandbox may reach only that proxy:

- **Linux**: the proxy listens on a `0600` Unix socket mounted into the network
  namespace. A tiny bridge inside the sandbox listens on loopback and sets
  `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` for the command, clearing
  `NO_PROXY` so direct egress cannot bypass the proxy. It reuses the OpenCode
  runtime; a compiled OpenCode binary is invoked with `BUN_BE_BUN=1`.
- **macOS**: the proxy listens on loopback and Seatbelt allows only that
  outbound connection.

Rule syntax:

- `host` matches exactly; `*.host` matches the apex and every subdomain.
- no port means **80 and 443**; `host:port` matches only that port.
- IP literals, wildcard-only entries and URLs are rejected. Use `localhost`
  for loopback. A malformed list fails closed at setup.

This is a DNS host policy, not a TLS-intercepting proxy: HTTPS is authorized
from the CONNECT host and port, and the certificate is still the real
server's. It does not inspect paths, methods or payloads, and it does not
defend against DNS rebinding or a hostname that resolves to an internal
address. Treat it as an egress **scope** limit, not a data-loss-prevention
boundary. Programs that ignore proxy environment variables fail closed
because direct network is denied; use `network: "allow"` from the trusted
policy only when a tool cannot be made proxy-aware.

## Escalation (V2)

A command that genuinely needs the network (`npm install`, `git fetch`) fails
in the sandbox. Instead of editing the policy or disabling the plugin, the
agent can call `sandbox_escalate`:

```json
{ "command": "npm install", "level": "network", "reason": "fetch dependencies",
  "hosts": ["registry.npmjs.org"] }
```

- OpenCode shows a normal permission prompt with the **full command**, the
  level, the agent's reason and the working directory. Nothing is saved:
  every call asks again. A project `opencode.json` rule or a saved approval
  cannot auto-approve it (the plugin turns `allow` into `ask`); `deny` rules
  still deny.
- An approval creates a **one-shot grant** for that exact command and
  working directory. It exists only while the `sandbox_escalate` call runs
  (a slow answer to a shell permission prompt does not expire it) and is
  applied to at most one shell start. The command then runs through
  OpenCode's own shell tool (normal output, history and timeouts), and the
  result starts with one line naming the level used, but only when the grant
  was actually applied. Otherwise it says `escalation not applied … the
  command ran sandboxed` (another plugin rewrote the command), or that the
  grant went to one of several identical shell starts.
- `network`: direct network, filesystem rules unchanged (a read-only agent
  stays read-only). With `hosts`, the command instead gets a one-shot proxy
  that allows exactly those hosts (same syntax as `networkAllowlist`, IP
  literals rejected), closed when the call returns. Without `hosts`, a
  network escalation is direct network even when `networkAllowlist` is set.
- `host`: the command runs **unsandboxed** on the host. Only offered when the
  trusted policy sets `"escalation": "host"`.
- Nobody to ask: a non-interactive `opencode run` rejects the prompt at once;
  any other client gets 120 s before the call fails. `opencode run --auto`
  approves every non-denied prompt, including this one.
- Every request and decision (`approved`, `denied`, `unavailable`) is in the
  [audit log](#audit-log), without the command text.

Set `"escalation": "off"` in the trusted policy to remove the tool. V1 has no
escalation.

## Read-only agents (V2)

```json
{ "readOnlyAgents": ["plan"] }
```

Shell commands from these agents run with the workspace and `writablePaths`
mounted read-only (the sandbox temp dir stays writable), so a planning agent cannot edit
files through the shell. Agent shell calls are tracked by call ID from the
tool's `execute.before` until `execute.after`. A shell start that matches a
call exactly takes that call's agent. Without an exact match (another plugin
rewrote the command, or the terminal shell), the shell is read-only whenever
any read-only agent's call is in flight, and writable otherwise; it is traced,
never guessed. If the tool hooks cannot be registered, every shell command is
read-only (`readOnlyAgents=fail-closed` in the ready line and `/sandbox`). A
project config can add agents, not remove them.

## Failure hints and `/sandbox` (V2)

The shell tool description says, in one sentence, that commands are
sandboxed and what to do on a sandbox failure. When a sandboxed command fails
on a recognised signature (DNS or unreachable network while network is off,
an allowlist proxy refusal, `EROFS`, a Seatbelt `Operation not permitted`, a
wrapper/bwrap refusal), one `[opencode-sandbox]` line is appended to the
result with the smallest next step: escalate (naming the host when it can),
or ask you to change the trusted policy. With `network: "allow"` a DNS failure
is reported as *not* a sandbox denial. The original output is never changed;
escalated and unsandboxed runs get no hint.

`/sandbox` posts the live state to the session: engine, mode, network,
escalation level, tool guard, protected/uncovered path counts, read-only
agents, MCP wrapping, the active policy file and the last audit events.

## What is sandboxed

- **All shell-service commands on V2**: the agent's `shell` tool and the
  terminal/TUI shell both go through `Shell.create`, which is where the hook
  is installed.
- **V1**: the agent's `bash` tool (`shell` on newer V1 builds). The terminal
  shell bypasses the V1 tool hook; that is a V1 API limitation.
- **Filesystem (Linux)**: only the system runtime (`/usr`, `/bin`, `/sbin`,
  `/lib*`, `/etc`, `/usr/local`, `/opt`, `/nix/store`), the runtime mounts
  (`/proc`, `/dev`, a private `/tmp` and `/run`), a synthetic `/home/sandbox`
  and the explicitly allowed paths are visible. The workspace is read-write;
  everything else is read-only or invisible; the host home is not mounted.
- **Filesystem (macOS)**: Seatbelt allowlist for the system runtime, the
  workspace, the synthetic home and explicit paths. Contents of the host home
  are denied (metadata is still readable); writes are limited to the workspace,
  synthetic home (including its `tmp`) and explicit writable paths; host temp
  dirs are not visible. `TMPDIR` points at the synthetic home temp.
- **Environment**: cleared and rebuilt from `PATH`, `TERM`, locale, `TZ`, a
  synthetic `HOME` plus `passEnv`. On Linux bwrap itself is started with
  `env -i` (its PID-namespace reaper, `/proc/1` inside the sandbox, would
  otherwise keep OpenCode's environment) and the command gets `--clearenv`;
  `env -i` on macOS.
- **Process**: `--unshare-all`, `--cap-drop ALL`, `--die-with-parent`,
  `--new-session` (Linux); Seatbelt confinement is inherited by every child
  (macOS).
- **Network**: denied by default. A trusted `networkAllowlist` keeps direct
  egress denied and allows only the named hosts through the host proxy
  (see [Network allowlist](#network-allowlist)).
- **Workspace config**: `.opencode`, `opencode.json`, `opencode.jsonc`,
  `.claude`, `.agents`, `.git/config`, `.git/config.worktree`, `.git/hooks`,
  `.git/info/attributes`, `.git/modules`, `.git/worktrees`, `.gitmodules`, `.gitattributes`,
  `.envrc`, the Git hook managers (`.husky`, `lefthook*.yml`,
  `.pre-commit-config.yaml`) and editor/MCP config (`.vscode`, `.idea`,
  `.cursor`, `.mcp.json`) are readable but not writable inside the sandbox.
- **Git configuration targets**: the trusted host Git configuration (system,
  global, repository and worktree files, following `include`/`includeIf`) is
  read at startup. A workspace `core.hooksPath` (for example Husky's
  `.husky/_`), included config files inside the workspace, and workspace
  scripts named by command keys (`core.fsmonitor`, `filter.*.clean`,
  `diff.*.textconv`, `submodule.*.update`, …) and an `init.templateDir`
  are protected the same way, as are the workspace targets of symlinked hooks
  (including hooks in a hooks directory outside the workspace). A
  `core.hooksPath` equal to the workspace root is refused. Git aliases
  are not followed: they run only when you type them, like any workspace
  script. Bare tokens such as `tools/x.sh` count only when the file exists;
  explicit `./`, `../`, `/` or `~/` paths always count; `node_modules` is
  never protected.
- **Missing protected paths (Linux)**: bubblewrap can only bind an existing
  path, so before the sandbox profile is built the plugin creates inert
  placeholders, which are then bound read-only:
  - empty directories (invisible to Git): `.opencode`, `.claude`, `.agents`,
    `.vscode`, `.cursor`, `.husky`, a missing `core.hooksPath` or
    `init.templateDir` directory, and
    `.git/hooks`/`modules`/`worktrees` under a real `.git`;
  - empty Git-internal files (`.git/info/attributes`, `config.worktree`);
  - `opencode.json`/`opencode.jsonc` containing `{}` (OpenCode treats it as
    empty config), `{}` for lefthook's optional `lefthook-local.*` when a
    lefthook config exists, and an empty file for a missing workspace file
    named by the Git configuration when its directory exists. These are listed in a marked block of the repository's
    `.git/info/exclude`, so Git does not see them.

  The placeholders stay while any OpenCode process uses the workspace, and
  after a crash (they keep protecting). On the last clean shutdown, when no
  sandbox for the workspace is still running, unchanged placeholders and the
  exclude block are removed; a placeholder you edited is kept. Nothing is
  renamed, deleted or followed through a symlink. You can edit a placeholder
  from the host (your editor) at any time; while OpenCode runs it is hidden
  from Git by the exclude block, so commit it after OpenCode exits. Paths that
  stay uncovered when missing are listed below; the startup line reports them
  as `uncovered=N`. Existing
  linked-worktree `config.worktree` files are covered too. The tool guard also
  denies writes to paths that do not exist yet. Every symlink inside a
  repository-controlled protected tree (`.opencode`, `.claude`, `.agents`) is
  rejected at setup; a real `node_modules` directory is skipped, but a symlink
  named `node_modules` is rejected. A protected path with a symlinked parent is
  rejected. A bounded workspace scan protects every existing nested `.git`
  entry: submodule pointer files, absorbed worktrees and nested repositories.
  A `.git` file pointer may target the main repository's `.git/modules` or
  `.git/worktrees` outside the workspace (outside the sandbox and not inside a
  writable mount); a pointer to another in-workspace path outside those trees,
  a pointer whose raw path traverses a mutable workspace child, or one into a
  configured writable mount, is rejected. Symlinks inside a nested `.git` are
  rejected. The root `.git` stays
  writable for Git; the file tools refuse writes to any nested `.git`. On
  Linux, every ancestor directory of a protected path is pinned as a mountpoint
  so it cannot be renamed around the read-only bind; macOS emits entry-deny
  rules for the same ancestors. `.gitmodules` itself is protected. A submodule not checked out at setup
  (missing `.git` pointer) is a Linux shell missing-path residual. Sibling
  submodules outside a subdirectory workspace are trusted-repository input and
  are not writable by the sandbox. `.git/hooks`, `.git/modules` and
  `.git/worktrees` are protected as roots but not recursively scanned: they are
  host-owned; a hook symlink's workspace target is protected (see above). On
  macOS, Seatbelt denies the directory entry, existing and missing paths
  (case-insensitively, so `OPENCODE.JSON` is denied too), and denies
  `file-link` to protected/denied paths; pre-existing hardlink aliases remain
  (see below). Nested `.gitattributes`
  files are not individually protected. Git submodule/worktree metadata is
  read-only, so run submodule and worktree updates outside the sandbox. A nested `.git`
  created after setup is denied to the file tools but remains a shell
  missing-path residual.
- **Denied paths**: files listed in `deniedPaths` are masked (empty on Linux,
  denied on macOS), directories become empty, and the tool guard denies reads
  and writes. Use it for `.env`, `secrets/` or other workspace credentials.
- **Unsandboxed commands**: only exact `unsandboxedCommands` patterns from the
  trusted file run on the host shell. Any command containing `;`, `&`, `|`, a
  backtick, `$`, `(`, `)`, `<`, `>` or a newline is refused by the matcher, and
  a `prefix *` entry authorizes all arguments of that command.
- **File tools and `webfetch` on V2 (in-process policy)**: `read`, `write`,
  `edit`, `patch`, `glob` and `grep` are checked against the same workspace
  policy, and `webfetch` follows `webfetch`/`webfetchAllowlist`. This is a
  policy guard, not an OS boundary; see [Tool guard](#tool-guard-v2).

## Tool guard (V2)

The shell sandbox cannot see OpenCode's file tools or `webfetch`; they run in
the server process. With `toolGuard: "enforce"` (default), the plugin installs
a V2 permission hook that applies the same workspace policy:

- reads and searches (`read`, `glob`, `grep`) may touch the workspace,
  `readablePaths`, `writablePaths` and the read-only system runtime. Host temp
  and OpenCode's retained tool-output directory are **not** readable by default;
  add a directory to `readablePaths` if you need generated images or truncated
  output outside the workspace;
- writes (`write`, `edit`, `patch`, and V1 `apply_patch`) may touch only the
  workspace and `writablePaths`;
- `webfetch` is allow, deny, or hostname-allowlisted; the `webfetch` tool
  checks every redirect through the same hook, while `image_generate` checks
  only its initial image URL;
- symlinks are resolved component by component, including broken links, so a
  link inside the workspace cannot point the tool at `~/.ssh`;
- protected workspace config (`opencode.json`, `.opencode`, `.git/hooks`, …)
  and `deniedPaths` are refused for writes even when the path does not exist;
- a denied path fails with a readable message naming the path and the option
  that widens the policy; protected/denied paths say why they cannot be
  widened;
- destructive tools that use the `edit` permission follow the same write
  policy; OpenCode's `worktree_remove` operates outside the workspace under the
  OpenCode data directory, so it is denied while the guard is enforced.

This is a **policy** layer, not an OS boundary. It protects against a
prompt-injected agent; it cannot contain a compromised OpenCode process or a
malicious plugin running in the same process. MCP, LSP, `websearch`, image
generation and non-shell subprocesses remain outside. On V1 the guard is
best-effort: `tool.execute.before` checks file arguments (including
`apply_patch`) and the initial `webfetch` URL, but V1 has no redirect hook.

`webfetch` defaults to `"deny"`, matching the shell network default. Set
`"allow"` explicitly, or use a non-empty `webfetchAllowlist` to allow only
named hosts. A repository config can tighten these values but cannot widen
them.

Set `toolGuard: "off"` in the trusted policy to keep the 0.1 behavior (shell
sandbox only). A repository config cannot turn the guard off. If a supported
OpenCode build does not expose the permission hook, the plugin keeps the shell
sandbox and blocks the guarded tools through the tool hook instead of silently
dropping the guard. If neither hook is available, the shell sandbox stays
active and the plugin logs that file tools remain unguarded. A malformed
security option is logged and falls back to `toolGuard: "enforce"`/
`webfetch: "deny"`; it never removes the shell sandbox. `mode: "permissive"`
skips the guard only when the shell sandbox itself cannot be installed.

## What is **not** sandboxed

- MCP servers, LSP servers, formatters, `websearch`, the image-generation
  provider call, subagents' non-shell/non-file tools and any process that does
  not go through the shell service. A **local stdio MCP server** can be
  wrapped explicitly with `opencode-sandbox mcp -- <command>` so it runs
  through the same OS sandbox and trusted policy (see [MCP servers](#mcp-servers)).
  Local image inputs and image URLs go through the same `read`/`webfetch`
  checks, but `image_generate` redirects are not re-checked per hop. Shell
  commands run by a subagent still go through the same shell service and are
  sandboxed. File tools are policy-guarded on V2, not OS-sandboxed; OpenCode's
  own permission system remains an additional control.
- The kernel: this is isolation, not virtualization.
- The workspace contents: a malicious `package.json` script is sandboxed when
  it runs through the shell, but the files themselves are trusted input.
- `network: "allow"`, `writablePaths`, `readablePaths`, `passEnv` and
  `unsandboxedCommands` widen the boundary by explicit user decision in the
  trusted policy. A repository config cannot set them.
- An approved `sandbox_escalate` command: `network` lifts the network limit
  for that command, `host` runs it fully unsandboxed. Read the command before
  approving; the approval is the boundary.
- V1 `webfetch` redirects: the V1 adapter checks the initial URL only.
- OpenCode management tools that do not assert a permission, such as
  `worktree_create` and `session_move`, remain outside the tool policy.
- OpenCode's project instruction/config loader (`AGENTS.md`,
  `.opencode/opencode.json`, project plugins) runs in the host process outside
  the tool guard. The read tool's `AGENTS.md` discovery is checked, but
  bootstrap and reload reads are not. The sandbox protects those files from
  writes by a sandboxed command, but a repository that already ships a
  malicious project plugin or config is trusted code before the plugin loads;
  use a whole-process sandbox for that threat.
- **Plugin removal**: an OpenCode project config can remove a plugin
  (`"plugins": []` or `"-@hamzaabili/opencode-sandbox"`) before it runs. No
  plugin can make itself non-removable today
  ([opencode#57687](https://github.com/anomalyco/opencode/issues/57687)).
  Managed hosts can pin the plugin in `/etc/opencode/opencode.json`; for
  hostile repositories use a whole-process sandbox.
- Windows native (PowerShell). Use WSL2; the plugin fails closed on `win32`.
- **Browsers and Playwright on macOS are not supported.** The profile grants
  only a narrow IPC baseline — same-sandbox `process-info`, IOSurface IOKit,
  POSIX shared memory and a fixed Mach lookup list — and denies `mach-register`
  plus the broader Mach and IOKit services a Chromium or Firefox process needs,
  so browser checks are expected to fail rather than start (CI does not run a
  browser). There is no browser-specific switch. Run browser tests outside
  OpenCode, or accept the wider boundary of `mode: "permissive"` or a trusted
  `unsandboxedCommands` entry (exact command or `prefix *`, which authorizes
  every argument). See [Recipes](docs/recipes.md#browser-tests-on-macos).
- When OpenCode is opened in a **subdirectory** of a repository, sibling
  submodules outside that subdirectory are repository content the sandbox cannot
  write; they are not individually protected and remain trusted-repository
  input. Open the repository root if you need them covered.
- A submodule `.git` pointer that does not exist at setup is a missing protected
  path on Linux (the tool guard still denies it). Create the pointer before
  relying on shell protection.
- A workspace with more than 50,000 entries (excluding `node_modules`) fails
  closed rather than skipping nested `.git` protection.
- An allowed `.git/modules` or `.git/worktrees` pointer target outside the
  workspace that does not exist at setup is not created; the tool guard denies
  writes to it.
- A host hook script that runs other workspace files (a `pre-commit` hook that
  calls `make lint`, a Husky hook that runs `npm test`) trusts those files.
  The hook and the hook-manager config are protected; the workspace code the
  hook chooses to run is project content, like any script you run yourself.
- A workspace without `.git` can be turned into a repository by a sandboxed
  `git init`; its new `.git/config` and `.git/hooks` are not protected. Run
  `git init` on the host before starting OpenCode if you will commit there.
- A nested repository with its own checked-out submodules/worktrees is not
  supported: pointers are allowed only under the opened repository's root
  `.git/modules`/`.git/worktrees`. Open the nested repository at its root.
- `.git/commondir` cannot be protected ahead of time on Linux (any such file
  changes Git's behavior, so no placeholder exists). Git never creates it in
  a main `.git` directory; one created by a sandboxed command, which would
  point host Git at a config and hooks directory the sandbox wrote, is removed
  when that command ends (normally or by SIGTERM/SIGINT/SIGHUP), before the
  next command starts, and on shutdown; a new start refuses a repository that
  has one. A host `git` run while that command is still running, or after a
  SIGKILL and before the next command or shutdown, is exposed. macOS denies
  it outright. In a repository the Linux wrapper therefore keeps bubblewrap
  in the foreground: stop it by signalling its process group (as OpenCode
  does); a signal to the wrapper PID alone waits for the command to finish.
- Git-config command targets under `node_modules` (a `core.fsmonitor` or
  filter pointing at `node_modules/.bin/...`) are not protected, so that
  dependency installs keep working.
- In-progress rebase/sequencer state (`.git/rebase-merge`, `.git/sequencer`)
  is writable: a sandboxed command can add `exec` lines that run if you then
  continue the rebase on the host. Inspect `git rebase --edit-todo` first.
- On Linux, these protected paths are not created when missing, because
  their loaders ask for approval or their placeholder would change behavior:
  `.envrc` (direnv requires `direnv allow`), `.mcp.json` (Claude Code asks
  before starting project servers), `.idea`, `.gitattributes`, `.gitmodules`,
  the main `lefthook*.yml` and `.pre-commit-config.yaml` (read only by a hook
  that is already installed and therefore had its config), and a Git-config
  target whose directory does not exist. A sandboxed command can create them;
  the tool guard denies the file tools.
- macOS Seatbelt rules are **path-based**. The profile denies `file-link` to
  protected/denied paths and denies the `.git` and protected directory entries
  against rename, but pre-existing hardlink aliases and nested `.gitattributes`
  are out of scope. Use a whole-process sandbox for a hostile repository on
  macOS.
- The protected/denied sets are path-based on both platforms: pre-existing
  hardlinks or aliases outside the named paths are not detected. Symlinks
  inside a real `node_modules` directory are skipped as a package-manager
  exception. On Linux the
  protected files are separate mounts, so creating a new hardlink across them
  fails (`EXDEV`); existing aliases remain a limitation.

## Why this one

| | [isanchez31/opencode-sandbox](https://github.com/isanchez31/opencode-sandbox-plugin) | this plugin |
| --- | --- | --- |
| OpenCode V2 | ✅ via SRT (>=2.2.6) | ✅ native `ctx.shell.hook` |
| OpenCode V1 | ✅ | ✅ legacy adapter |
| Runtime dependencies | `@anthropic-ai/sandbox-runtime` | **zero** |
| Linux engine | bwrap via SRT | bwrap directly |
| macOS engine | Seatbelt via SRT | Seatbelt profile generated natively |
| V2 permissions/history | original command preserved | original command preserved |
| Network | deny-by-default proxy allowlist, optional TLS termination | deny/allow + optional DNS host proxy allowlist (no TLS interception) |
| Policy trust | project config can weaken it | trusted files outside the workspace; project config only tightens |
| File tools | not sandboxed | V2 in-process policy guard |
| Workspace config | `.git/hooks`/`.git/config` and a fixed dotfile list read-only | `.opencode`, `opencode.json`, `.claude`, `.agents`, Git hooks/config, `core.hooksPath` targets (Husky), lefthook/pre-commit, editor/MCP config, `.envrc`; Git `include`/command-key targets; Linux placeholders for missing OpenCode/agent/hook paths (approval-gated loaders documented as uncovered) |
| Secret paths | deny-read list | masked `deniedPaths` + tool-guard denial |
| Defaults | `permissive` mode | fail-closed `enforce`, network denied, env cleared |
| Escape hatch | edit the config | `sandbox_escalate`: one command, approved by you, one-shot (network, named hosts, or host if allowed) |

The project deliberately stays small: the shell is OS-sandboxed, file tools and
`webfetch` get a boundary policy in the server process, shell egress can be
narrowed to named hosts through a small non-intercepting proxy, and there is no
management UI, TLS-terminating proxy, credential vault or container runtime.

## OpenCode sandbox without Docker

A container sandbox runs a second userland: build or pull an image, keep a
daemon running, and decide what to mount into it. This plugin uses the boundary
the host already has:

| | Docker or VM sandbox | this plugin |
| --- | --- | --- |
| Isolation | container namespaces and cgroups (a VM on macOS) | bwrap namespaces or Seatbelt policy (same kernel) |
| Setup | image pull, daemon, container start | one generated wrapper at OpenCode startup |
| Project files | bind mount or copy | the real workspace, writable in place |
| Secrets | injected or mounted into the container | ambient environment cleared |
| Network | container network policy | denied by default |

Use a VM for full process isolation, a container for a separate userland, or
this plugin when the shell commands of your existing OpenCode session should
stay confined without changing how OpenCode starts. The two compose: this shell
boundary can run inside a whole-process sandbox. To run this plugin *inside* a
hardened Docker container, the container needs nested namespaces, a small
seccomp allowlist and `systempaths=unconfined`; see
[Recipes](docs/recipes.md#inside-a-hardened-docker-container) for the verified
setup and its trade-offs.

## Whole-process sandboxes (nono, OpenShell)

Tools such as [nono](https://nono.sh/docs/cli/clients/opencode) and
[OpenShell](https://docs.nvidia.com/openshell/) run the whole agent inside the
boundary and therefore cover more than this plugin: file tools, MCP, LSP,
`webfetch` and the rest of the process. The tradeoff is the launch model.

As of November 2026, nono's V2 docs call for `--standalone` when you need full
containment: OpenCode normally connects its client to a background daemon that
owns tool execution, plugins and model requests. Sandboxing only the client
leaves that daemon outside the boundary. Launching a fresh daemon inside the
same sandbox meets the containment goal. nono's profile has also used
`OPENCODE_DISABLE_PROJECT_CONFIG=1` as a startup workaround; that behavior can
change as OpenCode fixes project discovery, so check the current profile.
OpenShell runs the agent in a container with a gateway, network proxy and
credential policy.

This plugin does not relaunch OpenCode: it stays a server plugin, so project
configuration and Desktop's local server keep working. Choose whole-process
containment when you need it; choose this plugin when you want OS-sandboxed
shell commands plus an in-process tool policy without changing how OpenCode is
launched. They are complementary, and the shell boundary here can be layered
under a whole-process sandbox.

## Verification

The integration suite runs real sandboxes; unit tests use fakes only for host
surfaces that are not the sandbox itself:

- Linux: workspace writes, host-path denial, host-home invisibility, environment
  scrubbing (including every `/proc/*/environ` visible inside), network denial, extra mount opt-in, readable/writable mount
  precedence, working-directory handling and wrapper escape refusal.
- macOS: the same suite locally on a Mac via `/usr/bin/sandbox-exec`
  (`SANDBOX_REQUIRE_SANDBOX_EXEC=1 SANDBOX_TEST_INTERNET=1 bun run ci`); not gated in hosted CI.
- Policy trust: a hostile `opencode.json` cannot widen the sandbox; a trusted
  file can; malformed/unsafe policy files are ignored in favour of defaults.
- Workspace hardening: `.opencode`, `opencode.json`, Git hooks/config and
  `.envrc` are read-only; `deniedPaths` are hidden; normal writes still work.
- Network allowlist: a real HTTP server through the host proxy, allowed and
  denied hosts, HTTP forward, CONNECT, SOCKS5, Unix-socket and TCP endpoints,
  IP-literal rejection and a real bwrap run that proves direct egress stays
  denied.
- MCP wrapper: a stdio server runs inside the real sandbox with protocol-clean
  stdout and the trusted proxy environment injected.
- Live smoke: an ephemeral `opencode serve` runs a real shell command through the
  V2 hook, asserts the tool guard is registered and history kept the original
  command, verifies a host-home secret and the server password stay outside
  the sandbox (also through `/proc/1/environ`), and checks protected/denied
  paths with a hostile project config.
- Live 0.6 check (`scripts/live.ts`, part of `bun run smoke`): a scripted local
  mock model drives a real `opencode serve`: the failure hint, an escalation
  approved through the API that reaches a host service exactly once, a
  rejection, the `plan` agent's read-only workspace, `/sandbox`, a wrapped MCP
  server and a non-interactive `opencode run`.
- Unit tests: profile construction, path validation (root/home/symlink
  escapes), option parsing, policy precedence (user, project, system cap),
  unsandboxed patterns, tool policy (symlink escapes, mount policy, webfetch
  allowlist), audit redaction/rotation, presets, CLI commands, fail-closed
  paths, V1 adapter, deterministic property checks and idempotence.

```bash
bun install
bun run ci      # biome + tsc + tests (real sandbox integration included)
bun run smoke   # live OpenCode 2.x shell, boundary and 0.6 feature checks (OPENCODE_BIN to override)
bun run doctor  # non-destructive policy/bwrap/Seatbelt/WSL diagnostics
bun run compat  # ci + smoke; the daily upstream-watch runs this before moving the tested-on anchor
```

CI makes a working bwrap sandbox a hard requirement (`SANDBOX_REQUIRE_BWRAP=1`),
so the Linux integration tests cannot silently skip. The tagged release is
gated on the same Ubuntu job before npm publish. The macOS Seatbelt suite is
not gated in hosted CI; run it locally on a Mac with
`SANDBOX_REQUIRE_SANDBOX_EXEC=1 SANDBOX_TEST_INTERNET=1` before a macOS-sensitive release.

## Diagnostics

The package ships a non-destructive doctor. It creates and removes a temporary
runtime directory for the probe (and may create the user cache directory if it
is absent), but does not modify the workspace or policy. It prints the
platform/WSL state, the trusted policy files and their `active`/`invalid`/
`absent` status, the effective policy, mount counts, the trusted binary and a
**real generated-wrapper probe** with the configured shell. It never starts a
model or a server:

```bash
bunx --bun @hamzaabili/opencode-sandbox doctor
bunx --bun @hamzaabili/opencode-sandbox doctor --json
bunx --bun @hamzaabili/opencode-sandbox doctor --workspace /path/to/project
```

Exit codes: `0` ready, `1` policy/layout/probe problem, `2` usage error. The
doctor needs Bun (OpenCode's own runtime); it does not start a model or a
server. It never prints environment values; `--json` includes local paths and
environment variable names but not `unsandboxedCommands` values. When the user
policy is absent, the human output points at
`bunx --bun @hamzaabili/opencode-sandbox init`.

Two more commands inspect the live policy without probing:

```bash
bunx --bun @hamzaabili/opencode-sandbox status            # active policy, layout, gaps
bunx --bun @hamzaabili/opencode-sandbox status --json
bunx --bun @hamzaabili/opencode-sandbox log --limit 50    # redacted audit events
bunx --bun @hamzaabili/opencode-sandbox log --json
```

`status` shows which policy file is active (`active`, `shadowed`, `ignored`,
`invalid`, `absent`), the effective network mode and allowlist, the mount
counts and protected paths that do not exist yet. `log` reads the audit file
described below; `--raw` prints the JSONL lines unchanged.

## Audit log

The plugin writes a best-effort, redacted JSONL audit log outside the
workspace:

- default `$XDG_STATE_HOME/opencode-sandbox/audit.jsonl`, falling back to
  `~/.local/state/opencode-sandbox/audit.jsonl`;
- mode `0600`, directory `0700`, rotated at about 2 MB to `audit.jsonl.1`;
- `OPENCODE_SANDBOX_AUDIT=0` disables it, `OPENCODE_SANDBOX_AUDIT_FILE`
  overrides the path.

Events cover sandbox readiness/unavailability, commands sandboxed or run
unsandboxed, tool-guard denials and missing protected paths. Redaction is
structural: event names, platform, policy counts, tool action names and
refusal kinds only. Command text, URLs, environment values, file contents and
credentials are never written. A failure to write the log never blocks or
changes a sandbox decision.

## MCP servers

Local stdio MCP servers run outside OpenCode's shell service. To put one
inside the same boundary, start it through the CLI wrapper:

```jsonc
{
  "mcp": {
    "filesystem": {
      "type": "local",
      "command": [
        "bunx", "--bun", "@hamzaabili/opencode-sandbox", "mcp", "--workspace", "/path/to/project", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

The wrapper resolves the trusted policy for `--workspace`, builds the same
bwrap/Seatbelt sandbox and proxy, and passes stdin/stdout through unchanged.
Diagnostics go to stderr only, so the MCP protocol stays clean. It fails
closed: if the sandbox cannot be built, the server is not started. Remote
(HTTP/SSE) MCP servers and LSP servers are still outside; use a whole-process
sandbox for those.

On V2 the trusted policy can do this for every server:

```json
{ "sandboxMcp": true, "sandboxMcpExclude": ["db"] }
```

Each enabled local server that is not excluded is started through this
package's CLI (`… mcp --workspace <project> -- <original command>`), from the
project directory; the server's configured `environment` is passed into the
sandbox by name. Remote servers are untouched and wrapping is idempotent. If
the CLI cannot be found, servers are left as configured and an error is
logged.

Wrapped servers get the policy's network, which is off by default. A server
that downloads itself at start (`npx -y some-server`, `uvx …`) then fails to
start: add its registry to `networkAllowlist`, install it beforehand, or list
it in `sandboxMcpExclude`.

## Enterprise and managed hosts

A root-owned system policy is the administrator baseline; project files and
the user file can only narrow it. `status --json` and `doctor --json` are
suitable for fleet checks, and the audit log records refusals without command
text. See [docs/enterprise.md](docs/enterprise.md) for a deployment pattern,
[Recipes](docs/recipes.md) for allowlists and MCP examples, and
[Migration](docs/migration.md) for the 0.5 behavior changes.

## Other OpenCode plugins by the same author

Same constraints: MIT, zero runtime dependencies, OpenCode V1 + V2.

- [opencode-agent-plugins](https://github.com/Hamza-Abili/opencode-agent-plugins) — Agent Plugins 1.0 client: portable skills and MCP servers from standard directories and npm, trusted before enabled.
- [opencode-telegram-notify](https://github.com/Hamza-Abili/opencode-telegram-notify) — Telegram notifications for permissions, questions and idle sessions, with tap-only inline buttons.
- [opencode-claude-hooks](https://github.com/Hamza-Abili/opencode-claude-hooks) — run existing Claude Code hooks natively in OpenCode, with trust, timeouts and a compatibility doctor.
- [opencode-integrity](https://github.com/Hamza-Abili/opencode-integrity) — lock plugins, MCP tool definitions and skills; detect drift, tool poisoning and rug pulls.

## Support

- Bugs: [open an issue](https://github.com/Hamza-Abili/opencode-sandbox/issues/new/choose)
  with the matching template and redact secrets or private paths.
- Setup and design questions: use
  [Discussions](https://github.com/Hamza-Abili/opencode-sandbox/discussions).
- Security: [private advisory](https://github.com/Hamza-Abili/opencode-sandbox/security/advisories/new),
  never a public issue.
- Contributing: read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR.
- If this saves you time, a [star](https://github.com/Hamza-Abili/opencode-sandbox/stargazers)
  helps other OpenCode users find it.

## Development

```
src/
  app.ts        V2 shell hook, fail-closed paths
  legacy.ts     V1 adapter (documented caveat)
  policy.ts     trusted policy files (user/project/system), precedence
  audit.ts      redacted JSONL audit log
  network.ts    host allowlist proxy and Linux proxy bridge
  presets.ts    toolchain presets for `init`
  protected.ts  OpenCode/Git workspace paths that must stay read-only
  escape.ts     trusted unsandboxed command patterns
  mounts.ts     deterministic broad-to-narrow mount plan
  paths.ts      workspace/home/mount/denied validation
  quote.ts      POSIX shell quoting
  trace.ts      optional JSONL debug trace
  types.ts      options, layout and profile types
  profile.ts    Linux bwrap profile
  darwin.ts     macOS Seatbelt profile
  wrapper.ts    generated wrapper + runtime directory
  binary.ts     trusted absolute binary resolution
  probe.ts      real sandbox probe
  wsl.ts        WSL2 detection
  options.ts    secure defaults
  index.ts      dual V1/V2 entrypoint
```

`scripts/` contains the CLI:

```
scripts/
  cli.ts        command router (doctor, init, status, log, mcp)
  doctor.ts     non-destructive diagnostics
  init.ts       trusted-policy generator (wizard, flags, presets)
  ops.ts        status and audit-log commands
  mcp.ts        run a stdio MCP server inside the sandbox
  smoke.ts      live OpenCode smoke test
```

MIT licensed.
