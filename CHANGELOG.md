# Changelog

## 0.6.0 — approved escalation, read-only agents, failure hints, `/sandbox`

- **`sandbox_escalate` (V2).** After a sandbox failure the agent can ask to
  re-run one command with `level: "network"` (filesystem rules unchanged;
  optional `hosts` for a one-shot proxy that allows exactly those hosts) or
  `level: "host"` (unsandboxed). Each call shows the full command, level and
  reason in OpenCode's permission prompt; nothing is saved, project rules
  cannot auto-approve it, and the approval is a one-shot grant on the exact
  command and working directory that lives only while the escalate call runs.
  The command runs through OpenCode's own shell tool, and the result says
  whether the escalation was actually applied. New trusted option `escalation` (`off`/`network`/`host`,
  default `network`; plugin options can only lower it). Requests and
  decisions (`approved`/`denied`/`unavailable`) are audited without command
  text. A non-interactive run fails fast; other clients time out after 120 s.
- **Read-only agents (V2).** Trusted `readOnlyAgents` (for example `plan`):
  their shell commands see the workspace and `writablePaths` read-only, with
  the sandbox temp dir writable. Agents come from the shell tool call, tracked
  by call ID; an unmatched shell is read-only while a read-only call is in
  flight, and every shell is read-only if the tool hooks cannot register.
  Plugin options can only add agents.
- **Failure hints (V2).** The shell tool description notes the sandbox in one
  sentence. Sandboxed failures with a known signature (DNS/unreachable with
  network off, allowlist proxy refusal, `EROFS`, Seatbelt `EPERM`, wrapper or
  bwrap refusal) get one `[opencode-sandbox]` line with the next step; a DNS
  failure with network allowed is reported as not a sandbox denial. Output is
  never rewritten; escalated and unsandboxed runs get no hint.
- **`/sandbox` (V2)** posts the live state (engine, mode, network, escalation,
  tool guard, protected/uncovered counts, read-only agents, MCP wrapping,
  policy file, last audit events) to the session.
- **Opt-in MCP wrapping (V2).** Trusted `sandboxMcp: true` starts every
  enabled local MCP server through `opencode-sandbox mcp` (idempotent; remote
  servers untouched; `sandboxMcpExclude` by name). `opencode-sandbox mcp`
  gained `--env NAME` so a server's configured environment reaches it.
- `status` and `doctor` report the new options; V1 behaviour is unchanged
  (no escalation, read-only agents, hints, `/sandbox` or MCP wrapping).
- `bun run smoke` now also runs `scripts/live.ts`: a scripted local mock
  model drives a real `opencode serve` through the 0.6 features, including an
  escalation approved through the HTTP API.
- Note: on OpenCode 2.6.x `context.tool.call` returns an Effect, not a
  Promise; the plugin runs it with the `effect` module OpenCode provides to
  plugins (no new dependency).

## 0.5.3 — security: host environment readable through /proc/1 (Linux)

- **Security: OpenCode's environment was readable inside the Linux sandbox.**
  bubblewrap's PID-namespace reaper is PID 1 inside the sandbox and kept the
  environment bwrap was started with; `--clearenv` only cleared the command's
  own environment. A sandboxed command could therefore read OpenCode's full
  environment (provider API keys, `OPENCODE_SERVER_PASSWORD`, any other
  secret in the host process environment) from `/proc/1/environ`. The
  generated wrapper now starts bwrap through `/usr/bin/env -i`, so no process
  visible inside the sandbox carries the host environment. Affects every
  release up to 0.5.2 on Linux; macOS already started `sandbox-exec` with
  `env -i` and was not affected. Rotate secrets that were present in
  OpenCode's environment if untrusted code ran in the sandbox.
- Tests: a real-bwrap test scans every `/proc/*/environ` visible inside the
  sandbox for a host-only marker, and the live smoke checks that the server
  password is absent from `/proc/1/environ`.

## 0.5.2 — security: hook managers, Git config targets and missing paths

- **Security: Git hook managers and `core.hooksPath`.** A workspace
  `core.hooksPath` (Husky's `.husky/_`, `.githooks`, …) was writable inside
  the sandbox, so a sandboxed command could plant a hook that the host ran at
  the next `git commit`. The trusted host Git configuration (system, global,
  repository, worktree, following `include`/`includeIf`) is now read at
  startup: the hooks path, included config files inside the workspace, and
  workspace scripts named by command keys (`core.fsmonitor`, `filter.*`,
  `diff.*.textconv`, …) are protected, as are the workspace targets of
  symlinked hooks. Aliases are not followed, bare tokens count only when the
  file exists, and `node_modules` is never protected. A `core.hooksPath` equal to the workspace root
  is refused. `.husky`, `lefthook*.yml`, `.pre-commit-config.yaml`, `.vscode`,
  `.idea`, `.cursor` and `.mcp.json` join the protected set.
- **Security: missing protected paths on Linux.** bubblewrap cannot bind a
  missing path, so in a fresh repository a sandboxed command could create
  `.opencode/plugins/*.ts` or `opencode.json`. Before the profile is built,
  the plugin now creates inert placeholders that are bound read-only: empty
  directories (`.opencode`, `.claude`, `.agents`, `.vscode`, `.cursor`,
  `.husky`, missing hook/template directories, Git internals; invisible to
  Git), empty Git internal files, `{}` for `opencode.json(c)` and for
  `lefthook-local.*` where lefthook is used, and an empty file for missing
  Git-config targets whose directory exists, hidden from Git through a marked `.git/info/exclude`
  block. A shared per-workspace registry lets the last clean shutdown remove
  unchanged placeholders once no sandbox for the workspace runs; after a
  crash they stay and keep protecting. Approval-gated paths (`.envrc`,
  `.mcp.json`, …) stay uncovered when missing, as documented. The startup line
  reports `uncovered=N`; the noisy "protected paths do not exist yet" warning
  is gone. `doctor` stays non-destructive.
- **Security: `.git/commondir` redirect.** A sandboxed command could write a
  `.git/commondir` in any existing repository and point host Git at a config
  and hooks directory it controlled, so the next host `git status` ran its
  code. macOS now denies the path; on Linux one created by a command is removed
  when the command ends (also when it is stopped by SIGTERM/SIGINT/SIGHUP),
  before the next command and on shutdown; a new start refuses a main
  repository that has one, and the plugin's own Git discovery ignores it.
- **Robustness: planted FIFOs.** Host-side reads of workspace files that a
  sandboxed command can replace (`.git/info/exclude`, placeholders, Git config)
  open them non-blocking and check for a regular file, so a FIFO cannot hang
  dispose or the next start.
- **Network allowlist: dual-stack fallback.** The proxy now tries every
  resolved address of an allowed host (Happy Eyeballs) for plain HTTP and
  CONNECT/SOCKS, so `localhost` reaches an IPv4-only service when it
  resolves to `::1` first (seen on macOS).
- **Git configuration coverage.** Also follows `submodule.*.update`,
  `difftool`/`mergetool` paths, `trailer.*.command`, LFS custom transfers,
  `gpg.ssh.defaultKeyCommand`, `core.alternateRefsCommand`, `init.templateDir`,
  `GIT_CONFIG_COUNT` entries and packaged system config (Homebrew, Xcode), and
  protects workspace targets of symlinked hooks in an outside hooks directory.
- **macOS: case-insensitive protection.** Protected paths are also denied
  through a case-insensitive Seatbelt pattern, so `OPENCODE.JSON` cannot stand
  in for a missing `opencode.json` on a case-insensitive volume.
- **Behavior changes.** Agents can no longer write `.vscode`, `.idea`,
  `.cursor`, `.husky`, lefthook/pre-commit configs or `.mcp.json` (edit them
  yourself). On Linux the placeholders above appear in the workspace while
  OpenCode runs; a placeholder you edit is kept. A `core.hooksPath` equal to
  the workspace root is refused, as is a main repository containing
  `.git/commondir`. On Linux in a repository root, the wrapper now runs
  bubblewrap as a child instead of `exec` so it can check `.git/commondir`
  after the command; the exit status is passed through unchanged (128+n when
  stopped by a signal).

## 0.5.1 — first published 0.5 release (macOS test fix)

- **macOS test environment.** The `mcp` CLI integration tests no longer
  override `HOME` under the OS temp directory on macOS, where the runtime
  directory is intentionally rejected because Seatbelt allows writes there.
  No runtime code changed from 0.5.0; this fixes the macOS CI failure that
  blocked the 0.5.0 publish.

## 0.5.0 — shell egress allowlist, per-project policy, audit and MCP

- **Shell network allowlist.** `networkAllowlist` in the trusted policy keeps
  direct network denied and routes the shell through a small zero-dependency
  host proxy (HTTP forward, CONNECT and SOCKS5) allowing only the listed DNS
  host[:port] rules. Linux uses a `0600` Unix socket and an in-sandbox
  loopback bridge; macOS uses loopback with a Seatbelt rule limited to the
  proxy port. Wildcards match the apex and subdomains; no port means 80/443;
  IP literals and malformed entries are rejected fail-closed. The proxy does
  not intercept TLS and does not defend against DNS rebinding; docs state that
  scope honestly.
- **`webfetch` denied by default.** The tool-guard `webfetch` default changes
  from `"allow"` to `"deny"` to match the shell network default. A non-empty
  `webfetchAllowlist` implies allow unless `webfetch` is explicitly set. See
  `docs/migration.md`.
- **Per-project trusted policy.** Optional
  `<config dir>/sandbox/projects/<workspace-hash>.json`, written by
  `init --project`, replaces the user file for that workspace (not merged) and
  is still capped by the system policy. A malformed project file fails safe to
  defaults; `status`/`doctor` show active, shadowed, ignored, invalid or
  absent per scope.
- **Redacted audit log.** Best-effort JSONL at
  `$XDG_STATE_HOME/opencode-sandbox/audit.jsonl` (mode `0600`, rotated near
  2 MB, `OPENCODE_SANDBOX_AUDIT=0` disables, `OPENCODE_SANDBOX_AUDIT_FILE`
  overrides). Records lifecycle, sandboxed/unsandboxed execution, tool-guard
  denials and missing protected paths without command text, URLs or
  environment values.
- **CLI.** New `status` (effective policy, layout and gaps, `--json`), `log`
  (read the audit log; `--json`, `--raw`, `--limit`) and `mcp` (run a local
  stdio MCP server inside the sandbox with protocol-clean stdout and
  fail-closed startup). `doctor` now reports the active project policy,
  allowlist summary and protected-path gaps.
- **`init` improvements.** `--preset node|python|rust|go|auto` adds existing
  toolchain caches as writable mounts and public registry hosts to
  `networkAllowlist`; `--network-allow HOST[:PORT]` adds an egress host;
  `--project` writes the per-project policy. The wizard now asks whether to
  enable `webfetch` (denied by default).
- **Linux missing-path warnings.** Startup logs warn which protected paths do
  not exist yet (bwrap cannot bind missing paths read-only), and `status`
  lists them.
- **Docs.** README documents the allowlist, audit log, MCP wrapper, presets and
  the new commands; added `docs/enterprise.md`, `docs/recipes.md` and
  `docs/migration.md`; corrected the comparison table (isanchez31's plugin now
  supports V2 >=2.2.6 via SRT). SECURITY updated for the new surfaces.
- **Tests.** 298 tests, including proxy HTTP/CONNECT/SOCKS5/Unix/TCP tests,
  real-bwrap allowlist and MCP integration, policy/project-file tests, audit
  redaction/rotation, presets, CLI and deterministic property checks.

## 0.4.1 — browser limits on macOS

- **Documented macOS browser limits.** README and SECURITY now state that the
  profile grants only a narrow IPC baseline and denies the Mach/IOKit services
  Chromium or Firefox needs, so Playwright and agent-driven browser checks are
  not supported and are expected to fail; CI does not run a browser. There is
  no browser-specific switch: run the browser outside OpenCode, or accept the
  wider boundary of `mode: "permissive"` or a trusted `unsandboxedCommands`
  entry.
- Docs only, no code change.

## 0.4.0 — guided policy setup

- **Guided policy setup.** `opencode-sandbox init` generates the user trusted
  policy with a short TTY wizard or scriptable flags, validates every path with
  the runtime layout checks, writes atomically with mode `0600`, and refuses
  symlink targets, targets inside a writable mount, the system policy path, and
  overwrite without `--force`. It returns non-zero if the runtime would ignore
  the result. `--print` emits the JSON for review without writing. `doctor`
  points at it when no user policy exists.
- **Install UX.** The V2 install path is now
  `opencode plugin add @hamzaabili/opencode-sandbox`; the manual config remains
  as the per-project alternative. README adds a contents list and exact Ubuntu
  24.04+ AppArmor commands instead of pointing at generic guidance.
- **Diagnostics.** When `bwrap` exists but the probe fails under Ubuntu's
  AppArmor user-namespace restriction, `doctor` now says which profile to
  enable.
- **Supply chain.** npm releases publish with provenance. CI pins Bun 1.4.3,
  uses read-only token permissions, and installs the packed tarball in a clean
  project before publish.
- **Contributing.** Added `CONTRIBUTING.md`.

## 0.3.0 — trusted policy and workspace hardening

Security release. Versions up to and including 0.2.1 read security policy from
the merged OpenCode plugin options, which a repository's own `opencode.json`
can override. A cloned repository could therefore set `network: "allow"`,
`mode: "permissive"`, `toolGuard: "off"`, add `~/.ssh` as readable, or pass a
provider token. A sandboxed command could also write `.opencode/plugin/*.ts`,
`.git/hooks`, `opencode.json` or `.envrc`, which a host process executes later.

- **Trusted policy outside the workspace.** Widening options are read only from
  `$OPENCODE_CONFIG_DIR/opencode-sandbox.json` (default
  `~/.config/opencode/opencode-sandbox.json`) and the root-owned system file
  (`/etc/opencode/opencode-sandbox.json` on Linux,
  `/Library/Application Support/opencode/opencode-sandbox.json` on macOS).
  The system file caps the user file; plugin options can only tighten the
  result. Invalid, unknown-key, group/world-writable, foreign-owned, or
  workspace-local policy files are ignored with an error, never partially
  applied. A present-but-invalid **system** file also disables the user file,
  so an administrator typo cannot remove the cap.
- **Protected workspace config.** `.opencode`, `opencode.json`,
  `opencode.jsonc`, `.claude`, `.agents`, `.git/config`,
  `.git/config.worktree`, `.git/hooks`, `.git/info/attributes`, `.git/modules`, `.git/worktrees`,
  `.gitmodules`, `.gitattributes` and `.envrc` are read-only inside the
  sandbox and write-denied by the tool guard. Existing linked-worktree
  `config.worktree` files are covered. Any symlink inside a
  repository-controlled protected tree (`.opencode`, `.claude`, `.agents`) is
  rejected at setup; a real `node_modules` directory is skipped, but a symlink
  named `node_modules` is rejected, and a protected path with a symlinked
  parent is rejected. A bounded workspace scan protects every existing nested
  `.git` entry (submodule pointer files, absorbed worktrees, nested
  repositories). A `.git` pointer to the main repository's `.git/modules` or
  `.git/worktrees` outside the workspace is allowed (not writable); a pointer
  to another in-workspace path outside those trees, through a mutable workspace
  child, or into a writable mount is rejected. The file tools refuse writes to
  any nested `.git` while the root `.git` stays writable.
  `.git/hooks`/`.git/modules`/`.git/worktrees` roots are protected but not
  recursively scanned.
  A symlinked `.git/hooks` directory is rejected at setup.
  On Linux, `.git` is pinned as a mountpoint (rename-proof) and explicit
  read-only `.git/...` mounts keep precedence. macOS denies the `.git` and
  protected directory entries against rename and denies `file-link` to
  protected/denied paths. This closes the existing-path "plant a plugin/hook
  and wait for restart/commit" escalation; platform residuals are listed
  below.
- **Tool-guard temp reads removed.** Host `<os.tmpdir>/opencode` and OpenCode's
  retained `tool-output` directory are no longer automatic read roots. They can
  contain other sessions' images or truncated output; add one to
  `readablePaths` if needed. This also keeps the macOS tool guard consistent
  with the shell's host-temp isolation.
- **`deniedPaths`.** Trusted-only list of paths hidden from the sandbox
  (`read` and `write` denied). Existing files are masked, including system
  roots; existing directories become empty tmpfs mounts; a denied parent masks
  a writable child; missing paths under symlinked parents and broken final
  symlink targets are resolved through the nearest existing ancestor. On Linux
  a missing/broken target cannot be masked until it exists; the tool guard still
  denies it. Use it for `.env`, `secrets/` and similar.
- **`unsandboxedCommands`.** Trusted-only exact/`prefix *` commands that run
  on the host. The matcher rejects `;`, `&`, `|`, backtick, `$`, `(`, `)`,
  `<`, `>` and newlines, so an entry cannot authorize a chained command. A
  `prefix *` entry authorizes all arguments and the command inherits the host
  environment and cwd. Matches are logged by pattern index, never with the
  command or pattern text.
- **macOS host temp isolation.** Host `/tmp`, `/private/tmp`, `/var/folders`
  and `/private/var/folders` are neither readable nor writable; the synthetic
  home's `tmp` is `TMPDIR`. Workspace symlinks to the host home or host temp
  are denied by resolved-path rules; integration tests cover reads and writes.
- **WSL2.** Windows is supported through WSL2; the startup log reports the WSL
  distro and native `win32` fails closed with a WSL2 hint. The doctor reports
  the same and points at the AppArmor/userns check.
- **`doctor`.** `bunx --bun @hamzaabili/opencode-sandbox doctor [--json]` prints
  the platform/WSL state, trusted policy status, effective policy, mount
  counts, trusted binary and a real **generated-wrapper** probe (including the
  configured shell). Exit codes are 0/1/2.
- **V1 replay safety.** A caller-supplied command that starts with the
  generated wrapper prefix is refused instead of trusted. A replay is accepted
  only when both the OpenCode call ID and the exact rewritten command match;
  a fresh command under an old call ID is wrapped again (or refused if it
  claims to be a wrapper). This closes a V1 host escape available from the
  command string recorded in history.
- **Tests.** 216 tests, including a live smoke with a hostile project config,
  protected/denied integration on real bwrap/Seatbelt, policy precedence,
  unsafe-file rejection, unsandboxed pattern matching and WSL detection.
- **Migration (breaking).** Move `network: "allow"`, `mode: "permissive"`,
  `toolGuard: "off"`, `writablePaths`, `readablePaths`, `passEnv`, `shell`,
  `deniedPaths` and `unsandboxedCommands` from the plugin entry to the trusted
  user file. Tightening values can stay in the plugin entry. The plugin logs a
  warning for each ignored widening option.

### Known residual

- A project config can still **remove** the plugin
  (`"plugins": []`); this is an OpenCode plugin-loading limitation
  ([opencode#57687](https://github.com/anomalyco/opencode/issues/57687)).
  Managed hosts can pin the plugin in `/etc/opencode/opencode.json`; use a
  whole-process sandbox for hostile repositories.
- On Linux, a protected or denied path that does not exist cannot be
  bind-mounted. The tool guard still denies the file tools; create the path
  before relying on the shell gap being closed.
- A nested repository with its own checked-out submodules/worktrees is not
  supported; open it at its root.
- `.git/hooks` and `.git/modules` are protected as roots but not recursively
  scanned. A user-created hook symlink into the workspace remains writable;
  keep hook targets outside the workspace. A nested `.git` created after setup
  is denied to the file tools but remains a shell missing-path residual.
- On macOS, Seatbelt rules are path-based: pre-existing hardlink aliases and
  nested `.gitattributes` files are not contained. New `file-link` calls to
  protected/denied paths are denied. Use a whole-process sandbox for hostile
  code on macOS.

## 0.2.1 — documentation correction only

- No runtime changes. Corrected the nono comparison in the README:
  `--standalone` is the full-containment recommendation because OpenCode's
  background daemon owns tool execution; the `OPENCODE_DISABLE_PROJECT_CONFIG`
  workaround is no longer assumed to be current. See the README for the
  daemon-level explanation.

## 0.2.0 — in-process tool guard

- **Tool guard on V2, enabled by default.** A new `ctx.permission.hook`
  applies the workspace policy to OpenCode's file tools and `webfetch`:
  `read`/`glob`/`grep` may touch the workspace, `writablePaths`,
  `readablePaths` and the read-only system runtime; `write`/`edit`/`patch`
  may touch only the workspace and `writablePaths`. Paths outside the policy
  are denied with a readable message.
- **`webfetch` policy.** `webfetch: "deny"` blocks the tool;
  `webfetchAllowlist` restricts it to hostnames (`*.example.com` matches the
  apex and subdomains). The `webfetch` tool checks redirects through the same
  permission hook, so an allowed host cannot redirect around the list.
  `image_generate` checks only its initial image URL; its redirects are not
  re-checked.
- **Symlink-aware checks.** Targets are resolved component by component,
  including broken links, before the path policy is applied. A symlink inside
  the workspace cannot point a file tool at `~/.ssh`.
- **V1 best-effort guard.** The legacy `tool.execute.before` hook checks file
  arguments (including `apply_patch`), patch headers with the V1 parser's
  prefix/trim rules, and the initial `webfetch` URL. V1 has no redirect hook,
  so redirects are not covered there.
- **Fail closed without losing the shell sandbox.** If the V2 permission hook
  is unavailable or registration fails, the plugin keeps the shell sandbox and
  blocks the guarded tools through the tool hook. If an option is malformed,
  it logs the error and falls back to `toolGuard: "enforce"` /
  `webfetch: "deny"`; a configuration typo never disables the plugin.
  `toolGuard: "off"` restores the 0.1 shell-only behavior.
- README and SECURITY document the policy layer, its limits (in-process, not
  OS-enforced; MCP/LSP/websearch/image generation remain outside), and the
  tradeoff against whole-process sandboxes such as nono and OpenShell.
- 152 tests, including tool-policy symlink/broken-link escapes, mount policy,
  webfetch allowlists and the V1 adapter. The live smoke now asserts that the
  V2 tool guard is registered.

### Compatibility watchdog automation

- `upstream-watch` now closes its own compatibility loop: it installs the
  exact new OpenCode version, runs `bun run compat` (CI plus live smoke),
  opens a docs-only pull request that moves the `tested on X.Y.Z;` README
  anchor, and comments the evidence. Merging the PR updates the anchor and
  closes the issue; a failed check leaves it open for the next daily run.
  The anchor never moves backwards.

## 0.1.2 — packaging and discoverability only

- No runtime changes: `src/` and `index.ts` are identical to 0.1.1.
- Added `homepage` and search keywords (`command-sandbox`, `agent-sandbox`,
  `linux`) to `package.json`, and a short cross-link section for the other
  plugins by the same author.

## 0.1.1 — mount precedence and boundary hardening

- **Deterministic mount precedence.** Both engines now apply mounts from the
  broadest to the narrowest path. A specific readable subdirectory overrides the
  writable workspace; a readable ancestor no longer makes the workspace
  read-only; a writable child wins over a readable parent. The same path cannot
  be both writable and readable, and the workspace cannot be listed as
  readable: contradictory configurations fail at setup.
- **Readable paths are really read-only on macOS.** Seatbelt write rules are
  emitted broad-to-narrow with `deny file-write*` for readable paths, matching
  the Linux bind order. Writable paths are also readable on macOS (previously
  they were write-only), and they are added to the sandbox `PATH` roots.
- **System-write guard covers `/run` and `/var` subtrees.** `/run`, `/var/lib`,
  `/var/log`, `/var/spool`, `/private/var/...` and the other system roots are
  rejected as workspace or writable mounts. `/tmp`, `/var/tmp`,
  `/private/var/tmp`, `/var/folders`, `/private/var/folders` and `/var/www`
  remain explicit writable exceptions.
- **macOS credential guard.** `~/Library/Application Support/opencode` is now a
  protected credential directory, alongside the XDG stores and `~/.ssh`.
- **Exact-wrapper probe.** Setup now runs the generated wrapper with
  `-c 'exit 42'` after writing it, so a broken profile, mount or configured
  `shell` fails closed before the first command instead of surfacing later.
- **Compatibility watch and packaging.** Added the upstream OpenCode
  compatibility workflow and README anchor; `scripts/` is included in the npm
  package so the published `smoke` script is runnable. Documentation now
  states the mount-precedence rules, the system-root exceptions and the
  subagent shell/file-tool distinction.
- 90 tests, including real bwrap integration, macOS profile rules and a
  failing-shell setup test.

## 0.1.0 — first release

- OpenCode **V1 and V2** from one package: V2 uses `ctx.shell.hook("create.before")`
  and replaces only the shell executable; V1 uses the documented
  `tool.execute.before` adapter.
- **Linux** engine: native bubblewrap. Read-only system runtime, writable
  workspace, private `/tmp`, synthetic `$HOME`, XDG dirs, cleared environment,
  `--unshare-all`, `--cap-drop ALL`, `--die-with-parent`, `--new-session`.
- **macOS** engine: native Seatbelt (`sandbox-exec`) profile generated with
  zero dependencies. Deny-default read allowlist, writable workspace/synthetic
  home/temp, environment cleared with `env -i`, network denied by default.
- **Fail-closed**: trusted absolute binary resolution, real sandbox probe, and
  a blocking hook when the sandbox cannot be installed. `mode: "permissive"`
  is the only explicit opt-out.
- Workspace safety: rejects `/`, the host home and ancestors of the host home;
  extra mounts are canonicalised and validated; symlinks cannot turn into `/`.
- Working directory fidelity: the original `cwd`/`workdir` is preserved and
  re-validated by the wrapper with `pwd -P`.
- V2 permission/history fidelity: the command string is never rewritten.
- Optional `OSB_TRACE` JSONL debug events (no command text).
- 72 tests including real bwrap integration and a real macOS CI job; live V2
  smoke against OpenCode 2.2.5 executing a sandboxed shell command and checking
  history, cwd, host-home denial and environment clearing.
- Windows fails closed.
