# Enterprise and managed hosts

This page describes a deployment pattern for fleets; it is not an extra
security claim. The boundaries and limitations in the README and SECURITY.md
still apply.

## Layered policy

1. **System baseline** (root-owned, read-only to users):
   - Linux: `/etc/opencode/opencode-sandbox.json`
   - macOS: `/Library/Application Support/opencode/opencode-sandbox.json`
2. **User policy** (optional): `$OPENCODE_CONFIG_DIR/opencode-sandbox.json`
   (default `~/.config/opencode/opencode-sandbox.json`).
3. **Per-project policy** (optional): trusted file under
   `<config dir>/sandbox/projects/<workspace-hash>.json`, written by
   `opencode-sandbox init --project`.

The administrator baseline is a complete policy that caps every other trusted
file. `writablePaths`, `readablePaths`, `passEnv`, `unsandboxedCommands` and
`networkAllowlist` from a lower layer survive only where the system baseline
lists the same entry; `deniedPaths` are unioned; `network`, `mode` and
`toolGuard` can only tighten, and the system `shell` and `webfetch` cap apply.
`escalation` is the lower of the layers (the baseline defaults to `network`,
so `host` needs the baseline to allow it; `"off"` removes the tool),
`readOnlyAgents` are unioned, and a baseline `sandboxMcp: true` forces MCP
wrapping with only the baseline's own `sandboxMcpExclude` entries honoured.
A repository's `opencode.json` can only tighten the result and cannot widen
security options.

If the system file is present but invalid, the user and project files are
ignored and secure defaults apply. Distribute the system file through
configuration management, keep it root-owned and not group/world-writable, and
validate it on a canary host before rollout.

## Example baseline

```json
{
  "network": "deny",
  "networkAllowlist": ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org"],
  "writablePaths": ["/var/tmp/opencode"],
  "readablePaths": ["/etc/ssl/certs"],
  "deniedPaths": [".env", "secrets/"],
  "webfetch": "deny",
  "mode": "enforce",
  "toolGuard": "enforce"
}
```

Adjust to your environment; the file is strict JSON with no comments. Mounts
must already exist (create `/var/tmp/opencode` first). `/var/tmp` is a
documented writable exception; other `/var` subtrees are rejected. On macOS
avoid paths under `/tmp` and `/var/folders` for policy files.

## Fleet checks

`status --json` and `doctor --json` are designed for scripts. They report:

- the active policy file per scope (`active`, `shadowed`, `ignored`, `invalid`,
  `absent`);
- effective `mode`, `toolGuard`, `webfetch`, `network` and `networkAllowlist`;
- mount counts and protected paths that are missing (Linux cannot bind a
  missing protected path read-only until it exists);
- the audit file path and the real sandbox probe result (doctor).

Exit codes: `0` ready, `1` policy/layout/probe problem, `2` usage error. The
JSON output never includes environment values or `unsandboxedCommands` text.

## Audit

The local audit log is a best-effort JSONL file (default
`$XDG_STATE_HOME/opencode-sandbox/audit.jsonl`, mode `0600`, rotated near
2 MB). It deliberately contains metadata only: event, timestamp, platform,
policy counts, tool action names and refusal kinds. No command text, URLs,
environment values or file contents are recorded, so it is safe to ship to a
central collector with the same care as other endpoint telemetry. Use
`OPENCODE_SANDBOX_AUDIT_FILE` to point it at a managed location or
`OPENCODE_SANDBOX_AUDIT=0` to disable it.

## Scope and residual risk

- The OS boundary covers OpenCode shell commands (V2 tool and terminal; V1
  bash tool). It does not contain a compromised OpenCode process, project
  plugins or config loaded at bootstrap, remote MCP/LSP servers, or native
  Windows.
- The V2 tool guard is an in-process policy layer for file tools and
  `webfetch`, not a second OS sandbox. A repository can remove the plugin from
  its own config (`opencode#57687`); pin the plugin in `/etc/opencode/` or use
  a whole-process sandbox for hostile repositories.
- The network allowlist is a non-intercepting DNS host proxy. It does not
  inspect TLS payloads or prevent DNS rebinding to internal addresses.
- Local stdio MCP servers are outside the shell boundary unless launched with
  `opencode-sandbox mcp -- <command>`.
- macOS browser processes are expected to fail under Seatbelt; browser
  automation needs a different boundary (see Recipes).

For hostile code or full-process containment, layer this plugin under a VM or
a whole-process sandbox; the shell boundary composes with both.
