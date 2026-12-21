# Migration notes

## From 0.4.x to 0.5.0

### `webfetch` now defaults to `"deny"`

The tool-guard `webfetch` default changed from `"allow"` to `"deny"` so the
application-level policy matches the shell network default. If your workflow
relies on `webfetch`, opt in explicitly in the trusted policy
(`~/.config/opencode/opencode-sandbox.json` or the per-project file):

```json
{
  "webfetch": "allow"
}
```

or restrict it to named hosts:

```json
{
  "webfetchAllowlist": ["docs.example.com", "*.github.com"]
}
```

A non-empty `webfetchAllowlist` implies allow unless `webfetch` is explicitly
set to `"deny"`. A repository `opencode.json` can still tighten these values
(`webfetch: "deny"` or a narrower allowlist), never widen them.

### `networkAllowlist` is trusted-only

Shell egress allowlists belong in the trusted policy, never in a project
config. Add hosts with `opencode-sandbox init --network-allow HOST[:PORT]` or
by editing the trusted file. A non-empty list keeps direct network denied and
routes the shell through the host proxy. See the README section
[Network allowlist](../README.md#network-allowlist).

### Per-project policies

Projects that need different trusted settings can use
`opencode-sandbox init --project`, which writes
`<config dir>/sandbox/projects/<workspace-hash>.json`. The project file
replaces the user file for that workspace (it is not merged) and is still
capped by the system policy. A malformed project file fails safe to the secure
defaults rather than falling back to the user file.

### Audit log

The plugin now writes a redacted JSONL log by default to
`$XDG_STATE_HOME/opencode-sandbox/audit.jsonl` (or
`~/.local/state/opencode-sandbox/audit.jsonl`). It contains no command text,
URLs or environment values. Set `OPENCODE_SANDBOX_AUDIT=0` to disable, or use
`OPENCODE_SANDBOX_AUDIT_FILE` to move it. `opencode-sandbox log` reads it.

## From 0.2.x to 0.3.0+

Security-widening settings (`network: "allow"`, `mode: "permissive"`,
`toolGuard: "off"`, `writablePaths`, `readablePaths`, `passEnv`, `shell`,
`deniedPaths`, `unsandboxedCommands`) are read only from trusted files outside
the workspace. Move them from the plugin entry in `opencode.json` to
`~/.config/opencode/opencode-sandbox.json` (or the system file). From 0.3.0
they are ignored in a repository config with a warning. Tightening values
(`network: "deny"`, `mode: "enforce"`, `toolGuard: "enforce"`,
`webfetch: "deny"`, `webfetchAllowlist`) keep working in the plugin entry.
A symlinked `.git/hooks` directory must be replaced with a real directory; it
is rejected at setup.
