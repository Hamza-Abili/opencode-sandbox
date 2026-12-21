# Recipes

Common configurations built from trusted policy files, the CLI and the
defaults. Everything here is optional; the default remains fail-closed with
network denied.

## Package managers with a narrow egress allowlist

Ask `init` to detect toolchains and add existing caches plus registry hosts:

```bash
bunx --bun @hamzaabili/opencode-sandbox init --preset auto
```

Or opt in per project without touching the global policy:

```bash
bunx --bun @hamzaabili/opencode-sandbox init --project --preset node
```

The resulting file only adds writable cache directories that already exist and
hosts such as `registry.npmjs.org`, `pypi.org`, `crates.io` or
`proxy.golang.org` to `networkAllowlist`. Direct egress stays denied. Caches
that do not exist yet are reported and skipped; create them before rerunning
`init` if you want them mounted.

Add an extra host manually:

```bash
bunx --bun @hamzaabili/opencode-sandbox init --network-allow api.internal.example:8443
```

Remember that the allowlist is a DNS host policy without TLS interception: it
limits where a command connects, not what it sends.

## Per-project policy

A monorepo workspace that is allowed to reach an internal registry uses its
own trusted file (selected by the canonical workspace path):

```bash
bunx --bun @hamzaabili/opencode-sandbox init --workspace ~/src/app --project \
  --network-allow registry.internal.example
```

`status --workspace ~/src/app` shows the active project file, the shadowed
user file and the effective mounts.

## Stdio MCP server inside the sandbox

```jsonc
{
  "mcp": {
    "filesystem": {
      "type": "local",
      "command": [
        "bunx", "--bun", "@hamzaabili/opencode-sandbox", "mcp",
        "--workspace", "/path/to/project", "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "."
      ]
    }
  }
}
```

The server runs through the same wrapper, policy and proxy as shell commands.
Stdout is reserved for the MCP protocol; diagnostics go to stderr. If the
sandbox cannot be created, the server is not started. Remote MCP servers and
LSP servers are outside this wrapper.

## Browser tests on macOS

Chromium and Firefox need Mach/IOKit services the Seatbelt profile denies, and
the plugin has no browser-specific switch. Options, in order of preference:

1. Run browser tests on a Linux host or CI runner outside OpenCode, or use a
   whole-process sandbox/VM.
2. Run the specific browser command outside OpenCode's shell service.
3. Accept a wider boundary intentionally: an exact `unsandboxedCommands`
   entry in the trusted policy (prefer exact over `prefix *`, which authorizes
   all arguments), or global `mode: "permissive"` only when the shell sandbox
   cannot be installed. Both are trust decisions; keep them out of project
   config.

## Reviewing what happened

```bash
bunx --bun @hamzaabili/opencode-sandbox status
bunx --bun @hamzaabili/opencode-sandbox log --limit 20
```

The audit log records lifecycle events, sandbox/unsandboxed executions,
tool-guard denials and missing protected paths, without command text, URLs or
environment values.
