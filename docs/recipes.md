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

## Inside a hardened Docker container

Running this plugin inside a hardened container (for example OpenCode in
Docker with `read_only`, `cap_drop: ALL` and `no-new-privileges`) needs nested
namespaces and a custom seccomp profile. This is a deliberate trade-off, not a
default host setup: prefer a VM or a whole-process sandbox when the container
itself is the security boundary.

Install `bubblewrap` in the image; `/usr/bin/bwrap` must be root-owned and not
group/world-writable (the plugin's trusted-binary check):

```dockerfile
FROM ghcr.io/anomalyco/opencode:2.5.1
RUN apk add --no-cache bubblewrap
```

Keep the workspace writable and, with a read-only root filesystem, keep `/tmp`
executable: the generated wrapper runs from the runtime directory, which falls
back to `/tmp` when `XDG_RUNTIME_DIR` and `~/.cache` are not writable. The
plugin also needs a writable state directory for its placeholder registry and
audit log; the example below uses `/state` (`XDG_STATE_HOME`) backed by
`./state`, which you must create writable by UID 1000 (`mkdir -p state &&
sudo chown 1000:1000 state`). `OPENCODE_SANDBOX_AUDIT_FILE` only relocates the
audit log; it does not make the placeholder registry writable.

```yaml
services:
  opencode:
    build: .
    user: "1000:1000"
    read_only: true
    working_dir: /workspace
    environment:
      XDG_STATE_HOME: /state
    volumes:
      - ./workspace:/workspace
      - ./state:/state
      # Add the image's usual writable config/state mounts for OpenCode itself.
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
      - seccomp=./seccomp.json
      - systempaths=unconfined
    tmpfs:
      - /tmp:exec,nodev,nosuid,mode=1777
      - /var/run
```

`systempaths=unconfined` is required because Docker masks and read-only-binds
paths under `/proc`; bubblewrap's `--proc /proc` mount then fails with
`bwrap: Can't mount proc on /proc: Operation not permitted`. It disables that
masking for the whole container, not only for the sandboxed command, so keep
`cap_drop: ALL`, `read_only`, `no-new-privileges` and a non-root user. It is
supported by current Docker Engine and Compose v2; older Docker or Compose
releases may reject the option.

With `cap_drop: ALL`, the default Docker seccomp profile also blocks the
namespace and mount syscalls bubblewrap needs because they are gated on
`CAP_SYS_ADMIN`. Generate a profile next to `compose.yaml` from the Docker
default and allow only the syscalls used by this plugin's probe and Linux
profile (Compose resolves the relative `seccomp=` path from the project
directory, and the profile is read on the host, not inside the image):

```bash
curl -fsSL https://raw.githubusercontent.com/moby/profiles/8c7b0d245fcc96dcb12ded02e1c2a976933cda90/seccomp/default.json \
  | jq '.syscalls += [{"names": ["clone", "unshare", "mount", "umount2", "pivot_root", "sethostname", "mount_setattr"], "action": "SCMP_ACT_ALLOW"}]' \
  > seccomp.json
```

- `clone`, `unshare`, `mount`, `umount2`, `pivot_root` and `sethostname` are
  used by the probe and generated profile. `unshare` is needed for the devpts
  user namespace behind `--dev /dev`; `sethostname` is for `--hostname sandbox`.
- `mount_setattr` is used by bubblewrap 0.13+ for read-only bind mounts;
  older versions remount with `mount`, so keeping it is harmless across
  upgrades.
- `clone3`, `setns`, `setdomainname`, `open_tree` and `move_mount` are not
  needed by the plugin's bubblewrap invocation. The default Docker profile
  already returns `ENOSYS` for `clone3` when `CAP_SYS_ADMIN` is absent, and an
  appended `ALLOW` does not override that rule.

This allows every process in the container to create nested user and mount
namespaces (the same ability bubblewrap uses), which is the main security
cost beyond `systempaths=unconfined`. Keep the image and kernel patched, pin
the image digest and the seccomp profile, and do not treat this container as
hardened against kernel or user-namespace attacks. On hosts with AppArmor
unprivileged-user-namespace restrictions (Ubuntu 24.04+), the container may
also need an AppArmor policy that permits nested user namespaces; do not
disable the host restriction globally.

The OpenCode image is a compiled Bun binary without `bunx` on `PATH`; use its
embedded runtime to run `doctor` inside the same image and security options
(`opencode x` needs registry access or a preinstalled package):

```bash
docker compose run --rm --entrypoint env opencode \
  BUN_BE_BUN=1 BUN_INSTALL_CACHE_DIR=/tmp/bun-cache \
  opencode x --bun @hamzaabili/opencode-sandbox doctor
```

`doctor` should report `probe: pass` and `result: ready`; the startup log then
prints `[opencode-sandbox] ready (...)`. `doctor` deliberately skips creating
placeholders (`guardMissing: false`), so it can pass even when `XDG_STATE_HOME`
is not writable; that failure appears at real startup and the plugin fails
closed. The audit log defaults under `$XDG_STATE_HOME/opencode-sandbox` (or
`OPENCODE_SANDBOX_AUDIT_FILE` if set).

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
