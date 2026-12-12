# Contributing

Thanks for helping make OpenCode sandboxing safer. This package is deliberately
small: zero runtime dependencies, fail-closed defaults, and both OpenCode V1 and
V2 in one artifact. Changes that widen the sandbox boundary need a clear threat
model in the PR.

## Setup

- **Bun 1.4.3** (the version CI uses).
- **Linux**: `bubblewrap` and a usable user namespace. On Ubuntu 24.04+, see
  [Requirements](README.md#requirements) if the doctor probe fails.
- **macOS**: the built-in `/usr/bin/sandbox-exec`.

```bash
git clone https://github.com/Hamza-Abili/opencode-sandbox.git
cd opencode-sandbox
bun install --frozen-lockfile --ignore-scripts
```

## Checks

```bash
bun run ci        # lint, typecheck, unit + integration tests
bun run compat    # ci plus the live OpenCode smoke test
bun test --coverage
bun run doctor    # non-destructive sandbox probe
```

CI runs on Ubuntu and macOS with the sandbox requirements enforced, so
integration tests cannot silently skip.

## Change rules

- **Fail closed.** A missing binary, failed probe, invalid policy or unsupported
  platform must deny or error, never fall back to an unsandboxed command.
- **Tests are required.** Add a regression test for every behavior change and
  cover both the V1 adapter and the V2 hook when the change touches both.
- **No runtime dependencies.** Dev dependencies are fine; the published package
  must stay dependency-free.
- **Document the boundary.** Update `README.md` and `SECURITY.md` when a mount,
  protected path, policy key, or platform requirement changes.
- **Keep it portable.** Do not assume Linux paths, Bash-only syntax, or that
  `PATH` is trusted.
- **Policy stays outside the workspace.** Repository config may only tighten
  the effective policy; widening keys belong in the trusted user/system file.

Run `bun run format` (Biome) before pushing. Commits should be focused and use a
short conventional prefix such as `fix:`, `feat:`, `docs:` or `ci:`.

## Pull requests

Fill in the PR template, link the issue, and state the verification you ran.
Describe any residual risk or platform gap explicitly. A change to the sandbox
boundary needs a maintainer review before merge; do not publish a release from a
PR branch.

## Security

Do not open a public issue for a sandbox escape or credential exposure. Use the
[private advisory form](https://github.com/Hamza-Abili/opencode-sandbox/security/advisories/new).
