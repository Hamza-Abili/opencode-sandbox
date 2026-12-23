/**
 * opencode-sandbox — runtime files.
 *
 * A small generated wrapper is handed to OpenCode as the shell executable.
 * OpenCode invokes it as `wrapper -c '<original command>'` with the requested
 * cwd; the wrapper validates that cwd and execs bwrap/sandbox-exec. The
 * original command is never rewritten, so permissions and history see it.
 *
 * The wrapper lives in a 0700 directory outside the writable sandbox trees.
 * It is generated once per plugin instance and removed on dispose.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { audit } from "./audit.ts";
import { type Resolved, resolveSandboxBinary } from "./binary.ts";
import { buildDarwinProfile, darwinEnvironment } from "./darwin.ts";
import {
  acquirePlaceholders,
  type PlaceholderLease,
  WORKSPACE_MARKER,
  workspaceMarker,
} from "./missing.ts";
import {
  type HostRule,
  type NetworkProxy,
  PROXY_BRIDGE_SCRIPT,
  parseNetworkAllowlist,
  proxySocketPath,
  startNetworkProxy,
} from "./network.ts";
import { contains } from "./paths.ts";
import { probe, runProcess } from "./probe.ts";
import { buildLinuxProfile } from "./profile.ts";
import { removePlantedCommondir } from "./protected.ts";
import { shellJoin } from "./quote.ts";
import type { NetworkMode, Platform, SandboxLayout, SandboxOptions } from "./types.ts";

/** A wrapper that differs from the default one (escalation or read-only agent). */
export interface WrapperVariant {
  /** Direct network access (network escalation); filesystem rules unchanged. */
  network?: "allow";
  /** Workspace and writable paths read-only. */
  readOnly?: boolean;
}

export interface OneShotWrapper {
  wrapper: string;
  /** Stop the proxy and remove the wrapper. Idempotent. */
  close(): void;
}

export interface SandboxRuntime {
  platform: Platform;
  binary: string;
  shell: string;
  layout: SandboxLayout;
  options: SandboxOptions;
  dir: string;
  wrapper: string;
  /** Protected paths still missing after placeholders were created (Linux). */
  uncoveredPaths: string[];
  /**
   * Path of a variant wrapper, generated and probed on first use, then
   * cached until dispose. The default policy network (including the
   * allowlist proxy) is kept unless `network: "allow"` is requested.
   */
  variant(spec: WrapperVariant): Promise<string>;
  /**
   * A wrapper whose only network is a fresh proxy allowing exactly `rules`
   * (one escalated command). The caller closes it after the command.
   */
  oneShotNetwork(rules: readonly HostRule[], readOnly: boolean): Promise<OneShotWrapper>;
  dispose(): void;
}

export interface PrepareOptions {
  /**
   * Linux: create inert placeholders for missing protected paths before the
   * profile is built. `doctor` disables this to stay non-destructive.
   */
  guardMissing?: boolean;
}

export type RuntimeResult = { ok: true; runtime: SandboxRuntime } | { ok: false; reason: string };

function isSafeBase(base: string, layout: SandboxLayout, platform: Platform): boolean {
  let resolved: string;
  try {
    resolved = fs.realpathSync.native(base);
  } catch {
    return false;
  }
  const writable = [layout.workspace, ...layout.writablePaths];
  if (writable.some((root) => contains(root, resolved))) return false;
  if (platform === "darwin") {
    // The macOS profile allows writes under the OS temp dirs. A wrapper or
    // profile placed there would be modifiable by the sandboxed command.
    const unsafe = ["/private/tmp", "/tmp", "/private/var/folders", "/var/folders"];
    if (unsafe.some((root) => contains(root, resolved))) return false;
  }
  return true;
}

function createRuntimeDir(layout: SandboxLayout, platform: Platform): string {
  const homeCache = path.join(os.homedir(), ".cache");
  const homeLibraryCache = path.join(os.homedir(), "Library", "Caches");
  const bases = [
    process.env.XDG_RUNTIME_DIR,
    homeCache,
    ...(platform === "darwin" ? [homeLibraryCache] : [os.tmpdir(), "/tmp"]),
  ].filter((value): value is string => typeof value === "string" && path.isAbsolute(value));

  const tried: string[] = [];
  for (const base of bases) {
    try {
      if (!fs.existsSync(base)) {
        // Only per-user cache dirs are created here; system temp dirs exist.
        if (base !== homeCache && base !== homeLibraryCache) continue;
        fs.mkdirSync(base, { recursive: true, mode: 0o700 });
      }
      if (!isSafeBase(base, layout, platform)) {
        tried.push(`${base} (inside a writable mount)`);
        continue;
      }
      const dir = fs.mkdtempSync(path.join(base, "opencode-sandbox-"));
      fs.chmodSync(dir, 0o700);
      const resolved = fs.realpathSync.native(dir);
      if (!isSafeBase(resolved, layout, platform)) {
        fs.rmSync(dir, { recursive: true, force: true });
        tried.push(`${base} (resolves inside a writable mount)`);
        continue;
      }
      return resolved;
    } catch (error) {
      tried.push(`${base} (${error instanceof Error ? error.message : String(error)})`);
    }
  }
  throw new Error(`no safe runtime directory: ${tried.join("; ")}`);
}

function cwdGuard(layout: SandboxLayout): string {
  const patterns = [layout.workspace, ...layout.writablePaths, ...layout.readablePaths]
    .map((root) => `${shellQuotePattern(root)}|${shellQuotePattern(root)}/*`)
    .join("|");
  return [
    'cwd=$(pwd -P) || { echo "opencode-sandbox: cannot determine the working directory" >&2; exit 126; }',
    `case "$cwd" in`,
    `  ${patterns}) ;;`,
    `  *) echo "opencode-sandbox: working directory outside the sandbox: $cwd" >&2; exit 126 ;;`,
    "esac",
  ].join("\n");
}

export function shellQuotePattern(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

const HEADER = [
  "#!/bin/sh",
  "# Generated by @hamzaabili/opencode-sandbox. Do not edit.",
  "set -eu",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: shell parameter expansion
  'if [ "${1:-}" != "-c" ] || [ "$#" -lt 2 ]; then',
  '  echo "opencode-sandbox: unsupported shell invocation" >&2',
  "  exit 126",
  "fi",
].join("\n");

interface LinuxBridge {
  socketPath: string;
  scriptPath: string;
  runtimePath: string;
  bunBeBun: boolean;
}

type RuntimeBase = Omit<
  SandboxRuntime,
  "dispose" | "uncoveredPaths" | "variant" | "oneShotNetwork"
>;

/**
 * bubblewrap's PID-namespace reaper is PID 1 inside the sandbox and keeps the
 * environment bwrap was started with; `--clearenv` only applies to the child.
 * Start bwrap itself with an empty environment so `/proc/1/environ` cannot
 * expose OpenCode's environment (provider keys, server password).
 */
const LINUX_ENV = fs.existsSync("/usr/bin/env") ? "/usr/bin/env" : "/bin/env";

function linuxScript(runtime: RuntimeBase, args: string[], bridge?: LinuxBridge): string {
  const { binary, shell } = runtime;
  const base = shellJoin([LINUX_ENV, "-i", binary, ...args]);
  if (bridge === undefined) {
    const invocation = [
      base,
      "--chdir",
      '"$cwd"',
      "--",
      shellQuotePattern(shell),
      "-c",
      '"$2"',
    ].join(" ");
    return `${HEADER}\n${cwdGuard(runtime.layout)}\n${linuxRun(runtime.layout, invocation)}`;
  }

  // The host proxy listens on a Unix socket mounted at the same path inside
  // the network namespace. The tiny bridge listens on sandbox loopback and
  // forwards to that socket; the child shell receives proxy environment
  // variables from the bridge. The runtime and script are read-only mounts.
  const env = bridge.bunBeBun ? "/usr/bin/env BUN_BE_BUN=1 " : "";
  const invocation = [
    base,
    "--chdir",
    '"$cwd"',
    "--bind",
    shellQuotePattern(bridge.socketPath),
    shellQuotePattern(bridge.socketPath),
    "--ro-bind",
    shellQuotePattern(bridge.runtimePath),
    shellQuotePattern(bridge.runtimePath),
    "--ro-bind",
    shellQuotePattern(bridge.scriptPath),
    shellQuotePattern(bridge.scriptPath),
    "--",
    env,
    shellQuotePattern(bridge.runtimePath),
    shellQuotePattern(bridge.scriptPath),
    shellQuotePattern(bridge.socketPath),
    shellQuotePattern(shell),
    "-c",
    '"$2"',
  ].join(" ");
  return `${HEADER}\n${cwdGuard(runtime.layout)}\n${linuxRun(runtime.layout, invocation)}`;
}

/**
 * Run bubblewrap as a child (not `exec`) when the workspace is a main Git
 * repository, so the host wrapper can remove a `.git/commondir` a sandboxed
 * command created (see removePlantedCommondir) as soon as the sandbox exits;
 * the PID namespace and --die-with-parent guarantee its processes are gone.
 * OpenCode stops commands by signalling the process group: bubblewrap gets
 * the signal directly, and the traps make this shell run the check before it
 * exits with the conventional 128+n status. A SIGKILL skips the trap; the
 * host repeats the check before the next command and on dispose/exit.
 * Contract: callers stop the wrapper by signalling its process group (as
 * OpenCode does) or its children too (`opencode-sandbox mcp`); a signal to
 * the wrapper PID alone waits for the command to finish.
 */
function linuxRun(layout: SandboxLayout, invocation: string): string {
  const gitDir = path.join(layout.workspace, ".git");
  let mainRepo = false;
  try {
    mainRepo = fs.lstatSync(gitDir).isDirectory();
  } catch {
    // Not a repository root: nothing to check.
  }
  if (!mainRepo) return `exec ${invocation}\n`;
  const commondir = shellQuotePattern(path.join(gitDir, "commondir"));
  const rm = fs.existsSync("/usr/bin/rm") ? "/usr/bin/rm" : "/bin/rm";
  const rmdir = fs.existsSync("/usr/bin/rmdir") ? "/usr/bin/rmdir" : "/bin/rmdir";
  return [
    "check_commondir() {",
    `  if [ -d ${commondir} ] && [ ! -L ${commondir} ]; then`,
    `    ${rmdir} -- ${commondir} 2>/dev/null || :`,
    `  elif [ -e ${commondir} ] || [ -L ${commondir} ]; then`,
    `    ${rm} -f -- ${commondir} || :`,
    "  else",
    "    return 0",
    "  fi",
    `  echo "opencode-sandbox: removed "${commondir}" created by a sandboxed command (it would redirect host Git)" >&2`,
    "}",
    "trap 'check_commondir; exit 129' HUP",
    "trap 'check_commondir; exit 130' INT",
    "trap 'check_commondir; exit 143' TERM",
    "status=0",
    `${invocation} || status=$?`,
    "check_commondir",
    'exit "$status"',
    "",
  ].join("\n");
}

function darwinScript(
  runtime: RuntimeBase,
  profilePath: string,
  env: Record<string, string>
): string {
  const envTokens = Object.entries(env).map(([key, value]) => `${key}=${value}`);
  const invocation = [
    shellJoin([
      "/usr/bin/env",
      "-i",
      ...envTokens,
      runtime.binary,
      "-f",
      profilePath,
      runtime.shell,
      "-c",
    ]),
    '"$2"',
  ].join(" ");
  return `${HEADER}\n${cwdGuard(runtime.layout)}\nexec ${invocation}\n`;
}

/**
 * Run the generated wrapper, not just the sandbox binary. This validates the
 * exact profile, mounts and shell at setup time, so a broken generated config
 * fails closed before the first user command.
 */
async function probeWrapper(wrapper: string, cwd: string): Promise<void> {
  const result = await runProcess(wrapper, ["-c", "exit 42"], { timeoutMs: 5000, cwd });
  if (result.code === 42) return;
  const detail =
    result.stderr === "" ? `exit ${result.code}` : `exit ${result.code}: ${result.stderr}`;
  throw new Error(`generated sandbox wrapper failed (${detail})`);
}

export async function prepareRuntime(
  platform: Platform,
  layout: SandboxLayout,
  options: SandboxOptions,
  prepare: PrepareOptions = {}
): Promise<RuntimeResult> {
  const binary: Resolved = resolveSandboxBinary(platform);
  if (!binary.ok) return { ok: false, reason: binary.reason };

  const result = await probe(platform, binary.path);
  if (!result.available) {
    return { ok: false, reason: result.reason ?? `${binary.path} cannot create a sandbox` };
  }

  let dir: string;
  try {
    dir = createRuntimeDir(layout, platform);
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }

  let proxy: NetworkProxy | undefined;
  let lease: PlaceholderLease | undefined;
  const onExit = () => {
    removePlantedCommondir(layout.workspace);
    lease?.release();
  };
  const cleanup = () => {
    process.off("exit", onExit);
    removePlantedCommondir(layout.workspace);
    lease?.release();
    lease = undefined;
    if (proxy !== undefined) {
      void proxy.close().catch(() => {});
      proxy = undefined;
    }
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // best effort
    }
  };

  try {
    let rules: HostRule[] = [];
    if (options.networkAllowlist.length > 0) {
      const parsed = parseNetworkAllowlist(options.networkAllowlist);
      if (parsed === undefined) {
        cleanup();
        return { ok: false, reason: "invalid networkAllowlist policy" };
      }
      rules = parsed;
      proxy = await startNetworkProxy(rules, {
        endpoint:
          platform === "linux" ? { kind: "unix", path: proxySocketPath(dir) } : { kind: "tcp" },
      });
    }
    const effectiveNetwork = proxy === undefined ? options.network : "deny";

    // bubblewrap cannot bind a missing path: create inert placeholders for
    // the missing protected paths before the profile is built, so they are
    // bound read-only (see missing.ts).
    let uncoveredPaths: string[] = [];
    if (platform === "linux" && prepare.guardMissing !== false) {
      process.on("exit", onExit);
      lease = acquirePlaceholders(layout, path.basename(dir));
      uncoveredPaths = lease.uncovered;
      if (lease.created.length > 0) audit("protected_created", { count: lease.created.length });
    }

    const base: RuntimeBase = {
      platform,
      binary: binary.path,
      shell: options.shell,
      layout,
      options,
      dir,
      wrapper: path.join(dir, "shell"),
    };

    const darwinHome = path.join(dir, "home");
    if (platform === "darwin") {
      for (const sub of ["", "tmp", ".cache", ".config", ".local", ".local/share"]) {
        fs.mkdirSync(path.join(darwinHome, sub), { recursive: true, mode: 0o700 });
      }
    }

    /**
     * Write and probe one wrapper. All wrappers share the layout, placeholders
     * and protected paths; they differ only in network and read-only mounts.
     */
    const writeWrapper = async (
      name: string,
      network: NetworkMode,
      readOnly: boolean,
      withProxy: NetworkProxy | undefined
    ): Promise<string> => {
      const wrapper = path.join(dir, name);
      let script: string;
      if (platform === "linux") {
        let bridge: LinuxBridge | undefined;
        if (withProxy !== undefined && withProxy.endpoint.socketPath !== undefined) {
          const scriptPath = path.join(dir, "proxy-bridge.mjs");
          try {
            fs.writeFileSync(scriptPath, PROXY_BRIDGE_SCRIPT, { mode: 0o600, flag: "wx" });
          } catch (error) {
            // Shared by every proxied wrapper of this runtime.
            if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          }
          fs.chmodSync(scriptPath, 0o600);
          bridge = {
            socketPath: withProxy.endpoint.socketPath,
            scriptPath,
            runtimePath: fs.realpathSync.native(process.execPath),
            bunBeBun: typeof (process.versions as { bun?: string }).bun === "string",
          };
        }
        script = linuxScript(
          { ...base, wrapper },
          [
            ...buildLinuxProfile({
              layout,
              network,
              passEnv: options.passEnv,
              shell: options.shell,
              env: process.env,
              readOnly,
            }),
            "--setenv",
            WORKSPACE_MARKER,
            workspaceMarker(layout.workspace),
          ],
          bridge
        );
      } else {
        const profilePath = path.join(dir, `${name}.sb`);
        const proxyPort =
          withProxy?.endpoint.kind === "tcp" && withProxy.endpoint.port !== undefined
            ? withProxy.endpoint.port
            : undefined;
        const input = {
          layout,
          home: darwinHome,
          network,
          passEnv: options.passEnv,
          shell: options.shell,
          env: process.env,
          proxyPort,
          readOnly,
        };
        fs.writeFileSync(profilePath, buildDarwinProfile(input), { mode: 0o600, flag: "wx" });
        script = darwinScript({ ...base, wrapper }, profilePath, darwinEnvironment(input));
      }
      fs.writeFileSync(wrapper, script, { mode: 0o700, flag: "wx" });
      fs.chmodSync(wrapper, 0o700);
      await probeWrapper(wrapper, layout.workspace);
      return wrapper;
    };

    await writeWrapper("shell", effectiveNetwork, false, proxy);

    const variants = new Map<string, Promise<string>>();
    const oneShots = new Set<OneShotWrapper>();
    let counter = 0;
    const variant = (spec: WrapperVariant): Promise<string> => {
      const direct = spec.network === "allow";
      const readOnly = spec.readOnly === true;
      if (!direct && !readOnly) return Promise.resolve(base.wrapper);
      const key = `${direct ? "net" : "policy"}-${readOnly ? "ro" : "rw"}`;
      let pending = variants.get(key);
      if (pending === undefined) {
        pending = writeWrapper(
          `shell-${key}`,
          direct ? "allow" : effectiveNetwork,
          readOnly,
          direct ? undefined : proxy
        );
        // A failed variant is not cached: the next request retries cleanly.
        pending.catch(() => variants.delete(key));
        variants.set(key, pending);
      }
      return pending;
    };
    const oneShotNetwork = async (
      rules: readonly HostRule[],
      readOnly: boolean
    ): Promise<OneShotWrapper> => {
      const name = `shell-once-${++counter}`;
      const oneShotProxy = await startNetworkProxy(rules, {
        endpoint:
          platform === "linux" ? { kind: "unix", path: proxySocketPath(dir) } : { kind: "tcp" },
      });
      let closed = false;
      const handle: OneShotWrapper = {
        wrapper: path.join(dir, name),
        close() {
          if (closed) return;
          closed = true;
          oneShots.delete(handle);
          void oneShotProxy.close().catch(() => {});
          for (const file of [handle.wrapper, `${handle.wrapper}.sb`]) {
            fs.rmSync(file, { force: true });
          }
        },
      };
      oneShots.add(handle);
      try {
        await writeWrapper(name, "deny", readOnly, oneShotProxy);
      } catch (error) {
        handle.close();
        throw error;
      }
      return handle;
    };

    const dispose = () => {
      for (const handle of [...oneShots]) handle.close();
      cleanup();
    };
    return {
      ok: true,
      runtime: {
        ...base,
        uncoveredPaths,
        variant,
        oneShotNetwork,
        dispose,
      },
    };
  } catch (error) {
    cleanup();
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
}
