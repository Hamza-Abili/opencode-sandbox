/**
 * opencode-sandbox — OpenCode V2 application.
 *
 * The sandbox is installed through `ctx.shell.hook("create.before")`: only the
 * shell executable is replaced with the generated wrapper. `command`, `cwd`,
 * timeout, permissions and session history keep the original values.
 */

import fs from "node:fs";
import { audit } from "./audit.ts";
import { matchesUnsandboxed } from "./escape.ts";
import { webfetchLabel } from "./options.ts";
import { resolveCwd, resolveLayout } from "./paths.ts";
import {
  createToolPolicy,
  denyPolicyAction,
  evaluatePermission,
  guardToolInput,
  isGuardedTool,
  type PermissionEvaluation,
} from "./tool-policy.ts";
import { trace } from "./trace.ts";
import type { SandboxLayout, SandboxOptions } from "./types.ts";
import { prepareRuntime } from "./wrapper.ts";
import { wslName } from "./wsl.ts";

export interface ShellCreateEvent {
  command: string;
  cwd: string;
  timeout: number;
  shell: string;
  env: Record<string, string | undefined>;
}

export interface Registration {
  dispose(): Promise<void>;
}

export interface ShellContext {
  hook(
    name: "create.before",
    callback: (event: ShellCreateEvent) => Promise<void> | void
  ): Promise<Registration>;
}

export interface ToolContext {
  hook(
    name: "execute.before",
    callback: (event: { tool: string; input?: unknown }) => Promise<void> | void
  ): Promise<Registration>;
}

export interface PermissionContext {
  hook(
    name: "evaluate",
    callback: (event: PermissionEvaluation) => Promise<void> | void
  ): Promise<Registration>;
}

export interface V2Context {
  location?: { directory?: string };
  options?: unknown;
  permission?: PermissionContext;
  shell?: ShellContext;
  tool?: ToolContext;
}

export interface SandboxApp {
  dispose(): void;
}

export function isShellTool(tool: string): boolean {
  return tool === "shell" || tool === "bash";
}

function disposeRegistration(registration: Registration): void {
  void Promise.resolve()
    .then(() => registration.dispose())
    .catch((error) => console.error(`[opencode-sandbox] hook dispose failed: ${String(error)}`));
}

async function unavailable(
  ctx: V2Context,
  options: SandboxOptions,
  reason: string,
  permissionGuard?: (event: PermissionEvaluation) => void
): Promise<SandboxApp> {
  if (options.mode === "permissive") {
    console.warn(
      `[opencode-sandbox] ${reason}; mode=permissive, running shell commands unsandboxed`
    );
    trace("unavailable", { reason, mode: options.mode });
    audit("unavailable", { mode: options.mode, stage: "unavailable" });
    return { dispose() {} };
  }
  return await failClosedAsync(ctx, reason, options.toolGuard === "enforce", permissionGuard);
}

/**
 * Refuse shell calls and guarded tools when the sandbox cannot be installed.
 * A shell hook is preferred because it also covers the TUI terminal; the tool
 * hook additionally blocks file tools and the agent shell. Hook registration
 * is awaited: setup must not report success before the refusal exists,
 * otherwise a fast first command could slip past.
 */
export async function failClosedAsync(
  ctx: V2Context,
  reason: string,
  blockTools = true,
  permissionGuard?: (event: PermissionEvaluation) => void
): Promise<SandboxApp> {
  const shellMessage = `[opencode-sandbox] ${reason}; refusing to run shell commands (mode=enforce)`;
  const toolMessage = `[opencode-sandbox] ${reason}; refusing to run guarded tools (mode=enforce)`;
  const blockShell = () => {
    throw new Error(shellMessage);
  };
  const blockGuardedTool = () => {
    throw new Error(toolMessage);
  };
  console.error(shellMessage);

  const disposers: Array<() => void> = [];
  const failures: string[] = [];
  let shellBlocked = false;
  let toolsBlocked = false;

  if (ctx.shell !== undefined) {
    try {
      const registration = await ctx.shell.hook("create.before", blockShell);
      disposers.push(() => disposeRegistration(registration));
      shellBlocked = true;
    } catch (error) {
      failures.push(`shell hook: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (ctx.tool !== undefined) {
    try {
      const registration = await ctx.tool.hook("execute.before", (event) => {
        if (isShellTool(event.tool)) blockShell();
        if (blockTools && isGuardedTool(event.tool)) blockGuardedTool();
      });
      disposers.push(() => disposeRegistration(registration));
      shellBlocked = true;
      toolsBlocked = blockTools;
    } catch (error) {
      failures.push(`tool hook: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (blockTools && permissionGuard !== undefined && ctx.permission !== undefined) {
    try {
      const registration = await ctx.permission.hook("evaluate", permissionGuard);
      disposers.push(() => disposeRegistration(registration));
      toolsBlocked = true;
    } catch (error) {
      failures.push(`permission hook: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  if (!shellBlocked) {
    for (const dispose of disposers) dispose();
    throw new Error(
      `${shellMessage}. No enforceable shell or tool hook is available${failures.length > 0 ? ` (${failures.join("; ")})` : ""}.`
    );
  }
  if (blockTools && !toolsBlocked) {
    console.error(
      "[opencode-sandbox] guarded file tools could not be blocked; only shell commands are refused"
    );
  }
  trace("blocked", { reason });
  audit("blocked", { mode: "enforce", toolGuard: blockTools });
  return {
    dispose() {
      for (const dispose of disposers) dispose();
    },
  };
}

type ToolGuardState = "policy" | "blocked" | "off" | "unavailable";

/**
 * Install the in-process policy. If the permission hook is unavailable or
 * registration fails, block the guarded tools through the tool hook instead
 * of disabling the whole plugin. The shell sandbox is installed separately so
 * a tool-guard problem never removes the kernel-enforced shell boundary.
 */
async function installToolGuard(
  ctx: V2Context,
  options: SandboxOptions,
  layout: SandboxLayout,
  platform: string,
  resolveBase: string
): Promise<{
  policy?: Registration;
  tool?: Registration;
  blocked?: Registration;
  state: ToolGuardState;
}> {
  if (options.toolGuard === "off") return { state: "off" };

  if (ctx.permission !== undefined) {
    try {
      const policy = createToolPolicy(layout, options, platform, resolveBase, (action) => {
        audit("tool_denied", { action });
      });
      const registration = await ctx.permission.hook("evaluate", (event) => {
        evaluatePermission(event, policy);
      });
      let tool: Registration | undefined;
      if (ctx.tool !== undefined) {
        try {
          tool = await ctx.tool.hook("execute.before", (event) => {
            guardToolInput(event.tool, event.input, policy, "v2");
          });
        } catch (error) {
          console.error(
            `[opencode-sandbox] cannot register the pre-execution tool check: ${error instanceof Error ? error.message : String(error)}`
          );
        }
      }
      return { policy: registration, tool, state: "policy" };
    } catch (error) {
      console.error(
        `[opencode-sandbox] cannot register the tool guard: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  } else {
    console.error(
      '[opencode-sandbox] toolGuard is "enforce" but this host exposes no ctx.permission.hook'
    );
  }

  if (ctx.tool !== undefined) {
    try {
      const message =
        '[opencode-sandbox] tool guard unavailable; refusing guarded tools (set toolGuard: "off" to disable the guard)';
      const registration = await ctx.tool.hook("execute.before", (event) => {
        if (isGuardedTool(event.tool)) throw new Error(message);
      });
      return { blocked: registration, state: "blocked" };
    } catch (error) {
      console.error(
        `[opencode-sandbox] cannot register the blocking tool hook: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }

  console.error(
    "[opencode-sandbox] tool guard is enforced but no tool hook can block file tools; file tools remain unguarded"
  );
  return { state: "unavailable" };
}

export function networkLabel(options: SandboxOptions): string {
  return options.networkAllowlist.length > 0
    ? `allowlist(${options.networkAllowlist.length})`
    : options.network;
}

export async function createSandbox(ctx: V2Context, options: SandboxOptions): Promise<SandboxApp> {
  const workspace = ctx.location?.directory ?? process.cwd();

  let layout: SandboxLayout;
  try {
    layout = resolveLayout(workspace, options);
  } catch (error) {
    return await unavailable(
      ctx,
      options,
      error instanceof Error ? error.message : String(error),
      options.toolGuard === "enforce" ? denyPolicyAction : undefined
    );
  }

  if (process.platform !== "linux" && process.platform !== "darwin") {
    return await unavailable(
      ctx,
      options,
      process.platform === "win32"
        ? "unsupported platform win32; run OpenCode inside WSL2 (see README) or use a whole-process sandbox"
        : `unsupported platform ${process.platform}`,
      options.toolGuard === "enforce" ? denyPolicyAction : undefined
    );
  }
  const platform = process.platform;

  const guard = await installToolGuard(ctx, options, layout, platform, workspace);
  const guardDisposers: Array<() => void> = [];
  if (guard.policy !== undefined) {
    const registration = guard.policy;
    guardDisposers.push(() => disposeRegistration(registration));
  }
  if (guard.tool !== undefined) {
    const registration = guard.tool;
    guardDisposers.push(() => disposeRegistration(registration));
  }
  if (guard.blocked !== undefined) {
    const registration = guard.blocked;
    guardDisposers.push(() => disposeRegistration(registration));
  }

  let runtime: { dispose(): void } | undefined;
  const failClosed = async (reason: string): Promise<SandboxApp> => {
    if (options.mode === "permissive") {
      console.warn(
        `[opencode-sandbox] ${reason}; mode=permissive, running shell commands unsandboxed`
      );
      audit("unavailable", { mode: options.mode, stage: "runtime" });
      runtime?.dispose();
      runtime = undefined;
      for (const dispose of guardDisposers) dispose();
      trace("unavailable", { reason, mode: options.mode });
      return { dispose() {} };
    }

    try {
      const alreadyGuarded = guard.state === "policy" || guard.state === "blocked";
      const blockTools = options.toolGuard === "enforce" && !alreadyGuarded;
      const blocked = await failClosedAsync(ctx, reason, blockTools);
      runtime?.dispose();
      runtime = undefined;
      return {
        dispose() {
          blocked.dispose();
          for (const dispose of guardDisposers) dispose();
          trace("dispose");
        },
      };
    } catch (error) {
      runtime?.dispose();
      for (const dispose of guardDisposers) dispose();
      throw error;
    }
  };

  const prepared = await prepareRuntime(platform, layout, options);
  if (!prepared.ok) return await failClosed(prepared.reason);
  runtime = prepared.runtime;

  if (ctx.shell === undefined) {
    return await failClosed("this host exposes no ctx.shell.hook surface");
  }

  try {
    const registration = await ctx.shell.hook("create.before", (event) => {
      const unsandboxed = matchesUnsandboxed(event.command, options.unsandboxedCommands);
      if (unsandboxed !== undefined) {
        const patternIndex = options.unsandboxedCommands.indexOf(unsandboxed);
        trace("unsandboxed", { patternIndex });
        audit("unsandboxed", { patternIndex });
        return;
      }
      // Fail here, before OpenCode spawns anything, with a readable reason.
      // The wrapper validates the real cwd again at execution time.
      const cwd = resolveCwd(layout, event.cwd);
      event.shell = prepared.runtime.wrapper;
      trace("sandboxed", { cwd, network: networkLabel(options), platform });
      audit("sandboxed", { platform });
    });

    const toolGuard = guard.state === "policy" ? "enforce" : guard.state;
    const webfetch = webfetchLabel(options, guard.state);
    const wsl = wslName();
    const network = networkLabel(options);

    if (platform === "linux") {
      const missing = layout.protectedPaths.filter((target) => !fs.existsSync(target));
      if (missing.length > 0) {
        console.warn(
          `[opencode-sandbox] warning: ${missing.length} protected workspace path(s) do not exist yet; ` +
            "bubblewrap cannot bind a missing path read-only, so a shell command can create them until " +
            "they exist. The tool guard still denies file-tool writes; create the file/directory at setup " +
            "to close the gap (see README, Linux missing paths)."
        );
        audit("protected_gaps", { platform, count: missing.length });
      }
    }

    console.log(
      `[opencode-sandbox] ready (platform=${platform}, sandbox=${platform === "linux" ? "bwrap" : "seatbelt"}, ` +
        `network=${network}, mode=${options.mode}, toolGuard=${toolGuard}, ` +
        `webfetch=${webfetch}, workspace=${layout.workspace}` +
        `${wsl === undefined ? "" : `, wsl=${wsl}`}, ` +
        `protected=${layout.protectedPaths.length}, denied=${layout.deniedPaths.length}, ` +
        `unsandboxed=${options.unsandboxedCommands.length})`
    );
    trace("ready", {
      platform,
      sandbox: platform === "linux" ? "bwrap" : "seatbelt",
      binary: prepared.runtime.binary,
      network,
      networkAllowlist: options.networkAllowlist.length,
      mode: options.mode,
      toolGuard,
      webfetch,
      webfetchAllowlist: options.webfetchAllowlist.length,
      workspace: layout.workspace,
      wsl,
      protectedPaths: layout.protectedPaths.length,
      deniedPaths: layout.deniedPaths.length,
      unsandboxedCommands: options.unsandboxedCommands.length,
    });
    audit("ready", {
      platform,
      sandbox: platform === "linux" ? "bwrap" : "seatbelt",
      network,
      networkAllowlist: options.networkAllowlist.length,
      mode: options.mode,
      toolGuard,
      webfetch,
      protectedPaths: layout.protectedPaths.length,
      deniedPaths: layout.deniedPaths.length,
      unsandboxedCommands: options.unsandboxedCommands.length,
    });

    return {
      dispose() {
        disposeRegistration(registration);
        for (const dispose of guardDisposers) dispose();
        prepared.runtime.dispose();
        trace("dispose");
      },
    };
  } catch (error) {
    const reason = `cannot register the shell hook: ${error instanceof Error ? error.message : String(error)}`;
    return await failClosed(reason);
  }
}
