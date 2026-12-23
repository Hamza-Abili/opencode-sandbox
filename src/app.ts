/**
 * opencode-sandbox — OpenCode V2 application.
 *
 * The sandbox is installed through `ctx.shell.hook("create.before")`: only the
 * shell executable is replaced with the generated wrapper. `command`, `cwd`,
 * timeout, permissions and session history keep the original values.
 *
 * Also wired here (V2 only): `sandbox_escalate` with one-shot grants,
 * read-only agents, failure hints, the `/sandbox` command and opt-in MCP
 * server wrapping. Each is optional: a failure to register one is logged and
 * never removes the shell boundary.
 */

import { audit } from "./audit.ts";
import { CallTracker, GrantStore, type ShellCall } from "./calls.ts";
import {
  createEscalateExecute,
  cwdKey,
  ESCALATE_ACTION,
  escalateToolInfo,
  type PermissionApi,
  type ToolCallContext,
} from "./escalate.ts";
import { matchesUnsandboxed } from "./escape.ts";
import { appendHint, type HintPolicy, resultText, sandboxHint } from "./hints.ts";
import {
  environmentNames,
  type McpServerConfig,
  resolveLauncher,
  shouldWrap,
  wrapCommand,
} from "./mcp-wrap.ts";
import { webfetchLabel } from "./options.ts";
import { resolveCwd, resolveLayout } from "./paths.ts";
import { removePlantedCommondir } from "./protected.ts";
import { packageVersion, sandboxCommandText } from "./status.ts";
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
import { prepareRuntime, type SandboxRuntime } from "./wrapper.ts";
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

export interface ToolEvent {
  tool: string;
  input?: unknown;
  id?: string;
  agent?: string;
  sessionID?: string;
  status?: "completed" | "error";
  result?: { content?: unknown; output?: unknown; metadata?: unknown };
}

export interface ToolEditor {
  add(tool: Record<string, unknown>): void;
  update(id: string, update: (tool: { description: string }) => void): void;
}

export interface ToolContext {
  hook(
    name: "execute.before" | "execute.after",
    callback: (event: ToolEvent) => Promise<void> | void
  ): Promise<Registration>;
  transform?(callback: (editor: ToolEditor) => void): Promise<Registration>;
}

export interface PermissionContext extends Partial<PermissionApi> {
  hook(
    name: "evaluate",
    callback: (event: PermissionEvaluation) => Promise<void> | void
  ): Promise<Registration>;
}

export interface CommandContext {
  transform(
    callback: (editor: {
      add(command: {
        name: string;
        description?: string;
        execute(input: { sessionID?: string }): Promise<void>;
      }): void;
    }) => void
  ): Promise<Registration>;
}

export interface McpContext {
  transform(
    callback: (editor: {
      list(): ReadonlyArray<readonly [string, McpServerConfig]>;
      update(name: string, update: (config: McpServerConfig) => void): void;
    }) => void
  ): Promise<Registration>;
}

export interface SessionContext {
  synthetic(input: { sessionID: string; text: string; description?: string }): Promise<unknown>;
}

export interface V2Context {
  location?: { directory?: string };
  options?: unknown;
  permission?: PermissionContext;
  shell?: ShellContext;
  tool?: ToolContext;
  command?: CommandContext;
  mcp?: McpContext;
  session?: SessionContext;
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

export interface SandboxSeams {
  /** Clock for call tracking (tests). */
  now?: () => number;
}

export async function createSandbox(
  ctx: V2Context,
  options: SandboxOptions,
  seams: SandboxSeams = {}
): Promise<SandboxApp> {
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

  const state = newShellState(seams.now ?? Date.now);
  try {
    const registration = await ctx.shell.hook("create.before", async (event) => {
      // A command killed with SIGKILL skips the wrapper's own check.
      removePlantedCommondir(layout.workspace);
      const key = cwdKey(workspace, event.cwd);
      const match = state.calls.match(event.command, key);
      // Read-only agents fail closed while agent tracking is not available.
      const trackingFailed = options.readOnlyAgents.length > 0 && state.tracking !== "ok";
      const readOnly = match.readOnly || trackingFailed;
      const call = match.call;
      // A read-only shell never takes a grant a writable agent asked for.
      const grant = state.grants.take(event.command, key, readOnly);
      if (grant !== undefined) {
        if (call !== undefined) call.outcome = "escalated";
        trace("escalated", { level: grant.level, cwd: key, readOnly });
        audit("escalated", { level: grant.level, platform });
        if (grant.level === "host") return;
        resolveCwd(layout, event.cwd);
        if (grant.shell !== undefined) event.shell = grant.shell;
        return;
      }
      const unsandboxed = matchesUnsandboxed(event.command, options.unsandboxedCommands);
      if (unsandboxed !== undefined) {
        const patternIndex = options.unsandboxedCommands.indexOf(unsandboxed);
        if (call !== undefined) call.outcome = "unsandboxed";
        trace("unsandboxed", { patternIndex });
        audit("unsandboxed", { patternIndex });
        return;
      }
      // Fail here, before OpenCode spawns anything, with a readable reason.
      // The wrapper validates the real cwd again at execution time.
      const cwd = resolveCwd(layout, event.cwd);
      if (options.readOnlyAgents.length > 0 && !match.exact) {
        // Terminal shell or a command another plugin rewrote: decided by
        // stricter-wins, never by guessing the agent.
        trace("agent_unmatched", { cwd, readOnly, trackingFailed });
      }
      event.shell = readOnly
        ? await prepared.runtime.variant({ readOnly: true })
        : prepared.runtime.wrapper;
      if (call !== undefined) call.outcome = readOnly ? "readonly" : "sandboxed";
      trace("sandboxed", { cwd, network: networkLabel(options), platform, readOnly });
      audit("sandboxed", { platform, ...(readOnly ? { readOnly } : {}) });
    });
    const features = await installFeatures(ctx, options, layout, prepared.runtime, state, {
      platform,
      guardState: guard.state,
    });

    const toolGuard = guard.state === "policy" ? "enforce" : guard.state;
    const webfetch = webfetchLabel(options, guard.state);
    const wsl = wslName();
    const network = networkLabel(options);

    const uncovered = prepared.runtime.uncoveredPaths.length;
    if (uncovered > 0) audit("protected_gaps", { platform, count: uncovered });

    console.log(
      `[opencode-sandbox] ready (platform=${platform}, sandbox=${platform === "linux" ? "bwrap" : "seatbelt"}, ` +
        `network=${network}, mode=${options.mode}, toolGuard=${toolGuard}, escalation=${features.escalation}, ` +
        `webfetch=${webfetch}, workspace=${layout.workspace}` +
        `${wsl === undefined ? "" : `, wsl=${wsl}`}, ` +
        `protected=${layout.protectedPaths.length}${uncovered > 0 ? `, uncovered=${uncovered}` : ""}, ` +
        `denied=${layout.deniedPaths.length}, unsandboxed=${options.unsandboxedCommands.length}, ` +
        `readOnlyAgents=${features.readOnly}, mcp=${features.mcp})`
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
      uncoveredPaths: uncovered,
      deniedPaths: layout.deniedPaths.length,
      unsandboxedCommands: options.unsandboxedCommands.length,
      escalation: features.escalation,
      readOnlyAgents: features.readOnly,
      mcp: features.mcp,
      hints: features.hints,
      command: features.command,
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
      escalation: features.escalation,
      readOnlyAgents: features.readOnly,
      mcp: features.mcp,
    });

    return {
      dispose() {
        for (const dispose of features.disposers) dispose();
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

interface ShellState {
  /** Approved escalations; each lives only while its sandbox_escalate call runs. */
  grants: GrantStore;
  /** Agent shell calls in flight (execute.before → execute.after), by call ID. */
  calls: CallTracker;
  /** Whether the tool hooks that identify agents are registered. */
  tracking: "pending" | "ok" | "failed";
}

function newShellState(now: () => number): ShellState {
  return { grants: new GrantStore(), calls: new CallTracker(now), tracking: "pending" };
}

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const SHELL_NOTE_MARKER = "[opencode-sandbox]";

/** One or two sentences appended to the shell tool description. */
export function shellNote(options: SandboxOptions, escalation: boolean): string {
  const network =
    options.networkAllowlist.length > 0
      ? "network only reaches the trusted host allowlist"
      : options.network === "allow"
        ? "network is allowed"
        : "network is off";
  const next = escalation
    ? "If a command fails because of the sandbox, call sandbox_escalate (the user approves each call) instead of working around it."
    : "If a command fails because of the sandbox, tell the user instead of working around it.";
  return `${SHELL_NOTE_MARKER} Commands run in a sandbox: ${network}; writes outside the workspace and to protected config (.git/hooks, .opencode, opencode.json) fail. ${next}`;
}

interface Features {
  disposers: Array<() => void>;
  escalation: string;
  mcp: string;
  hints: boolean;
  command: boolean;
  /** Read-only agents as reported: none, the list, or fail-closed. */
  readOnly: string;
}

/**
 * Register the optional V2 features. Every step is independent: a host that
 * lacks a surface, or a registration error, only disables that feature.
 */
async function installFeatures(
  ctx: V2Context,
  options: SandboxOptions,
  layout: SandboxLayout,
  runtime: SandboxRuntime,
  state: ShellState,
  info: { platform: "linux" | "darwin"; guardState: string }
): Promise<Features> {
  const workspace = ctx.location?.directory ?? process.cwd();
  const disposers: Array<() => void> = [];
  const keep = (registration: Registration) =>
    disposers.push(() => disposeRegistration(registration));
  let hints = false;
  let command = false;
  let mcp = options.sandboxMcp ? "unavailable" : "off";

  // Correlate agent shell calls (agent, call ID) with create.before, and
  // append failure hints to sandboxed results.
  const hintPolicy: HintPolicy = {
    platform: info.platform,
    network: options.networkAllowlist.length > 0 ? "allowlist" : options.network,
    escalation: options.escalation,
  };
  let anonymous = 0;
  if (ctx.tool !== undefined) {
    try {
      keep(
        await ctx.tool.hook("execute.before", (event) => {
          if (!isShellTool(event.tool)) return;
          const input = event.input as { command?: unknown; workdir?: unknown } | undefined;
          if (typeof input?.command !== "string") return;
          const workdir = typeof input.workdir === "string" ? input.workdir : undefined;
          state.calls.add({
            // A call without an ID is kept until the safety expiry.
            id: event.id ?? `anonymous-${++anonymous}`,
            agent: event.agent,
            command: input.command,
            cwd: cwdKey(workspace, workdir),
            readOnly: event.agent !== undefined && options.readOnlyAgents.includes(event.agent),
          });
        })
      );
      keep(
        await ctx.tool.hook("execute.after", (event) => {
          if (!isShellTool(event.tool) || event.id === undefined) return;
          const call: ShellCall | undefined = state.calls.remove(event.id);
          const outcome = call?.outcome;
          if (outcome !== "sandboxed" && outcome !== "readonly") return;
          if (event.status !== "completed" || event.result === undefined) return;
          const { text, failed } = resultText(event.result);
          const hint = sandboxHint(text, failed, {
            ...hintPolicy,
            readOnly: outcome === "readonly",
          });
          if (hint === undefined) return;
          appendHint(event.result, hint);
          trace("hint", { outcome });
        })
      );
      hints = true;
      state.tracking = "ok";
    } catch (error) {
      console.error(`[opencode-sandbox] cannot register the shell tool hooks: ${errorText(error)}`);
    }
  }
  if (state.tracking !== "ok") {
    state.tracking = "failed";
    if (options.readOnlyAgents.length > 0) {
      // Without agent tracking a read-only agent cannot be told apart:
      // every shell gets the read-only wrapper.
      console.error(
        "[opencode-sandbox] readOnlyAgents: cannot identify agents (no tool hooks); every shell command runs with a read-only workspace"
      );
      audit("readonly_fail_closed", {});
      trace("readonly_fail_closed");
    }
  }
  const readOnlyLabel =
    options.readOnlyAgents.length === 0
      ? "none"
      : state.tracking === "ok"
        ? options.readOnlyAgents.join(",")
        : "fail-closed";

  // Escalation: never auto-approved. The evaluate hook turns any "allow"
  // (project rule, saved approval, default) into "ask"; deny stays deny.
  let escalation = options.escalation === "off" ? "off" : "unavailable";
  let forcedAsk = false;
  if (options.escalation !== "off" && ctx.permission?.assert !== undefined) {
    try {
      keep(
        await ctx.permission.hook("evaluate", (event) => {
          if (event.action === ESCALATE_ACTION && event.effect === "allow") event.effect = "ask";
        })
      );
      forcedAsk = true;
    } catch (error) {
      console.error(
        `[opencode-sandbox] cannot force approval for sandbox_escalate; the tool is disabled: ${errorText(error)}`
      );
    }
  }

  if (ctx.tool?.transform !== undefined) {
    const permission = ctx.permission;
    const canEscalate = forcedAsk && permission?.assert !== undefined;
    const execute = canEscalate
      ? createEscalateExecute({
          options,
          workspace,
          runtime,
          grants: state.grants,
          permission: permission as PermissionApi,
        })
      : undefined;
    try {
      keep(
        await ctx.tool.transform((editor) => {
          editor.update("shell", (tool) => {
            if (tool.description.includes(SHELL_NOTE_MARKER)) return;
            tool.description = `${tool.description}\n\n${shellNote(options, execute !== undefined)}`;
          });
          if (execute !== undefined) {
            editor.add({
              ...escalateToolInfo(options.escalation),
              execute: (input: unknown, context: ToolCallContext) => execute(input, context),
            });
          }
        })
      );
      if (execute !== undefined) escalation = options.escalation;
    } catch (error) {
      console.error(`[opencode-sandbox] cannot register the sandbox tools: ${errorText(error)}`);
    }
  }
  if (options.escalation !== "off" && escalation === "unavailable") {
    console.warn("[opencode-sandbox] sandbox_escalate is unavailable on this host");
  }

  if (options.sandboxMcp && ctx.mcp !== undefined) {
    const launcher = resolveLauncher();
    if (launcher === undefined) {
      console.error(
        "[opencode-sandbox] sandboxMcp: cannot resolve the opencode-sandbox CLI; MCP servers are left unwrapped"
      );
      audit("mcp_unwrapped", { reason: "cli" });
    } else {
      const exclude = new Set(options.sandboxMcpExclude);
      try {
        keep(
          await ctx.mcp.transform((editor) => {
            for (const [name, config] of editor.list()) {
              if (!shouldWrap(name, config, exclude, launcher.cli)) continue;
              const wrapped = wrapCommand(
                config.command,
                workspace,
                environmentNames(config.environment),
                launcher
              );
              editor.update(name, (value) => {
                value.command = wrapped;
              });
              trace("mcp_wrapped", { name });
            }
          })
        );
        mcp = "sandboxed";
      } catch (error) {
        console.error(
          `[opencode-sandbox] sandboxMcp: cannot wrap MCP servers: ${errorText(error)}`
        );
      }
    }
  }

  if (ctx.command !== undefined && ctx.session !== undefined) {
    const session = ctx.session;
    const live = () => ({
      version: packageVersion(),
      platform: info.platform,
      engine: info.platform === "linux" ? "bwrap" : "seatbelt",
      workspace: layout.workspace,
      mode: options.mode,
      network: networkLabel(options),
      escalation,
      toolGuard: info.guardState === "policy" ? "enforce" : info.guardState,
      webfetch: webfetchLabel(options, info.guardState as "policy"),
      protectedPaths: layout.protectedPaths.length,
      uncoveredPaths: runtime.uncoveredPaths.length,
      readOnlyAgents: readOnlyLabel,
      mcp,
    });
    try {
      keep(
        await ctx.command.transform((editor) => {
          editor.add({
            name: "sandbox",
            description: "Show the opencode-sandbox status and recent audit events",
            execute: async (input) => {
              if (typeof input.sessionID !== "string" || input.sessionID === "") return;
              // Same pattern as opencode-integrity/-hooks: the message is shown
              // in the transcript (resume: false would only queue it).
              await session.synthetic({
                sessionID: input.sessionID,
                text: sandboxCommandText(live()),
                description: "opencode-sandbox status",
              });
            },
          });
        })
      );
      command = true;
    } catch (error) {
      console.error(`[opencode-sandbox] cannot register /sandbox: ${errorText(error)}`);
    }
  }

  return { disposers, escalation, mcp, hints, command, readOnly: readOnlyLabel };
}
