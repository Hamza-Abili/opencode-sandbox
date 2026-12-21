/**
 * opencode-sandbox — OpenCode V1 adapter.
 *
 * V1 has no shell-executable hook. The only supported integration point is
 * `tool.execute.before`, which can rewrite the command string. The command is
 * therefore rewritten to invoke the same generated wrapper:
 *
 *   wrapper -c '<original command>'
 *
 * The sandbox boundary is identical, and the wrapper re-validates the real
 * working directory. The one V1 limitation is that OpenCode V1 parses the
 * rewritten string for its permission rules and records it in history; V2
 * keeps both on the original command. Use V2 when permission-rule fidelity
 * matters.
 */

import fs from "node:fs";
import { isShellTool, networkLabel } from "./app.ts";
import { audit } from "./audit.ts";
import { matchesUnsandboxed } from "./escape.ts";
import { webfetchLabel } from "./options.ts";
import { resolveCwd, resolveLayout } from "./paths.ts";
import { logPolicy, resolveEffectiveOptions } from "./policy.ts";
import { shellQuote } from "./quote.ts";
import { createToolPolicy, guardToolInput, isGuardedTool } from "./tool-policy.ts";
import { trace } from "./trace.ts";
import type { SandboxLayout, SandboxOptions } from "./types.ts";
import { prepareRuntime } from "./wrapper.ts";
import { wslName } from "./wsl.ts";

export interface V1PluginInput {
  directory?: unknown;
  worktree?: unknown;
}

export interface V1ToolBeforeInput {
  tool: string;
  sessionID: string;
  callID: string;
}

export interface V1ToolBeforeOutput {
  args: unknown;
}

export interface V1Hooks {
  "tool.execute.before"?: (input: V1ToolBeforeInput, output: V1ToolBeforeOutput) => Promise<void>;
  dispose?: () => Promise<void>;
}

function commandArgs(output: V1ToolBeforeOutput): {
  command?: string;
  workdir?: string;
} {
  const value = output.args;
  if (typeof value !== "object" || value === null) return {};
  const record = value as { command?: unknown; workdir?: unknown };
  return {
    command: typeof record.command === "string" ? record.command : undefined,
    workdir: typeof record.workdir === "string" ? record.workdir : undefined,
  };
}

function blocking(reason: string, blockTools: boolean): V1Hooks {
  const scope = blockTools ? "shell commands and guarded tools" : "shell commands";
  const message = `[opencode-sandbox] ${reason}; refusing to run ${scope} (mode=enforce)`;
  console.error(message);
  return {
    "tool.execute.before": async (input) => {
      if (isShellTool(input.tool) || (blockTools && isGuardedTool(input.tool))) {
        throw new Error(message);
      }
    },
  };
}

/** Build the V1 hook object. Exported for tests; `index.ts` wires it. */
export async function createLegacyServer(
  input: V1PluginInput,
  rawOptions?: unknown
): Promise<V1Hooks> {
  // `directory` is the project the user opened; `worktree` can be `/` for a
  // project that is not inside a git repository. Prefer the former.
  const workspace =
    typeof input.directory === "string"
      ? input.directory
      : typeof input.worktree === "string"
        ? input.worktree
        : process.cwd();
  const parsed = resolveEffectiveOptions(rawOptions, workspace);
  logPolicy(parsed);
  const options: SandboxOptions = parsed.options;

  let layout: SandboxLayout;
  try {
    layout = resolveLayout(workspace, options);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    if (options.mode === "permissive") {
      console.warn(
        `[opencode-sandbox] ${reason}; mode=permissive, running shell commands unsandboxed`
      );
      return {};
    }
    return blocking(reason, options.toolGuard === "enforce");
  }

  if (process.platform !== "linux" && process.platform !== "darwin") {
    const reason =
      process.platform === "win32"
        ? "unsupported platform win32; run OpenCode inside WSL2 (see README)"
        : `unsupported platform ${process.platform}`;
    if (options.mode === "permissive") {
      console.warn(
        `[opencode-sandbox] ${reason}; mode=permissive, running shell commands unsandboxed`
      );
      return {};
    }
    return blocking(reason, options.toolGuard === "enforce");
  }

  const prepared = await prepareRuntime(process.platform, layout, options);
  if (!prepared.ok) {
    if (options.mode === "permissive") {
      console.warn(
        `[opencode-sandbox] ${prepared.reason}; mode=permissive, running shell commands unsandboxed`
      );
      return {};
    }
    return blocking(prepared.reason, options.toolGuard === "enforce");
  }

  let policy: ReturnType<typeof createToolPolicy> | undefined;
  let policyError: string | undefined;
  if (options.toolGuard === "enforce") {
    try {
      policy = createToolPolicy(layout, options, process.platform, layout.workspace, (action) => {
        audit("tool_denied", { action, generation: "v1" });
      });
    } catch (error) {
      policyError = error instanceof Error ? error.message : String(error);
      console.error(`[opencode-sandbox] cannot build the tool policy: ${policyError}`);
    }
  }
  const prefix = `${shellQuote(prepared.runtime.wrapper)} -c `;
  const wrappedCalls = new Map<string, string>();
  const remember = (callID: string, command: string) => {
    if (callID === "") return;
    if (!wrappedCalls.has(callID) && wrappedCalls.size >= 10_000) {
      const oldest = wrappedCalls.keys().next().value;
      if (oldest !== undefined) wrappedCalls.delete(oldest);
    }
    wrappedCalls.set(callID, command);
  };
  const hooks: V1Hooks = {
    "tool.execute.before": async (toolInput, output) => {
      if (isShellTool(toolInput.tool)) {
        const args = commandArgs(output);
        if (args.command === undefined || args.command === "") return;
        const previous = toolInput.callID === "" ? undefined : wrappedCalls.get(toolInput.callID);
        // A genuine replay has both the same call ID and the same command.
        // A call ID is not a capability: a fresh command under an old ID is
        // wrapped (or refused when it claims to be a wrapper).
        if (previous !== undefined && args.command === previous) return;
        // V1 history records the wrapped command. An agent can copy that
        // string and append a host command; never trust a caller-supplied
        // "already wrapped" string.
        if (args.command.startsWith(prefix)) {
          throw new Error(
            "[opencode-sandbox] refusing a command that claims to be a sandbox wrapper"
          );
        }
        const unsandboxed = matchesUnsandboxed(args.command, options.unsandboxedCommands);
        if (unsandboxed !== undefined) {
          const patternIndex = options.unsandboxedCommands.indexOf(unsandboxed);
          trace("unsandboxed-v1", { patternIndex });
          audit("unsandboxed", { patternIndex, generation: "v1" });
          remember(toolInput.callID, args.command);
          return;
        }
        if (args.workdir !== undefined) resolveCwd(layout, args.workdir);
        const record = output.args as { command: string };
        const wrapped = `${prefix}${shellQuote(args.command)}`;
        record.command = wrapped;
        remember(toolInput.callID, wrapped);
        trace("sandboxed-v1", { tool: toolInput.tool, workdir: args.workdir });
        audit("sandboxed", { generation: "v1" });
        return;
      }
      if (policy !== undefined) {
        guardToolInput(toolInput.tool, output.args, policy);
      } else if (policyError !== undefined && isGuardedTool(toolInput.tool)) {
        throw new Error(
          `[opencode-sandbox] tool policy unavailable (${policyError}); refusing guarded tools`
        );
      }
    },
    dispose: async () => {
      wrappedCalls.clear();
      prepared.runtime.dispose();
      trace("dispose-v1");
    },
  };

  const toolGuardLabel =
    policy !== undefined ? "enforce" : policyError !== undefined ? "blocked" : options.toolGuard;
  const webfetch = webfetchLabel(
    options,
    policy !== undefined ? "enforce" : policyError !== undefined ? "blocked" : "off"
  );
  const wsl = wslName();
  const network = networkLabel(options);
  if (process.platform === "linux") {
    const missing = layout.protectedPaths.filter((target) => !fs.existsSync(target));
    if (missing.length > 0) {
      console.warn(
        `[opencode-sandbox] warning: ${missing.length} protected workspace path(s) do not exist yet; ` +
          "bubblewrap cannot bind a missing path read-only (see README, Linux missing paths)."
      );
      audit("protected_gaps", {
        platform: process.platform,
        count: missing.length,
        generation: "v1",
      });
    }
  }
  console.log(
    `[opencode-sandbox] ready v1 (platform=${process.platform}, ` +
      `sandbox=${process.platform === "linux" ? "bwrap" : "seatbelt"}, ` +
      `network=${network}, mode=${options.mode}, toolGuard=${toolGuardLabel}, ` +
      `webfetch=${webfetch}, workspace=${layout.workspace}` +
      `${wsl === undefined ? "" : `, wsl=${wsl}`}, ` +
      `protected=${layout.protectedPaths.length}, denied=${layout.deniedPaths.length}, ` +
      `unsandboxed=${options.unsandboxedCommands.length})`
  );
  trace("ready-v1", {
    platform: process.platform,
    binary: prepared.runtime.binary,
    network,
    networkAllowlist: options.networkAllowlist.length,
    mode: options.mode,
    toolGuard: toolGuardLabel,
    webfetch,
    webfetchAllowlist: options.webfetchAllowlist.length,
    workspace: layout.workspace,
    protectedPaths: layout.protectedPaths.length,
    deniedPaths: layout.deniedPaths.length,
    unsandboxedCommands: options.unsandboxedCommands.length,
  });
  audit("ready", {
    platform: process.platform,
    sandbox: process.platform === "linux" ? "bwrap" : "seatbelt",
    network,
    networkAllowlist: options.networkAllowlist.length,
    mode: options.mode,
    toolGuard: toolGuardLabel,
    webfetch,
    protectedPaths: layout.protectedPaths.length,
    deniedPaths: layout.deniedPaths.length,
    unsandboxedCommands: options.unsandboxedCommands.length,
    generation: "v1",
  });
  return hooks;
}
