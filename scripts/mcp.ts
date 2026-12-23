#!/usr/bin/env bun
/**
 * opencode-sandbox mcp — run a stdio MCP server inside the OS sandbox.
 *
 * MCP servers configured as local stdio commands run outside OpenCode's shell
 * service and therefore outside the plugin's shell boundary. This wrapper
 * launches such a server through the same generated bwrap/Seatbelt wrapper
 * and trusted policy, inheriting stdin/stdout so the MCP protocol is untouched.
 *
 * Usage:
 *   opencode-sandbox mcp [--workspace DIR] [--env NAME]... -- <command> [args...]
 *
 * `--env NAME` passes that variable from this process into the sandbox (the
 * sandbox otherwise clears the environment); the plugin's `sandboxMcp`
 * wrapping uses it for the server's configured `environment`.
 *
 * Fail-closed: if the sandbox or policy layout cannot be built, the server is
 * not started. Diagnostics go to stderr only; stdout belongs to the protocol.
 */

import fs from "node:fs";
import path from "node:path";
import { networkLabel } from "../src/app.ts";
import { audit } from "../src/audit.ts";
import { resolveLayout } from "../src/paths.ts";
import { resolveEffectiveOptions } from "../src/policy.ts";
import { shellJoin } from "../src/quote.ts";
import type { SandboxLayout } from "../src/types.ts";
import { prepareRuntime } from "../src/wrapper.ts";

export interface McpArgs {
  workspace: string;
  env: string[];
  command: string[];
  help: boolean;
}

function usage(): string {
  return [
    "Usage: opencode-sandbox mcp [--workspace DIR] [--env NAME]... -- <command> [args...]",
    "",
    "Run a stdio MCP server inside the same bwrap/Seatbelt sandbox used for",
    "shell commands, using the trusted policy for --workspace (default: cwd).",
    "Stdin/stdout pass through unchanged; diagnostics go to stderr.",
    "--env NAME passes one variable of this process into the sandbox.",
    "",
    "Example OpenCode config:",
    '  "mcp": { "fs": { "type": "local",',
    '    "command": ["bunx", "--bun", "@hamzaabili/opencode-sandbox", "mcp", "--",',
    '                "npx", "-y", "@modelcontextprotocol/server-filesystem", "."] } }',
  ].join("\n");
}

export function parseMcpArgs(argv: readonly string[]): McpArgs {
  let workspace = process.cwd();
  const env: string[] = [];
  let help = false;
  let index = 0;
  while (index < argv.length) {
    const value = argv[index] ?? "";
    if (value === "mcp" && index === 0) {
      index++;
      continue;
    }
    if (value === "--") {
      index++;
      break;
    }
    if (value === "-h" || value === "--help") {
      help = true;
      index++;
      continue;
    }
    if (value === "--workspace") {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) {
        throw new Error("--workspace requires a directory");
      }
      workspace = next;
      index += 2;
      continue;
    }
    if (value === "--env") {
      const next = argv[index + 1];
      if (next === undefined || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(next)) {
        throw new Error("--env requires a variable name");
      }
      env.push(next);
      index += 2;
      continue;
    }
    if (value.startsWith("--workspace=")) {
      const next = value.slice("--workspace=".length);
      if (next === "") throw new Error("--workspace requires a directory");
      workspace = next;
      index++;
      continue;
    }
    throw new Error(`unknown option: ${value} (put the server command after --)`);
  }
  const command = argv.slice(index);
  if (!help && command.length === 0) {
    throw new Error("missing server command after --");
  }
  return { workspace, env, command, help };
}

export async function mcpMain(argv: readonly string[]): Promise<number> {
  let args: McpArgs;
  try {
    args = parseMcpArgs(argv);
  } catch (error) {
    console.error(
      `opencode-sandbox mcp: ${error instanceof Error ? error.message : String(error)}`
    );
    console.error(usage());
    return 2;
  }
  if (args.help) {
    console.error(usage());
    return 0;
  }

  let workspace: string;
  try {
    workspace = fs.realpathSync.native(path.resolve(args.workspace));
    if (!fs.statSync(workspace).isDirectory()) {
      throw new Error("not a directory");
    }
  } catch {
    console.error(`opencode-sandbox mcp: workspace is not a directory: ${args.workspace}`);
    return 2;
  }

  const policy = resolveEffectiveOptions({}, workspace);
  for (const error of policy.errors) {
    console.error(`opencode-sandbox mcp: policy: ${error}`);
  }
  for (const warning of policy.warnings) {
    console.error(`opencode-sandbox mcp: policy: ${warning}`);
  }

  let layout: SandboxLayout;
  try {
    layout = resolveLayout(workspace, policy.options);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`opencode-sandbox mcp: ${message}`);
    audit("mcp_unavailable", { stage: "layout" });
    return 1;
  }

  const platform = process.platform === "darwin" ? "darwin" : "linux";
  if (process.platform !== "linux" && process.platform !== "darwin") {
    console.error(
      process.platform === "win32"
        ? "opencode-sandbox mcp: unsupported platform win32; run OpenCode inside WSL2"
        : `opencode-sandbox mcp: unsupported platform ${process.platform}`
    );
    audit("mcp_unavailable", { stage: "platform" });
    return 1;
  }

  // Reserved keys (HOME, PATH, ...) stay sandbox-controlled in the profile.
  const options =
    args.env.length === 0
      ? policy.options
      : { ...policy.options, passEnv: [...new Set([...policy.options.passEnv, ...args.env])] };
  const prepared = await prepareRuntime(platform, layout, options);
  if (!prepared.ok) {
    console.error(`opencode-sandbox mcp: ${prepared.reason}; refusing to start the MCP server`);
    audit("mcp_unavailable", { stage: "runtime" });
    return 1;
  }
  const runtime = prepared.runtime;
  const network = networkLabel(policy.options);
  audit("mcp_ready", {
    platform,
    network,
    networkAllowlist: policy.options.networkAllowlist.length,
  });

  const commandText = shellJoin(args.command);
  try {
    const child = Bun.spawn({
      cmd: [runtime.wrapper, "-c", commandText],
      cwd: workspace,
      env: process.env,
      stdin: "inherit",
      stdout: "inherit",
      stderr: "inherit",
    });

    const signals: Array<[NodeJS.Signals, number]> = [
      ["SIGINT", 2],
      ["SIGTERM", 15],
      ["SIGHUP", 1],
    ];
    const handlers = new Map<NodeJS.Signals, () => void>();
    let signalCode: number | undefined;
    for (const [signal, number] of signals) {
      const handler = () => {
        signalCode = 128 + number;
        // On Linux in a repository the wrapper runs bubblewrap in the
        // foreground and defers its own signal trap until bwrap exits, so
        // signal bwrap (its direct children) too; then the trap removes a
        // planted .git/commondir and the wrapper exits 128+n.
        for (const pid of [...childPids(child.pid), child.pid]) {
          try {
            process.kill(pid, signal);
          } catch {
            // already exited
          }
        }
      };
      handlers.set(signal, handler);
      process.on(signal, handler);
    }

    try {
      const code = await child.exited;
      if (signalCode !== undefined) return signalCode;
      return code ?? 1;
    } finally {
      for (const [signal, handler] of handlers) process.off(signal, handler);
    }
  } catch (error) {
    console.error(
      `opencode-sandbox mcp: failed to start server: ${error instanceof Error ? error.message : String(error)}`
    );
    audit("mcp_unavailable", { stage: "spawn" });
    return 1;
  } finally {
    runtime.dispose();
  }
}

/** Direct children of a process (Linux /proc); empty elsewhere. */
function childPids(pid: number): number[] {
  try {
    return fs
      .readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8")
      .trim()
      .split(/\s+/)
      .filter((item) => /^\d+$/.test(item))
      .map(Number);
  } catch {
    return [];
  }
}
