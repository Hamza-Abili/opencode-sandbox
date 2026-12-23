/**
 * opencode-sandbox — opt-in sandboxing of local MCP servers (V2).
 *
 * With the trusted `sandboxMcp: true`, every enabled local (stdio) MCP server
 * that is not excluded is started through this package's own
 * `opencode-sandbox mcp --workspace <dir> -- <command...>` CLI, so it runs in
 * the same bwrap/Seatbelt sandbox and trusted policy as shell commands.
 * Remote servers are untouched; wrapping is idempotent.
 */

import fs from "node:fs";
import path from "node:path";

export const CLI_PATH = path.resolve(import.meta.dir, "..", "scripts", "cli.ts");
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

export interface McpServerConfig {
  type?: unknown;
  command?: unknown;
  environment?: unknown;
  disabled?: unknown;
  enabled?: unknown;
}

export interface Launcher {
  /** Absolute runtime (bun, or the OpenCode binary with BUN_BE_BUN=1). */
  execPath: string;
  /** True when execPath must run as bun through `BUN_BE_BUN=1`. */
  bunBeBun: boolean;
  cli: string;
}

/**
 * The runtime that runs the CLI. Inside the OpenCode binary `process.execPath`
 * is OpenCode itself; `BUN_BE_BUN=1` makes it behave as bun, like the proxy
 * bridge. Returns undefined when the CLI is not on disk.
 */
export function resolveLauncher(cli = CLI_PATH): Launcher | undefined {
  if (!fs.existsSync(cli)) return undefined;
  let execPath: string;
  try {
    execPath = fs.realpathSync.native(process.execPath);
  } catch {
    return undefined;
  }
  const base = path.basename(execPath);
  return { execPath, bunBeBun: base !== "bun" && base !== "bun.exe", cli };
}

const PACKAGE = "@hamzaabili/opencode-sandbox";

/**
 * True only for the launcher prefix this plugin produces
 * (`[/usr/bin/env BUN_BE_BUN=1] <runtime> <cli> mcp`) and the documented
 * `opencode-sandbox mcp`, `bunx [--bun] <package>[@v] mcp` and
 * `npx [-y] <package>[@v] mcp` forms. "opencode-sandbox" and "mcp" appearing
 * later in the arguments (for example `bash -c '<x>' opencode-sandbox mcp`)
 * do not count.
 */
export function isWrapped(command: readonly string[], cli = CLI_PATH): boolean {
  let tokens = [...command];
  if (tokens[0] === "/usr/bin/env" && tokens[1] === "BUN_BE_BUN=1") tokens = tokens.slice(2);
  if (tokens[1] === cli && tokens[2] === "mcp") return true;
  if (tokens[0] === "opencode-sandbox" && tokens[1] === "mcp") return true;
  if (tokens[0] === "bunx" || tokens[0] === "npx") {
    let index = 1;
    while (tokens[index] === "--bun" || tokens[index] === "-y" || tokens[index] === "--yes") {
      index++;
    }
    const name = tokens[index] ?? "";
    const isPackage = name === PACKAGE || name.startsWith(`${PACKAGE}@`);
    return isPackage && tokens[index + 1] === "mcp";
  }
  return false;
}

/** Names of the configured server environment, passed into the sandbox. */
export function environmentNames(environment: unknown): string[] {
  if (typeof environment !== "object" || environment === null) return [];
  return Object.keys(environment).filter((name) => ENV_NAME.test(name));
}

export function wrapCommand(
  command: readonly string[],
  workspace: string,
  envNames: readonly string[],
  launcher: Launcher
): string[] {
  const runtime = launcher.bunBeBun
    ? ["/usr/bin/env", "BUN_BE_BUN=1", launcher.execPath]
    : [launcher.execPath];
  const env = envNames.flatMap((name) => ["--env", name]);
  return [...runtime, launcher.cli, "mcp", "--workspace", workspace, ...env, "--", ...command];
}

/** Whether a server should be wrapped: enabled, local, not excluded, not yet wrapped. */
export function shouldWrap(
  name: string,
  config: McpServerConfig,
  exclude: ReadonlySet<string>,
  cli = CLI_PATH
): config is McpServerConfig & { command: string[] } {
  if (config.type !== "local") return false;
  if (config.disabled === true || config.enabled === false) return false;
  if (exclude.has(name)) return false;
  if (
    !Array.isArray(config.command) ||
    config.command.length === 0 ||
    !config.command.every((token) => typeof token === "string")
  ) {
    return false;
  }
  return !isWrapped(config.command as string[], cli);
}
