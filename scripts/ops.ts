#!/usr/bin/env bun
/**
 * opencode-sandbox — operational CLI commands: `log` and `status`.
 */

import fs from "node:fs";
import path from "node:path";
import { auditFilePath, readAudit } from "../src/audit.ts";
import { webfetchLabel } from "../src/options.ts";
import { resolveLayout } from "../src/paths.ts";
import { resolveEffectiveOptions } from "../src/policy.ts";
import type { SandboxLayout } from "../src/types.ts";

export interface CommandResult {
  code: number;
  stdout: string;
  stderr: string;
}

function parseOptions(
  argv: readonly string[],
  allowed: ReadonlySet<string>
): {
  flags: Set<string>;
  values: Map<string, string>;
  error?: string;
  help: boolean;
} {
  const flags = new Set<string>();
  const values = new Map<string, string>();
  let help = false;
  for (let index = 0; index < argv.length; index++) {
    const item = argv[index] ?? "";
    if (item === "-h" || item === "--help") {
      help = true;
      continue;
    }
    if (item === "log" || item === "status") continue;
    const name =
      item.startsWith("--") && item.includes("=") ? item.slice(0, item.indexOf("=")) : item;
    if (!allowed.has(name)) return { flags, values, help, error: `unknown option: ${item}` };
    if (name === "--json" || name === "--raw") {
      flags.add(name);
      continue;
    }
    if (item.startsWith(`${name}=`)) {
      const value = item.slice(name.length + 1);
      if (value === "") return { flags, values, help, error: `${name} requires a value` };
      values.set(name, value);
      continue;
    }
    const next = argv[index + 1];
    if (next === undefined || next.startsWith("--")) {
      return { flags, values, help, error: `${name} requires a value` };
    }
    values.set(name, next);
    index++;
  }
  return { flags, values, help };
}

export async function logMain(argv: readonly string[]): Promise<CommandResult> {
  const parsed = parseOptions(argv, new Set(["--limit", "--json", "--raw"]));
  if (parsed.error !== undefined) {
    return { code: 2, stdout: "", stderr: `opencode-sandbox log: ${parsed.error}` };
  }
  if (parsed.help) {
    return {
      code: 0,
      stdout:
        "Usage: opencode-sandbox log [--limit N] [--json]\n\n" +
        "Show the tail of the redacted local audit log (no commands, URLs or secrets).\n",
      stderr: "",
    };
  }
  const limitText = parsed.values.get("--limit") ?? "20";
  if (!/^\d+$/.test(limitText) || Number(limitText) < 1 || Number(limitText) > 1000) {
    return { code: 2, stdout: "", stderr: "opencode-sandbox log: --limit must be 1..1000" };
  }
  const result = readAudit(Number(limitText));
  if (result.lines.length === 0) {
    return {
      code: 0,
      stdout: `no audit events yet (${result.path})\n`,
      stderr: "",
    };
  }
  if (parsed.flags.has("--json")) {
    const records = result.lines.flatMap((line) => {
      try {
        return [JSON.parse(line) as unknown];
      } catch {
        return [line];
      }
    });
    return { code: 0, stdout: `${JSON.stringify(records, null, 2)}\n`, stderr: "" };
  }
  if (parsed.flags.has("--raw")) {
    return { code: 0, stdout: `${result.lines.join("\n")}\n`, stderr: "" };
  }
  const lines = result.lines.map((line) => {
    try {
      const record = JSON.parse(line) as Record<string, unknown>;
      const ts = typeof record.ts === "string" ? record.ts : "";
      const event = typeof record.event === "string" ? record.event : "event";
      const details = Object.entries(record)
        .filter(([key]) => key !== "ts" && key !== "event")
        .map(([key, value]) => `${key}=${String(value)}`)
        .join(" ");
      return `${ts} ${event}${details === "" ? "" : ` ${details}`}`;
    } catch {
      return line;
    }
  });
  return {
    code: 0,
    stdout: `${lines.join("\n")}\n(${result.lines.length} of ${result.total} event(s); ${result.path})\n`,
    stderr: "",
  };
}

export interface StatusReport {
  version: string;
  platform: string;
  workspace: string;
  policyFiles: {
    project: { path: string; used: boolean; present: boolean; ignored: boolean; shadowed: boolean };
    user: { path: string; used: boolean; present: boolean; ignored: boolean; shadowed: boolean };
    system: { path: string; used: boolean; present: boolean; ignored: boolean; shadowed: boolean };
  };
  policy: {
    network: string;
    networkAllowlist: string[];
    mode: string;
    toolGuard: string;
    webfetch: string;
    webfetchAllowlist: string[];
    writablePaths: number;
    readablePaths: number;
    passEnv: number;
    deniedPaths: number;
    unsandboxedCommands: number;
  };
  layout?: { workspace: string; protected: number; denied: number; missingProtected: string[] };
  auditFile: string;
  warnings: string[];
  errors: string[];
  layoutError?: string;
}

export function statusReport(workspaceArg: string): StatusReport | { error: string } {
  let workspace: string;
  try {
    workspace = fs.realpathSync.native(path.resolve(workspaceArg));
    if (!fs.statSync(workspace).isDirectory())
      return { error: `workspace is not a directory: ${workspaceArg}` };
  } catch {
    return { error: `workspace is not a directory: ${workspaceArg}` };
  }
  const packageFile = path.resolve(import.meta.dir, "..", "package.json");
  let version = "unknown";
  try {
    version =
      (JSON.parse(fs.readFileSync(packageFile, "utf8")) as { version?: string }).version ?? version;
  } catch {
    // keep unknown
  }
  const resolved = resolveEffectiveOptions({}, workspace);
  let layout: SandboxLayout | undefined;
  let layoutError: string | undefined;
  try {
    layout = resolveLayout(workspace, resolved.options);
  } catch (error) {
    layoutError = error instanceof Error ? error.message : String(error);
  }
  const options = resolved.options;
  return {
    version,
    platform: process.platform,
    workspace,
    policyFiles: {
      project: resolved.project,
      user: resolved.user,
      system: resolved.system,
    },
    policy: {
      network:
        options.networkAllowlist.length > 0
          ? `allowlist(${options.networkAllowlist.length})`
          : options.network,
      networkAllowlist: options.networkAllowlist,
      mode: options.mode,
      toolGuard: options.toolGuard,
      webfetch: webfetchLabel(options, options.toolGuard === "enforce" ? "enforce" : "off"),
      webfetchAllowlist: options.webfetchAllowlist,
      writablePaths: options.writablePaths.length,
      readablePaths: options.readablePaths.length,
      passEnv: options.passEnv.length,
      deniedPaths: options.deniedPaths.length,
      unsandboxedCommands: options.unsandboxedCommands.length,
    },
    layout:
      layout === undefined
        ? undefined
        : {
            workspace: layout.workspace,
            protected: layout.protectedPaths.length,
            denied: layout.deniedPaths.length,
            missingProtected: layout.protectedPaths.filter((target) => !fs.existsSync(target)),
          },
    auditFile: auditFilePath(),
    warnings: resolved.warnings,
    errors: resolved.errors,
    layoutError,
  };
}

export async function statusMain(argv: readonly string[]): Promise<CommandResult> {
  const parsed = parseOptions(argv, new Set(["--workspace", "--json"]));
  if (parsed.error !== undefined) {
    return { code: 2, stdout: "", stderr: `opencode-sandbox status: ${parsed.error}` };
  }
  if (parsed.help) {
    return {
      code: 0,
      stdout: "Usage: opencode-sandbox status [--workspace DIR] [--json]\n",
      stderr: "",
    };
  }
  const report = statusReport(parsed.values.get("--workspace") ?? process.cwd());
  if ("error" in report) {
    return { code: 2, stdout: "", stderr: `opencode-sandbox status: ${report.error}` };
  }
  if (parsed.flags.has("--json")) {
    return { code: 0, stdout: `${JSON.stringify(report, null, 2)}\n`, stderr: "" };
  }
  const source = (state: {
    used: boolean;
    present: boolean;
    ignored: boolean;
    shadowed: boolean;
  }): string =>
    state.used
      ? "active"
      : state.ignored
        ? "ignored (system policy invalid)"
        : state.shadowed
          ? "shadowed by project policy"
          : state.present
            ? "invalid"
            : "absent";
  const lines = [
    `opencode-sandbox status ${report.version}`,
    `platform: ${report.platform}`,
    `workspace: ${report.workspace}`,
    `project policy: ${report.policyFiles.project.path} (${source(report.policyFiles.project)})`,
    `user policy: ${report.policyFiles.user.path} (${source(report.policyFiles.user)})`,
    `system policy: ${report.policyFiles.system.path} (${source(report.policyFiles.system)})`,
    `effective: network=${report.policy.network}, mode=${report.policy.mode}, ` +
      `toolGuard=${report.policy.toolGuard}, webfetch=${report.policy.webfetch}`,
  ];
  if (report.policy.networkAllowlist.length > 0) {
    lines.push(`networkAllowlist: ${report.policy.networkAllowlist.join(", ")}`);
  }
  lines.push(
    `mounts: writable=${report.policy.writablePaths}, readable=${report.policy.readablePaths}, ` +
      `passEnv=${report.policy.passEnv}, denied=${report.policy.deniedPaths}, ` +
      `unsandboxed=${report.policy.unsandboxedCommands}`
  );
  if (report.layout !== undefined) {
    lines.push(
      `layout: protected=${report.layout.protected}, denied=${report.layout.denied}` +
        (report.layout.missingProtected.length > 0
          ? `, missingProtected=${report.layout.missingProtected.length}`
          : "")
    );
    if (report.layout.missingProtected.length > 0 && report.platform === "linux") {
      lines.push(
        "  note: at startup the plugin creates inert placeholders for missing OpenCode config, agent/editor and hook directories and Git internals; see README for the rest"
      );
    }
  }
  lines.push(`audit log: ${report.auditFile}`);
  for (const warning of report.warnings) lines.push(`warning: ${warning}`);
  for (const error of report.errors) lines.push(`error: ${error}`);
  if (report.layoutError !== undefined) lines.push(`layout error: ${report.layoutError}`);
  lines.push(
    report.layoutError === undefined && report.errors.length === 0
      ? "result: policy valid (run `opencode-sandbox doctor` for the live sandbox probe)"
      : "result: action needed (see errors above)"
  );
  return {
    code: report.layoutError === undefined && report.errors.length === 0 ? 0 : 1,
    stdout: `${lines.join("\n")}\n`,
    stderr: "",
  };
}
