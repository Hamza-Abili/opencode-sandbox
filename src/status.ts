/**
 * opencode-sandbox — status report shared by the `status` CLI and the V2
 * `/sandbox` command. Reads the trusted policy and layout; never probes.
 */

import fs from "node:fs";
import path from "node:path";
import { auditFilePath, formatAuditLine, readAudit } from "./audit.ts";
import { webfetchLabel } from "./options.ts";
import { resolveLayout } from "./paths.ts";
import { resolveEffectiveOptions } from "./policy.ts";
import type { SandboxLayout } from "./types.ts";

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
    escalation: string;
    readOnlyAgents: string[];
    sandboxMcp: boolean;
    sandboxMcpExclude: number;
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
  const version = packageVersion();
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
      escalation: options.escalation,
      readOnlyAgents: options.readOnlyAgents,
      sandboxMcp: options.sandboxMcp,
      sandboxMcpExclude: options.sandboxMcpExclude.length,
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

/** What the running plugin instance actually installed (V2). */
export interface LiveStatus {
  version: string;
  platform: string;
  engine: string;
  workspace: string;
  mode: string;
  network: string;
  escalation: string;
  toolGuard: string;
  webfetch: string;
  protectedPaths: number;
  uncoveredPaths: number;
  /** none, the agent list, or fail-closed (agents cannot be identified). */
  readOnlyAgents: string;
  mcp: string;
}

function policySource(report: StatusReport): string {
  const files = report.policyFiles;
  if (files.project.used) return files.project.path;
  if (files.user.used) return files.user.path;
  if (files.system.used) return files.system.path;
  return "defaults (no trusted policy file)";
}

/** Text for the `/sandbox` command: live state, policy source, recent audit events. */
export function sandboxCommandText(live: LiveStatus, auditLimit = 5): string {
  const report = statusReport(live.workspace);
  const lines = [
    `opencode-sandbox ${live.version}: ${live.engine} on ${live.platform}, mode=${live.mode}`,
    `workspace: ${live.workspace}`,
    `network=${live.network}, escalation=${live.escalation}, toolGuard=${live.toolGuard}, webfetch=${live.webfetch}`,
    `protected=${live.protectedPaths}${live.uncoveredPaths > 0 ? `, uncovered=${live.uncoveredPaths}` : ""}, ` +
      `readOnlyAgents=${live.readOnlyAgents}, mcp=${live.mcp}`,
  ];
  if ("error" in report) lines.push(`policy: ${report.error}`);
  else {
    lines.push(`policy: ${policySource(report)}`);
    for (const error of report.errors) lines.push(`error: ${error}`);
    for (const warning of report.warnings) lines.push(`warning: ${warning}`);
  }
  const recent = readAudit(auditLimit);
  if (recent.lines.length > 0) {
    lines.push("recent audit events:");
    for (const line of recent.lines) lines.push(`  ${formatAuditLine(line)}`);
  }
  return lines.join("\n");
}

export function packageVersion(): string {
  try {
    const file = path.resolve(import.meta.dir, "..", "package.json");
    return (JSON.parse(fs.readFileSync(file, "utf8")) as { version?: string }).version ?? "unknown";
  } catch {
    return "unknown";
  }
}
