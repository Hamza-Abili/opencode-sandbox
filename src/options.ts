/**
 * opencode-sandbox — option resolution.
 *
 * Malformed values fall back to secure defaults. Security-sensitive options
 * record an error instead of silently widening the policy: callers that can
 * keep running (the plugin setup) log it and keep the fail-closed fallback;
 * `parseOptions` remains the strict form for tests and embedders.
 */

import fs from "node:fs";
import path from "node:path";
import { normalizeUnsandboxedPattern } from "./escape.ts";
import { normalizeNetworkPattern } from "./network.ts";
import {
  DEFAULT_OPTIONS,
  type EscalationLevel,
  type SandboxOptions,
  type ToolGuardMode,
  type WebFetchMode,
} from "./types.ts";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
/** Agent IDs and MCP server names: printable, no whitespace, bounded. */
const NAME = /^[A-Za-z0-9_.:@/-]{1,100}$/;

const ESCALATION_RANK: Record<EscalationLevel, number> = { off: 0, network: 1, host: 2 };

/** The lower (stricter) of two escalation levels. */
export function lowerEscalation(left: EscalationLevel, right: EscalationLevel): EscalationLevel {
  return ESCALATION_RANK[left] <= ESCALATION_RANK[right] ? left : right;
}

/** True when `requested` is at or below the `allowed` level (and not off). */
export function escalationAllows(allowed: EscalationLevel, requested: EscalationLevel): boolean {
  return requested !== "off" && ESCALATION_RANK[requested] <= ESCALATION_RANK[allowed];
}

function nameList(
  record: Record<string, unknown>,
  key: "readOnlyAgents" | "sandboxMcpExclude",
  errors: string[]
): string[] {
  const value = record[key];
  if (value === undefined) return [];
  const entries = stringList(value);
  if (entries === undefined || !entries.every((entry) => NAME.test(entry))) {
    errors.push(`${key} must be an array of names`);
    return [];
  }
  return [...new Set(entries)];
}

function stringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) return undefined;
  return value as string[];
}

/**
 * Normalize a webfetch host entry. Accepts `example.com`, `*.example.com` and
 * `.example.com` (the last two both mean apex plus subdomains). Returns
 * undefined for anything that is not a plain hostname pattern.
 */
export function normalizeHostPattern(value: string): string | undefined {
  let entry = value.trim().toLowerCase();
  if (entry.endsWith(".")) entry = entry.slice(0, -1);
  if (entry === "") return undefined;

  let wildcard = false;
  if (entry.startsWith("*.")) {
    wildcard = true;
    entry = entry.slice(2);
  } else if (entry.startsWith(".")) {
    wildcard = true;
    entry = entry.slice(1);
  }

  const labels = entry.split(".");
  if (labels.length === 0 || !labels.every((label) => HOST_LABEL.test(label))) return undefined;
  return wildcard ? `*.${entry}` : entry;
}

export function expandPath(value: string, cwd: string): string {
  if (value === "~") return process.env.HOME ?? value;
  if (value.startsWith("~/")) return path.join(process.env.HOME ?? "", value.slice(2));
  return path.isAbsolute(value) ? path.normalize(value) : path.resolve(cwd, value);
}

function defaultShell(): string {
  if (fs.existsSync("/bin/bash")) return "/bin/bash";
  if (fs.existsSync("/bin/sh")) return "/bin/sh";
  return DEFAULT_OPTIONS.shell;
}

export interface ParsedOptions {
  options: SandboxOptions;
  errors: string[];
  /** Options explicitly present in the input; used to tighten trusted policy. */
  present: ReadonlySet<keyof SandboxOptions>;
}

/**
 * Parse options without throwing. Invalid security-sensitive values produce an
 * error and a fail-closed fallback so the caller can keep the shell sandbox
 * installed instead of disabling the plugin.
 */
export function parseOptionsSafe(raw: unknown, cwd: string): ParsedOptions {
  const record = isRecord(raw) ? raw : {};
  const errors: string[] = [];
  const present = new Set<keyof SandboxOptions>();

  const writable = new Set<string>();
  if (record.writablePaths !== undefined) present.add("writablePaths");
  const writableValues = record.writablePaths === undefined ? [] : stringList(record.writablePaths);
  if (writableValues === undefined) {
    errors.push("writablePaths must be an array of strings");
  } else {
    for (const value of writableValues) {
      const expanded = expandPath(value, cwd);
      if (expanded !== "/") writable.add(expanded);
    }
  }

  const readable = new Set<string>();
  if (record.readablePaths !== undefined) present.add("readablePaths");
  const readableValues = record.readablePaths === undefined ? [] : stringList(record.readablePaths);
  if (readableValues === undefined) {
    errors.push("readablePaths must be an array of strings");
  } else {
    for (const value of readableValues) {
      const expanded = expandPath(value, cwd);
      if (expanded !== "/") readable.add(expanded);
    }
  }

  const passEnv = new Set<string>();
  if (record.passEnv !== undefined) present.add("passEnv");
  const passEnvValues = record.passEnv === undefined ? [] : stringList(record.passEnv);
  if (passEnvValues === undefined) {
    errors.push("passEnv must be an array of strings");
  } else {
    for (const key of passEnvValues) {
      if (ENV_NAME.test(key)) passEnv.add(key);
    }
  }

  const deniedPaths = new Set<string>();
  if (record.deniedPaths !== undefined) present.add("deniedPaths");
  const deniedValues = record.deniedPaths === undefined ? [] : stringList(record.deniedPaths);
  if (deniedValues === undefined) {
    errors.push("deniedPaths must be an array of strings");
  } else {
    for (const value of deniedValues) {
      if (value.trim() === "") continue;
      deniedPaths.add(expandPath(value, cwd));
    }
  }

  const unsandboxedCommands = new Set<string>();
  if (record.unsandboxedCommands !== undefined) present.add("unsandboxedCommands");
  const unsandboxedValues =
    record.unsandboxedCommands === undefined ? [] : stringList(record.unsandboxedCommands);
  if (unsandboxedValues === undefined) {
    errors.push("unsandboxedCommands must be an array of strings");
  } else {
    for (const [index, value] of unsandboxedValues.entries()) {
      const normalized = normalizeUnsandboxedPattern(value);
      if (normalized === undefined) {
        // Do not echo the value: a copied command may contain a credential.
        errors.push(`unsandboxedCommands entry ${index + 1} is not a safe command pattern`);
        continue;
      }
      unsandboxedCommands.add(normalized);
    }
  }

  let shell = defaultShell();
  if (record.shell !== undefined) {
    present.add("shell");
    if (typeof record.shell === "string" && path.isAbsolute(record.shell)) {
      shell = record.shell;
    } else {
      errors.push("shell must be an absolute path");
    }
  }

  const networkAllowlist = new Set<string>();
  if (record.networkAllowlist !== undefined) {
    present.add("networkAllowlist");
    const entries = stringList(record.networkAllowlist);
    if (entries === undefined) {
      errors.push("networkAllowlist must be an array of hostnames");
    } else {
      for (const [index, value] of entries.entries()) {
        const normalized = normalizeNetworkPattern(value);
        if (normalized === undefined) {
          // Do not echo the value: a malformed URL may contain a credential.
          errors.push(`networkAllowlist entry ${index + 1} is not a hostname (host or host:port)`);
          networkAllowlist.clear();
          break;
        }
        networkAllowlist.add(normalized);
      }
    }
  }

  let network = DEFAULT_OPTIONS.network;
  if (record.network !== undefined) {
    present.add("network");
    if (record.network === "deny" || record.network === "allow") {
      network = record.network;
    } else {
      errors.push('network must be "deny" or "allow"');
    }
  }

  let mode = DEFAULT_OPTIONS.mode;
  if (record.mode !== undefined) {
    present.add("mode");
    if (record.mode === "enforce" || record.mode === "permissive") {
      mode = record.mode;
    } else {
      errors.push('mode must be "enforce" or "permissive"');
    }
  }

  let toolGuard: ToolGuardMode = DEFAULT_OPTIONS.toolGuard;
  if (record.toolGuard !== undefined) {
    present.add("toolGuard");
    if (record.toolGuard === "enforce" || record.toolGuard === "off") {
      toolGuard = record.toolGuard;
    } else {
      errors.push('toolGuard must be "enforce" or "off"');
    }
  }

  let webfetch: WebFetchMode = DEFAULT_OPTIONS.webfetch;
  if (record.webfetch !== undefined) {
    present.add("webfetch");
    if (record.webfetch === "allow" || record.webfetch === "deny") {
      webfetch = record.webfetch;
    } else {
      errors.push('webfetch must be "allow" or "deny"');
      webfetch = "deny";
    }
  }

  const webfetchAllowlist = new Set<string>();
  if (record.webfetchAllowlist !== undefined) {
    present.add("webfetchAllowlist");
    const entries = stringList(record.webfetchAllowlist);
    if (entries === undefined) {
      errors.push("webfetchAllowlist must be an array of hostnames");
      webfetch = "deny";
    } else {
      for (const [index, value] of entries.entries()) {
        const normalized = normalizeHostPattern(value);
        if (normalized === undefined) {
          // Do not echo the value: a malformed URL may contain a credential.
          errors.push(`webfetchAllowlist entry ${index + 1} is not a hostname`);
          webfetch = "deny";
          webfetchAllowlist.clear();
          break;
        }
        webfetchAllowlist.add(normalized);
      }
    }
  }

  // A non-empty allowlist implies allowlisted webfetch unless webfetch is
  // explicitly set (explicit deny with a list is rejected below by callers).
  if (record.webfetch === undefined && webfetchAllowlist.size > 0) {
    webfetch = "allow";
  }
  const webfetchConfigured =
    record.webfetch !== undefined ||
    (record.webfetchAllowlist !== undefined && webfetchAllowlist.size > 0);
  if (
    toolGuard === "off" &&
    webfetchConfigured &&
    (webfetch === "deny" || webfetchAllowlist.size > 0)
  ) {
    errors.push('webfetch options require toolGuard: "enforce"');
    toolGuard = "enforce";
  }

  let escalation: EscalationLevel = DEFAULT_OPTIONS.escalation;
  if (record.escalation !== undefined) {
    present.add("escalation");
    if (
      record.escalation === "off" ||
      record.escalation === "network" ||
      record.escalation === "host"
    ) {
      escalation = record.escalation;
    } else {
      errors.push('escalation must be "off", "network" or "host"');
      escalation = "off";
    }
  }

  if (record.readOnlyAgents !== undefined) present.add("readOnlyAgents");
  const readOnlyAgents = nameList(record, "readOnlyAgents", errors);

  let sandboxMcp = DEFAULT_OPTIONS.sandboxMcp;
  if (record.sandboxMcp !== undefined) {
    present.add("sandboxMcp");
    if (typeof record.sandboxMcp === "boolean") sandboxMcp = record.sandboxMcp;
    else errors.push("sandboxMcp must be a boolean");
  }
  if (record.sandboxMcpExclude !== undefined) present.add("sandboxMcpExclude");
  const sandboxMcpExclude = nameList(record, "sandboxMcpExclude", errors);

  return {
    options: {
      network,
      networkAllowlist: [...networkAllowlist],
      mode,
      writablePaths: [...writable],
      readablePaths: [...readable],
      passEnv: [...passEnv],
      shell,
      toolGuard,
      webfetch,
      webfetchAllowlist: [...webfetchAllowlist],
      deniedPaths: [...deniedPaths],
      unsandboxedCommands: [...unsandboxedCommands],
      escalation,
      readOnlyAgents,
      sandboxMcp,
      sandboxMcpExclude,
    },
    errors,
    present,
  };
}

/** Strict form: throws when a security-sensitive option is malformed. */
export type WebfetchGuardState = "policy" | "blocked" | "off" | "unavailable" | "enforce";

/**
 * Effective webfetch label for logs, audit and status. When the tool guard is
 * not installed (off or unavailable), webfetch is unguarded regardless of the
 * configured `webfetch` option.
 */
export function webfetchLabel(
  options: Pick<SandboxOptions, "webfetch" | "webfetchAllowlist">,
  guardState: WebfetchGuardState
): string {
  if (guardState === "policy" || guardState === "enforce") {
    if (options.webfetch === "deny") return "deny";
    if (options.webfetchAllowlist.length > 0)
      return `allowlist(${options.webfetchAllowlist.length})`;
    return "allow";
  }
  if (guardState === "blocked") return "blocked";
  return "unguarded";
}

export function parseOptions(raw: unknown, cwd: string): SandboxOptions {
  const parsed = parseOptionsSafe(raw, cwd);
  if (parsed.errors.length > 0) throw new Error(parsed.errors.join("; "));
  return parsed.options;
}
