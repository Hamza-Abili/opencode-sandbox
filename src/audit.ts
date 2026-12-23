/**
 * opencode-sandbox — redacted local audit log.
 *
 * Best-effort JSONL records of sandbox lifecycle and refusal decisions, kept
 * outside the workspace (default: $XDG_STATE_HOME/opencode-sandbox/audit.jsonl,
 * falling back to ~/.local/state/opencode-sandbox/audit.jsonl) with mode 0600.
 *
 * Redaction is structural: callers only pass metadata such as the event name,
 * platform, policy summary counts, tool action names and refusal kinds. Command
 * text, URLs, environment values, credentials and file contents are never
 * written. Set OPENCODE_SANDBOX_AUDIT=0 to disable; OPENCODE_SANDBOX_AUDIT_FILE
 * overrides the path (tests and custom deployments).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const MAX_AUDIT_BYTES = 2 * 1024 * 1024;

export type AuditValue = string | number | boolean | null;

export function auditFilePath(env: NodeJS.ProcessEnv = process.env): string {
  if (env.OPENCODE_SANDBOX_AUDIT_FILE !== undefined && env.OPENCODE_SANDBOX_AUDIT_FILE !== "") {
    return path.resolve(env.OPENCODE_SANDBOX_AUDIT_FILE);
  }
  const home = env.HOME ?? os.homedir();
  const state = env.XDG_STATE_HOME ?? path.join(home, ".local", "state");
  return path.join(state, "opencode-sandbox", "audit.jsonl");
}

function auditEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const explicit = env.OPENCODE_SANDBOX_AUDIT;
  if (explicit === "0" || explicit === "false") return false;
  if (explicit === "1" || explicit === "true") return true;
  // Keep unit tests from writing to the developer's state directory.
  return env.NODE_ENV !== "test";
}

function sanitize(value: AuditValue): AuditValue {
  if (typeof value === "string") {
    // Single-line, bounded strings only; callers never pass command text.
    let line = "";
    for (const char of value) {
      const code = char.codePointAt(0) ?? 0;
      line += code < 0x20 || code === 0x7f ? " " : char;
    }
    return line.slice(0, 200);
  }
  return value;
}

/** Append one redacted event. Never throws. */
export function audit(event: string, details: Record<string, AuditValue> = {}): void {
  if (!auditEnabled()) return;
  try {
    const file = auditFilePath();
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    try {
      const info = fs.statSync(file);
      if (info.size > MAX_AUDIT_BYTES) {
        fs.renameSync(file, `${file}.1`);
      }
    } catch {
      // no existing file
    }
    const record: Record<string, AuditValue> = {
      ts: new Date().toISOString(),
      event: sanitize(event),
    };
    for (const [key, value] of Object.entries(details)) {
      record[key] = sanitize(value);
    }
    fs.appendFileSync(file, `${JSON.stringify(record)}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(file, 0o600);
    } catch {
      // best effort on platforms without POSIX modes
    }
  } catch {
    // Audit logging must never break sandbox installation or refusal.
  }
}

export interface AuditReadResult {
  path: string;
  lines: string[];
  total: number;
}

/** Read the tail of the audit log for the `log` CLI command. */
export function readAudit(limit = 20, env: NodeJS.ProcessEnv = process.env): AuditReadResult {
  const file = auditFilePath(env);
  let content: string;
  try {
    content = fs.readFileSync(file, "utf8");
  } catch {
    return { path: file, lines: [], total: 0 };
  }
  const all = content.split("\n").filter((line) => line.trim() !== "");
  const bounded = Math.max(1, Math.min(1000, Math.floor(limit)));
  return { path: file, lines: all.slice(-bounded), total: all.length };
}

/** One audit record as `ts event key=value ...` for humans. */
export function formatAuditLine(line: string): string {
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
}
