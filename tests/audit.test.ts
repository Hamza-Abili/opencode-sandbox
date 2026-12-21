import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { audit, auditFilePath, readAudit } from "../src/audit.ts";

function tempDir(prefix = "osb-audit-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function withAuditEnv<T>(file: string, fn: () => T): T {
  const previous = {
    enabled: process.env.OPENCODE_SANDBOX_AUDIT,
    file: process.env.OPENCODE_SANDBOX_AUDIT_FILE,
  };
  process.env.OPENCODE_SANDBOX_AUDIT = "1";
  process.env.OPENCODE_SANDBOX_AUDIT_FILE = file;
  try {
    return fn();
  } finally {
    if (previous.enabled === undefined) delete process.env.OPENCODE_SANDBOX_AUDIT;
    else process.env.OPENCODE_SANDBOX_AUDIT = previous.enabled;
    if (previous.file === undefined) delete process.env.OPENCODE_SANDBOX_AUDIT_FILE;
    else process.env.OPENCODE_SANDBOX_AUDIT_FILE = previous.file;
  }
}

describe("audit log", () => {
  test("resolves the default, XDG and override paths", () => {
    expect(auditFilePath({ HOME: "/home/u" })).toBe(
      "/home/u/.local/state/opencode-sandbox/audit.jsonl"
    );
    expect(auditFilePath({ HOME: "/home/u", XDG_STATE_HOME: "/state" })).toBe(
      "/state/opencode-sandbox/audit.jsonl"
    );
    expect(auditFilePath({ HOME: "/home/u", OPENCODE_SANDBOX_AUDIT_FILE: "rel.jsonl" })).toBe(
      path.resolve("rel.jsonl")
    );
  });

  test("writes redacted JSONL with mode 0600 and appends", () => {
    const dir = tempDir();
    const file = path.join(dir, "state", "audit.jsonl");
    try {
      withAuditEnv(file, () => {
        audit("ready", { platform: "linux", networkAllowlist: 2, mode: "enforce" });
        audit("sandboxed", { platform: "linux" });
      });
      expect(fs.statSync(file).mode & 0o777).toBe(0o600);
      const result = readAudit(10, { OPENCODE_SANDBOX_AUDIT_FILE: file });
      expect(result.total).toBe(2);
      const first = JSON.parse(result.lines[0] ?? "{}") as Record<string, unknown>;
      expect(first.event).toBe("ready");
      expect(first.platform).toBe("linux");
      expect(first.networkAllowlist).toBe(2);
      expect(typeof first.ts).toBe("string");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("sanitizes newlines, control characters and long values", () => {
    const dir = tempDir();
    const file = path.join(dir, "audit.jsonl");
    try {
      withAuditEnv(file, () => {
        audit("event\nwith\r\nlines", { detail: `a\u0000b\u001fc${"x".repeat(300)}` });
      });
      const result = readAudit(5, { OPENCODE_SANDBOX_AUDIT_FILE: file });
      const record = JSON.parse(result.lines[0] ?? "{}") as Record<string, unknown>;
      expect(result.total).toBe(1);
      expect(String(record.event)).not.toContain("\n");
      const detail = String(record.detail);
      expect(detail).not.toContain("\u0000");
      expect(detail.length).toBeLessThanOrEqual(200);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rotates a bounded log and respects the disable switch", () => {
    const dir = tempDir();
    const file = path.join(dir, "audit.jsonl");
    try {
      fs.writeFileSync(file, "x".repeat(2 * 1024 * 1024 + 1), { mode: 0o600 });
      withAuditEnv(file, () => audit("ready", { platform: "linux" }));
      expect(fs.existsSync(`${file}.1`)).toBe(true);
      const env = { OPENCODE_SANDBOX_AUDIT_FILE: file };
      const result = readAudit(5, env);
      expect(result.total).toBe(1);
      expect(result.lines[0]).toContain('"event":"ready"');

      const previous = process.env.OPENCODE_SANDBOX_AUDIT;
      process.env.OPENCODE_SANDBOX_AUDIT = "0";
      try {
        audit("disabled", {});
      } finally {
        if (previous === undefined) delete process.env.OPENCODE_SANDBOX_AUDIT;
        else process.env.OPENCODE_SANDBOX_AUDIT = previous;
      }
      expect(readAudit(5, env).total).toBe(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("returns an empty result when no log exists", () => {
    const dir = tempDir();
    try {
      const result = readAudit(5, { OPENCODE_SANDBOX_AUDIT_FILE: path.join(dir, "missing") });
      expect(result.lines).toEqual([]);
      expect(result.total).toBe(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
