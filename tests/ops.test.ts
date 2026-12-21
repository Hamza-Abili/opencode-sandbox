import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { projectPolicyPath } from "../src/policy.ts";

function tempDir(prefix = "osb-ops-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function cli(
  args: string[],
  env: Record<string, string | undefined> = {}
): { code: number; stdout: string; stderr: string } {
  const result = Bun.spawnSync({
    cmd: [process.execPath, path.resolve(import.meta.dir, "..", "scripts", "cli.ts"), ...args],
    env: { ...process.env, ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    code: result.exitCode ?? 1,
    stdout: result.stdout.toString(),
    stderr: result.stderr.toString(),
  };
}

function fixture() {
  const root = tempDir();
  const workspace = path.join(root, "ws");
  const home = path.join(root, "home");
  const config = path.join(root, "config");
  const state = path.join(root, "state");
  fs.mkdirSync(workspace);
  fs.mkdirSync(home);
  return {
    root,
    workspace,
    home,
    config,
    state,
    env: {
      HOME: home,
      OPENCODE_CONFIG_DIR: config,
      XDG_CONFIG_HOME: path.join(root, "xdg-config"),
      XDG_STATE_HOME: state,
      OPENCODE_SANDBOX_AUDIT: "0",
    },
  };
}

describe("status command", () => {
  test("reports the effective policy, layout gaps and audit path as JSON", () => {
    const f = fixture();
    try {
      const result = cli(["status", "--workspace", f.workspace, "--json"], f.env);
      expect(result.code).toBe(0);
      const report = JSON.parse(result.stdout) as {
        version: string;
        workspace: string;
        policyFiles: { project: { path: string; used: boolean }; user: { path: string } };
        policy: { network: string; networkAllowlist: string[]; webfetch: string; mode: string };
        layout: { protected: number; missingProtected: string[] };
        auditFile: string;
      };
      expect(report.workspace).toBe(fs.realpathSync.native(f.workspace));
      expect(report.policyFiles.user.path).toBe(path.join(f.config, "opencode-sandbox.json"));
      expect(report.policyFiles.project.used).toBe(false);
      expect(report.policy.network).toBe("deny");
      expect(report.policy.networkAllowlist).toEqual([]);
      expect(report.policy.webfetch).toBe("deny");
      expect(report.policy.mode).toBe("enforce");
      expect(report.layout.protected).toBeGreaterThan(0);
      expect(report.layout.missingProtected.length).toBeGreaterThan(0);
      expect(report.auditFile).toBe(path.join(f.state, "opencode-sandbox", "audit.jsonl"));
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true });
    }
  });

  test("shows a per-project allowlist as the active network policy", () => {
    const f = fixture();
    try {
      const target = projectPolicyPath(f.workspace, { OPENCODE_CONFIG_DIR: f.config }, "linux");
      fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
      fs.writeFileSync(target, JSON.stringify({ networkAllowlist: ["registry.npmjs.org"] }), {
        mode: 0o600,
      });
      const result = cli(["status", "--workspace", f.workspace, "--json"], f.env);
      expect(result.code).toBe(0);
      const report = JSON.parse(result.stdout) as {
        policyFiles: { project: { used: boolean; path: string } };
        policy: { network: string; networkAllowlist: string[] };
      };
      expect(report.policyFiles.project.used).toBe(true);
      expect(report.policyFiles.project.path).toBe(target);
      expect(report.policy.network).toBe("allowlist(1)");
      expect(report.policy.networkAllowlist).toEqual(["registry.npmjs.org"]);
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true });
    }
  });

  test("reports webfetch as unguarded when toolGuard is off", () => {
    const f = fixture();
    try {
      fs.mkdirSync(f.config, { recursive: true, mode: 0o700 });
      fs.writeFileSync(
        path.join(f.config, "opencode-sandbox.json"),
        JSON.stringify({ toolGuard: "off" }),
        { mode: 0o600 }
      );
      const result = cli(["status", "--workspace", f.workspace, "--json"], f.env);
      expect(result.code).toBe(0);
      const report = JSON.parse(result.stdout) as {
        policy: { toolGuard: string; webfetch: string };
      };
      expect(report.policy.toolGuard).toBe("off");
      expect(report.policy.webfetch).toBe("unguarded");
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true });
    }
  });

  test("rejects an invalid workspace", () => {
    const result = cli(["status", "--workspace", "/definitely/not/here", "--json"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("not a directory");
  });
});

describe("log command", () => {
  test("shows the redacted log with text, raw and JSON output", () => {
    const f = fixture();
    try {
      const auditFile = path.join(f.root, "audit.jsonl");
      fs.writeFileSync(
        auditFile,
        [
          JSON.stringify({ ts: "2026-01-01T00:00:00.000Z", event: "ready", platform: "linux" }),
          JSON.stringify({ ts: "2026-01-01T00:00:01.000Z", event: "sandboxed", platform: "linux" }),
        ].join("\n") + "\n",
        { mode: 0o600 }
      );
      const env = { ...f.env, OPENCODE_SANDBOX_AUDIT_FILE: auditFile };
      const text = cli(["log", "--limit", "1"], env);
      expect(text.code).toBe(0);
      expect(text.stdout).toContain("sandboxed");
      expect(text.stdout).toContain("1 of 2 event(s)");

      const json = cli(["log", "--json"], env);
      expect(json.code).toBe(0);
      const records = JSON.parse(json.stdout) as Array<{ event: string }>;
      expect(records.map((record) => record.event)).toEqual(["ready", "sandboxed"]);

      const raw = cli(["log", "--raw"], env);
      expect(raw.code).toBe(0);
      expect(raw.stdout.trim().split("\n")).toHaveLength(2);

      expect(cli(["log", "--limit", "0"], env).code).toBe(2);
      expect(cli(["log", "--bogus"], env).code).toBe(2);
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true });
    }
  });

  test("handles an absent log", () => {
    const f = fixture();
    try {
      const result = cli(["log"], f.env);
      expect(result.code).toBe(0);
      expect(result.stdout).toContain("no audit events yet");
    } finally {
      fs.rmSync(f.root, { recursive: true, force: true });
    }
  });
});
