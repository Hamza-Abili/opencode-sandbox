import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  escalationAllows,
  lowerEscalation,
  parseOptions,
  parseOptionsSafe,
} from "../src/options.ts";
import { capBySystem, resolveEffectiveOptions } from "../src/policy.ts";
import { DEFAULT_OPTIONS } from "../src/types.ts";

function fixture() {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "osb-p06-")));
  const workspace = path.join(root, "ws");
  fs.mkdirSync(workspace);
  return {
    workspace,
    paths: { user: path.join(root, "user.json"), system: path.join(root, "system.json") },
  };
}

function write(file: string, value: unknown): void {
  fs.writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
}

function resolve(f: ReturnType<typeof fixture>, raw: Record<string, unknown> = {}) {
  return resolveEffectiveOptions(raw, f.workspace, {
    paths: f.paths,
    uid: typeof process.getuid === "function" ? process.getuid() : undefined,
    platform: "linux",
  });
}

describe("0.6 options", () => {
  test("defaults: network escalation, no read-only agents, MCP unwrapped", () => {
    const options = parseOptions({}, "/ws");
    expect(options.escalation).toBe("network");
    expect(options.readOnlyAgents).toEqual([]);
    expect(options.sandboxMcp).toBe(false);
    expect(options.sandboxMcpExclude).toEqual([]);
    expect(DEFAULT_OPTIONS.escalation).toBe("network");
  });

  test("invalid values fail closed", () => {
    const parsed = parseOptionsSafe(
      { escalation: "root", readOnlyAgents: ["plan", "has space"], sandboxMcp: "yes" },
      "/ws"
    );
    expect(parsed.options.escalation).toBe("off");
    expect(parsed.options.readOnlyAgents).toEqual([]);
    expect(parsed.options.sandboxMcp).toBe(false);
    expect(parsed.errors.length).toBe(3);
  });

  test("escalation ordering", () => {
    expect(lowerEscalation("host", "network")).toBe("network");
    expect(lowerEscalation("off", "host")).toBe("off");
    expect(escalationAllows("network", "network")).toBe(true);
    expect(escalationAllows("network", "host")).toBe(false);
    expect(escalationAllows("host", "network")).toBe(true);
    expect(escalationAllows("off", "network")).toBe(false);
  });
});

describe("0.6 trusted policy", () => {
  test("project config cannot raise escalation; it can lower it", () => {
    const f = fixture();
    expect(resolve(f, { escalation: "host" }).options.escalation).toBe("network");
    expect(resolve(f, { escalation: "host" }).warnings.join(" ")).toContain("escalation");
    expect(resolve(f, { escalation: "off" }).options.escalation).toBe("off");
    write(f.paths.user, { escalation: "host" });
    expect(resolve(f).options.escalation).toBe("host");
    expect(resolve(f, { escalation: "network" }).options.escalation).toBe("network");
  });

  test("a system file not owned by root is ignored, never widening escalation", () => {
    const f = fixture();
    write(f.paths.user, { escalation: "host" });
    write(f.paths.system, { escalation: "host" });
    const resolved = resolve(f);
    expect(resolved.errors.join(" ")).toContain("not root-owned");
    // An invalid system file disables the user file: secure defaults apply.
    expect(resolved.options.escalation).toBe("network");
  });

  test("project config can add read-only agents but never remove trusted ones", () => {
    const f = fixture();
    write(f.paths.user, { readOnlyAgents: ["plan"] });
    expect(resolve(f, { readOnlyAgents: [] }).options.readOnlyAgents).toEqual(["plan"]);
    expect(resolve(f, { readOnlyAgents: ["review"] }).options.readOnlyAgents).toEqual([
      "plan",
      "review",
    ]);
  });

  test("MCP wrapping: plugin options can enable it, not disable or exclude", () => {
    const f = fixture();
    expect(resolve(f, { sandboxMcp: true }).options.sandboxMcp).toBe(true);
    write(f.paths.user, { sandboxMcp: true, sandboxMcpExclude: ["db"] });
    const tightened = resolve(f, { sandboxMcp: false, sandboxMcpExclude: ["other"] });
    expect(tightened.options.sandboxMcp).toBe(true);
    expect(tightened.options.sandboxMcpExclude).toEqual(["db"]);
    expect(tightened.warnings.join(" ")).toContain("sandboxMcp");
    expect(tightened.warnings.join(" ")).toContain("sandboxMcpExclude");
  });

  test("an unknown option still ignores the trusted file", () => {
    const f = fixture();
    write(f.paths.user, { escalation: "host", escalations: "host" });
    const resolved = resolve(f);
    expect(resolved.options.escalation).toBe("network");
    expect(resolved.errors.join(" ")).toContain("unknown option");
  });

  test("capBySystem: lower escalation, union read-only agents, system can force MCP wrapping", () => {
    const user = parseOptions(
      { escalation: "host", readOnlyAgents: ["plan"], sandboxMcpExclude: ["a", "b"] },
      "/ws"
    );
    const system = parseOptions(
      {
        escalation: "network",
        readOnlyAgents: ["review"],
        sandboxMcp: true,
        sandboxMcpExclude: ["a"],
      },
      "/ws"
    );
    const capped = capBySystem(user, system);
    expect(capped.escalation).toBe("network");
    expect(capped.readOnlyAgents).toEqual(["plan", "review"]);
    expect(capped.sandboxMcp).toBe(true);
    expect(capped.sandboxMcpExclude).toEqual(["a"]);
  });
});
