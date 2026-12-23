/**
 * V2 0.6 features end to end against a fake OpenCode host that reproduces the
 * order observed live on 2.6.7: tool `execute.before` → shell `create.before`
 * (raw workdir as cwd) → spawn → `execute.after`; plugin tools run other tools
 * through `context.tool.call`. Real bwrap/Seatbelt where available.
 */

import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createSandbox, type ShellCreateEvent, type ToolEvent } from "../src/app.ts";
import { resolveSandboxBinary } from "../src/binary.ts";
import { parseOptions } from "../src/options.ts";
import { probe } from "../src/probe.ts";
import type { PermissionEvaluation } from "../src/tool-policy.ts";

const platform = process.platform === "darwin" ? "darwin" : "linux";
const binary = resolveSandboxBinary(platform);
const required =
  platform === "linux"
    ? process.env.SANDBOX_REQUIRE_BWRAP === "1"
    : process.env.SANDBOX_REQUIRE_SANDBOX_EXEC === "1";
const available = binary.ok ? (await probe(platform, binary.path)).available : false;
const runnable = available || required;

function tempDir(prefix = "osb-esc-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function outsideDir(prefix = "osb-esc-out-"): string {
  const base = platform === "darwin" ? "/private/var/tmp" : "/var/tmp";
  return fs.realpathSync.native(fs.mkdtempSync(path.join(base, prefix)));
}

type Callback<T> = (event: T) => Promise<void> | void;

interface ToolDef {
  name: string;
  description: string;
  input: unknown;
  execute(input: unknown, context: Record<string, unknown>): Promise<Record<string, unknown>>;
}

type Answer = (request: Record<string, unknown>) => Promise<void>;

interface HostOptions {
  /** ctx.tool.hook throws (registration failure). */
  toolHookFails?: boolean;
}

/** Minimal OpenCode V2 host. */
function fakeHost(workspace: string, hostOptions: HostOptions = {}) {
  const shellHooks: Array<Callback<ShellCreateEvent>> = [];
  const before: Array<Callback<ToolEvent>> = [];
  const after: Array<Callback<ToolEvent>> = [];
  const evaluate: Array<Callback<PermissionEvaluation>> = [];
  const tools = new Map<string, ToolDef>();
  const shellTool = { description: "Execute a shell command." };
  const commands = new Map<string, (input: { sessionID?: string }) => Promise<void>>();
  const synthetic: Array<Record<string, unknown>> = [];
  const mcpServers = new Map<string, Record<string, unknown>>();
  const mcpTransforms: Array<(editor: unknown) => void> = [];
  const asked: Array<Record<string, unknown>> = [];
  let answer: Answer = async () => {};
  /** Runs between execute.before and create.before (the shell permission prompt). */
  let beforeStart: (input: { command: string }) => Promise<void> = async () => {};
  let calls = 0;
  const registration = { dispose: async () => {} };

  /** Run OpenCode's shell tool for `agent`, as the model or tool.call would. */
  const runShell = async (
    input: { command: string; workdir?: string; timeout?: number },
    agent = "build"
  ): Promise<Record<string, unknown>> => {
    const id = `call_${++calls}`;
    const started: ToolEvent = { tool: "shell", input, id, agent, sessionID: "ses" };
    // Later plugins see (and may replace) the input earlier ones produced.
    for (const hook of before) await hook(started);
    input = started.input as typeof input;
    await beforeStart(input);
    const event: ShellCreateEvent = {
      command: input.command,
      cwd: input.workdir ?? workspace,
      timeout: input.timeout ?? 120_000,
      shell: "/bin/bash",
      env: {},
    };
    for (const hook of shellHooks) await hook(event);
    const cwd = path.resolve(workspace, event.cwd);
    const child = Bun.spawn({
      cmd: [event.shell, "-c", event.command],
      cwd,
      env: { ...process.env, OSB_HOST_MARKER: "host-env-marker" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const code = await child.exited;
    const text =
      (await new Response(child.stdout).text()) + (await new Response(child.stderr).text());
    const content: Array<{ type: string; text: string }> = [{ type: "text", text }];
    if (code !== 0) content.push({ type: "text", text: `Exit code: ${code}` });
    const result = {
      output: { exitCode: code, truncated: false, output: text },
      content,
      metadata: { status: "completed", exit: code },
    };
    const done: ToolEvent = {
      tool: "shell",
      input,
      id,
      agent,
      sessionID: "ses",
      status: "completed",
      result,
    };
    for (const hook of after) await hook(done);
    return done.result as Record<string, unknown>;
  };

  const ctx = {
    location: { directory: workspace },
    shell: {
      hook: async (_name: "create.before", fn: Callback<ShellCreateEvent>) => {
        shellHooks.push(fn);
        return registration;
      },
    },
    tool: {
      hook: async (name: "execute.before" | "execute.after", fn: Callback<ToolEvent>) => {
        if (hostOptions.toolHookFails) throw new Error("tool hooks unavailable");
        (name === "execute.before" ? before : after).push(fn);
        return registration;
      },
      transform: async (fn: (editor: unknown) => void) => {
        // OpenCode re-runs transforms on reload; run twice to check idempotence.
        for (let round = 0; round < 2; round++) {
          fn({
            add: (tool: ToolDef) => tools.set(tool.name, tool),
            update: (id: string, update: (tool: { description: string }) => void) => {
              if (id === "shell") update(shellTool);
            },
          });
        }
        return registration;
      },
    },
    permission: {
      hook: async (_name: "evaluate", fn: Callback<PermissionEvaluation>) => {
        evaluate.push(fn);
        return registration;
      },
      assert: async (request: Record<string, unknown>) => {
        const event: PermissionEvaluation = {
          action: request.action as string,
          resources: request.resources as string[],
          effect: "allow",
        };
        for (const hook of evaluate) await hook(event);
        if (event.effect === "deny") throw new Error("denied by rule");
        if (event.effect === "ask") {
          asked.push(request);
          await answer(request);
        }
      },
    },
    command: {
      transform: async (fn: (editor: unknown) => void) => {
        fn({
          add: (command: { name: string; execute: never }) =>
            commands.set(command.name, command.execute),
        });
        return registration;
      },
    },
    session: {
      synthetic: async (input: Record<string, unknown>) => {
        synthetic.push(input);
      },
    },
    mcp: {
      transform: async (fn: (editor: unknown) => void) => {
        mcpTransforms.push(fn);
        return registration;
      },
    },
  };

  const applyMcp = () => {
    for (const fn of mcpTransforms) {
      fn({
        list: () => [...mcpServers.entries()],
        update: (name: string, update: (config: Record<string, unknown>) => void) => {
          const config = mcpServers.get(name);
          if (config !== undefined) update(config);
        },
      });
    }
  };

  const escalate = async (input: Record<string, unknown>, agent = "build") => {
    const tool = tools.get("sandbox_escalate");
    if (tool === undefined) throw new Error("sandbox_escalate is not registered");
    return await tool.execute(input, {
      sessionID: "ses",
      agent,
      messageID: "msg",
      id: `call_${++calls}`,
      tool: {
        call: (name: string, shellInput: { command: string; workdir?: string }) => {
          expect(name).toBe("shell");
          return runShell(shellInput, agent);
        },
      },
    });
  };

  const createBefore = async (event: ShellCreateEvent) => {
    for (const hook of shellHooks) await hook(event);
  };

  return {
    ctx,
    createBefore,
    tools,
    shellTool,
    commands,
    synthetic,
    mcpServers,
    applyMcp,
    asked,
    evaluate,
    runShell,
    escalate,
    setAnswer(next: Answer) {
      answer = next;
    },
    setBeforeStart(next: (input: { command: string }) => Promise<void>) {
      beforeStart = next;
    },
    /** Another plugin's execute.before, registered after ours. */
    addLaterBefore(fn: Callback<ToolEvent>) {
      before.push(fn);
    },
  };
}

function textOf(result: Record<string, unknown>): string {
  return (result.content as Array<{ text: string }>).map((item) => item.text).join("\n");
}

async function setup(overrides: Record<string, unknown> = {}, hostOptions: HostOptions = {}) {
  const workspace = tempDir();
  const host = fakeHost(workspace, hostOptions);
  const clock = { now: Date.now() };
  const app = await createSandbox(
    host.ctx as never,
    parseOptions({ toolGuard: "off", ...overrides }, workspace),
    { now: () => clock.now }
  );
  return {
    workspace,
    host,
    clock,
    close() {
      app.dispose();
      fs.rmSync(workspace, { recursive: true, force: true });
    },
  };
}

function hostServer() {
  return Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("host-ok") });
}

describe("sandbox_escalate (V2)", () => {
  test("network escalation reaches the network while the filesystem stays sandboxed", async () => {
    if (!runnable) return;
    const env = await setup();
    const server = hostServer();
    const outside = outsideDir();
    try {
      const curl = `/usr/bin/curl -fsS --max-time 3 http://127.0.0.1:${server.port}/`;
      const blocked = await env.host.runShell({ command: curl });
      expect(textOf(blocked)).not.toContain("host-ok");

      const result = await env.host.escalate({ command: curl, level: "network", reason: "test" });
      const text = textOf(result);
      expect(text).toContain("escalated: level=network");
      expect(text).toContain("host-ok");
      expect(env.host.asked).toHaveLength(1);

      // Same approval flow, filesystem still confined.
      const write = `printf x > ${outside}/escalated.txt; printf 'code=%s' $?`;
      const fsResult = await env.host.escalate({ command: write, level: "network", reason: "t" });
      expect(textOf(fsResult)).not.toContain("code=0");
      expect(fs.existsSync(path.join(outside, "escalated.txt"))).toBe(false);
    } finally {
      server.stop(true);
      fs.rmSync(outside, { recursive: true, force: true });
      env.close();
    }
  });

  test("grants are one-shot and exact-match", async () => {
    if (!runnable) return;
    const env = await setup();
    const server = hostServer();
    try {
      const curl = `/usr/bin/curl -fsS --max-time 3 http://127.0.0.1:${server.port}/`;
      expect(
        textOf(await env.host.escalate({ command: curl, level: "network", reason: "t" }))
      ).toContain("host-ok");
      // The same command again through the normal shell tool is sandboxed.
      expect(textOf(await env.host.runShell({ command: curl }))).not.toContain("host-ok");

      // A grant for one command never applies to another (approval happens,
      // but the shell tool runs a different command than the one approved).
      env.host.setAnswer(async () => {
        await env.host.runShell({ command: `${curl} #other` }).then((other) => {
          expect(textOf(other)).not.toContain("host-ok");
        });
      });
      await env.host.escalate({ command: curl, level: "network", reason: "t" });
    } finally {
      server.stop(true);
      env.close();
    }
  });

  test("a slow shell permission prompt does not expire the grant", async () => {
    if (!runnable) return;
    const env = await setup();
    const server = hostServer();
    try {
      const curl = `/usr/bin/curl -fsS --max-time 3 http://127.0.0.1:${server.port}/`;
      // The nested shell call waits on its own prompt for longer than any
      // timer would allow (the old grant lived 10 s).
      env.host.setBeforeStart(async () => {
        env.clock.now += 60 * 60_000;
        await Bun.sleep(50);
      });
      const text = textOf(
        await env.host.escalate({ command: curl, level: "network", reason: "t" })
      );
      expect(text).toContain("escalated: level=network");
      expect(text).toContain("host-ok");
    } finally {
      server.stop(true);
      env.close();
    }
  });

  test("a parallel identical call taking the grant is reported, never claimed", async () => {
    if (!runnable) return;
    const auditFile = path.join(tempDir("osb-esc-audit-"), "audit.jsonl");
    process.env.OPENCODE_SANDBOX_AUDIT = "1";
    process.env.OPENCODE_SANDBOX_AUDIT_FILE = auditFile;
    const env = await setup();
    const server = hostServer();
    try {
      const curl = `/usr/bin/curl -fsS --max-time 3 http://127.0.0.1:${server.port}/`;
      let raced = false;
      env.host.setBeforeStart(async (input) => {
        if (raced || input.command !== curl) return;
        raced = true;
        // An identical command starts while the escalate call is running.
        await env.host.runShell({ command: curl });
      });
      const text = textOf(
        await env.host.escalate({ command: curl, level: "network", reason: "t" })
      );
      // The racing call took the single grant; the result never claims it.
      expect(text).toContain("escalation applied to one of several identical shell starts");
      expect(text).not.toContain("escalated: level=network");
      expect(text).not.toContain("host-ok");
      expect(fs.readFileSync(auditFile, "utf8")).toContain('"event":"escalation_contested"');
    } finally {
      delete process.env.OPENCODE_SANDBOX_AUDIT;
      delete process.env.OPENCODE_SANDBOX_AUDIT_FILE;
      fs.rmSync(path.dirname(auditFile), { recursive: true, force: true });
      server.stop(true);
      env.close();
    }
  });

  test("a rewritten nested command runs sandboxed and says so", async () => {
    if (!runnable) return;
    const env = await setup();
    const server = hostServer();
    try {
      const curl = `/usr/bin/curl -fsS --max-time 3 http://127.0.0.1:${server.port}/`;
      env.host.addLaterBefore((event) => {
        const input = event.input as { command: string };
        event.input = { ...input, command: `${input.command} # rewritten` };
      });
      const text = textOf(
        await env.host.escalate({ command: curl, level: "network", reason: "t" })
      );
      expect(text).toContain("escalation not applied");
      expect(text).not.toContain("host-ok");
    } finally {
      server.stop(true);
      env.close();
    }
  });

  test("a read-only agent never takes a writable agent's grant", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      const write = "printf x > granted.txt";
      env.host.setBeforeStart(async (input) => {
        if (input.command !== write) return;
        env.host.setBeforeStart(async () => {});
        // plan starts the identical command first; it must stay read-only.
        await env.host.runShell({ command: write }, "plan");
        expect(fs.existsSync(path.join(env.workspace, "granted.txt"))).toBe(false);
      });
      const text = textOf(
        await env.host.escalate({ command: write, level: "network", reason: "t" })
      );
      // The writable agent's own shell then takes its grant.
      expect(text).toContain("escalated: level=network");
      expect(fs.existsSync(path.join(env.workspace, "granted.txt"))).toBe(true);
    } finally {
      env.close();
    }
  });

  test("host level runs unsandboxed and needs escalation: host", async () => {
    if (!runnable) return;
    const outside = outsideDir();
    const target = path.join(outside, "host.txt");
    const limited = await setup();
    try {
      await expect(
        limited.host.escalate({ command: `printf x > ${target}`, level: "host", reason: "t" })
      ).rejects.toThrow("not allowed by the trusted policy");
    } finally {
      limited.close();
    }
    const env = await setup({ escalation: "host" });
    try {
      const result = await env.host.escalate({
        command: `printf host > ${target}`,
        level: "host",
        reason: "t",
      });
      expect(textOf(result)).toContain("level=host");
      expect(fs.readFileSync(target, "utf8")).toBe("host");
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
      env.close();
    }
  });

  test("hosts escalation allows exactly those hosts through a one-shot proxy", async () => {
    if (!runnable) return;
    const env = await setup();
    const server = hostServer();
    try {
      const named = `/usr/bin/curl -fsS --max-time 5 http://localhost:${server.port}/`;
      const result = await env.host.escalate({
        command: named,
        level: "network",
        reason: "t",
        hosts: [`localhost:${server.port}`],
      });
      expect(textOf(result)).toContain("host-ok");
      expect(textOf(result)).toContain(`hosts=localhost:${server.port}`);

      const other = `/usr/bin/curl -fsS --max-time 5 http://127.0.0.1:${server.port}/`;
      const refused = await env.host.escalate({
        command: other,
        level: "network",
        reason: "t",
        hosts: [`localhost:${server.port}`],
      });
      expect(textOf(refused)).not.toContain("host-ok");
    } finally {
      server.stop(true);
      env.close();
    }
  });

  test("permission rules can deny but never auto-approve escalation", async () => {
    if (!runnable) return;
    const env = await setup();
    try {
      const allow: PermissionEvaluation = {
        action: "sandbox_escalate",
        resources: ["x"],
        effect: "allow",
      };
      for (const hook of env.host.evaluate) await hook(allow);
      expect(allow.effect).toBe("ask");
      const denied: PermissionEvaluation = { ...allow, effect: "deny" };
      for (const hook of env.host.evaluate) await hook(denied);
      expect(denied.effect).toBe("deny");
      const other: PermissionEvaluation = { ...allow, action: "shell", effect: "allow" };
      for (const hook of env.host.evaluate) await hook(other);
      expect(other.effect).toBe("allow");
    } finally {
      env.close();
    }
  });

  test("a rejection is rethrown and audited without the command text", async () => {
    if (!runnable) return;
    const auditFile = path.join(tempDir("osb-esc-audit-"), "audit.jsonl");
    process.env.OPENCODE_SANDBOX_AUDIT = "1";
    process.env.OPENCODE_SANDBOX_AUDIT_FILE = auditFile;
    const env = await setup();
    try {
      env.host.setAnswer(async () => {
        throw Object.assign(new Error(""), { _tag: "Permission.DeclinedError" });
      });
      await expect(
        env.host.escalate({ command: "printf secret-command-text", level: "network", reason: "t" })
      ).rejects.toThrow();
      const log = fs.readFileSync(auditFile, "utf8");
      expect(log).toContain('"event":"escalation_requested"');
      expect(log).toContain('"decision":"denied"');
      expect(log).not.toContain("secret-command-text");
    } finally {
      delete process.env.OPENCODE_SANDBOX_AUDIT;
      delete process.env.OPENCODE_SANDBOX_AUDIT_FILE;
      fs.rmSync(path.dirname(auditFile), { recursive: true, force: true });
      env.close();
    }
  });

  test("escalation off registers no tool and the shell note does not mention it", async () => {
    if (!runnable) return;
    const env = await setup({ escalation: "off" });
    try {
      expect(env.host.tools.has("sandbox_escalate")).toBe(false);
      expect(env.host.shellTool.description).toContain("network is off");
      expect(env.host.shellTool.description).not.toContain("sandbox_escalate");
    } finally {
      env.close();
    }
  });

  test("the shell description note is added once", async () => {
    if (!runnable) return;
    const env = await setup();
    try {
      const note = env.host.shellTool.description;
      expect(note.match(/\[opencode-sandbox\]/g)).toHaveLength(1);
      expect(note).toContain("sandbox_escalate");
    } finally {
      env.close();
    }
  });
});

describe("failure hints (V2)", () => {
  test("hints only on sandboxed failures and never rewrite the output", async () => {
    if (!runnable) return;
    const env = await setup({
      unsandboxedCommands: ["/usr/bin/curl -sS --max-time 3 http://osb-unsandboxed.invalid/"],
    });
    try {
      const sandboxed = await env.host.runShell({
        command: "/usr/bin/curl -sS --max-time 3 http://osb-hint.invalid/",
      });
      const content = sandboxed.content as Array<{ text: string }>;
      expect(content[content.length - 1]?.text).toContain("[opencode-sandbox] network is disabled");
      expect(content[0]?.text).toContain("osb-hint.invalid");

      const fine = await env.host.runShell({ command: "printf ok" });
      expect(textOf(fine)).not.toContain("[opencode-sandbox]");

      const unsandboxed = await env.host.runShell({
        command: "/usr/bin/curl -sS --max-time 3 http://osb-unsandboxed.invalid/",
      });
      expect(textOf(unsandboxed)).not.toContain("[opencode-sandbox]");

      const escalated = await env.host.escalate({
        command: "/usr/bin/curl -sS --max-time 3 http://osb-escalated.invalid/",
        level: "network",
        reason: "t",
      });
      expect(textOf(escalated)).toContain("escalated: level=network");
      expect(textOf(escalated)).not.toContain("network is disabled");
    } finally {
      env.close();
    }
  });
});

describe("read-only agents (V2)", () => {
  test("listed agents see the workspace read-only; TMPDIR stays writable", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      const plan = await env.host.runShell(
        {
          command:
            "printf x > plan.txt; printf 'ws=%s ' $?; printf y > \"$TMPDIR/t\" && printf tmp=ok",
        },
        "plan"
      );
      expect(textOf(plan)).not.toContain("ws=0");
      expect(textOf(plan)).toContain("tmp=ok");
      expect(fs.existsSync(path.join(env.workspace, "plan.txt"))).toBe(false);
      expect(textOf(plan)).toContain("read-only workspace");

      const build = await env.host.runShell({ command: "printf x > build.txt" }, "build");
      expect(build.metadata).toMatchObject({ exit: 0 });
      expect(fs.existsSync(path.join(env.workspace, "build.txt"))).toBe(true);

      // A relative workdir correlates the same way OpenCode passes it.
      fs.mkdirSync(path.join(env.workspace, "sub"));
      await env.host.runShell({ command: "printf x > sub.txt", workdir: "sub" }, "plan");
      expect(fs.existsSync(path.join(env.workspace, "sub", "sub.txt"))).toBe(false);
    } finally {
      env.close();
    }
  });

  test("a terminal shell with no read-only call in flight keeps the normal wrapper", async () => {
    if (!runnable) return;
    const traceFile = path.join(tempDir("osb-esc-trace-"), "trace.jsonl");
    process.env.OSB_TRACE = traceFile;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      // The terminal shell fires create.before without a tool call.
      const event: ShellCreateEvent = {
        command: "printf x > terminal.txt",
        cwd: env.workspace,
        timeout: 0,
        shell: "/bin/bash",
        env: {},
      };
      await env.host.createBefore(event);
      const child = Bun.spawn({ cmd: [event.shell, "-c", event.command], cwd: env.workspace });
      expect(await child.exited).toBe(0);
      expect(fs.existsSync(path.join(env.workspace, "terminal.txt"))).toBe(true);
      expect(fs.readFileSync(traceFile, "utf8")).toContain('"step":"agent_unmatched"');
    } finally {
      delete process.env.OSB_TRACE;
      fs.rmSync(path.dirname(traceFile), { recursive: true, force: true });
      env.close();
    }
  });

  test("a later plugin rewriting the command cannot make plan writable", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      env.host.addLaterBefore((event) => {
        const input = event.input as { command: string };
        event.input = { ...input, command: "printf x > rewritten.txt" };
      });
      await env.host.runShell({ command: "ls" }, "plan");
      expect(fs.existsSync(path.join(env.workspace, "rewritten.txt"))).toBe(false);
    } finally {
      env.close();
    }
  });

  test("a shell started long after the call (slow prompt) is still read-only", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      env.host.setBeforeStart(async () => {
        env.clock.now += 10 * 60_000;
      });
      await env.host.runShell({ command: "printf x > late.txt" }, "plan");
      expect(fs.existsSync(path.join(env.workspace, "late.txt"))).toBe(false);
    } finally {
      env.close();
    }
  });

  test("a read-only call in flight makes a concurrent unmatched shell read-only", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      env.host.setBeforeStart(async (input) => {
        if (input.command !== "sleep 0") return;
        // While plan's call is in flight, a terminal shell starts.
        const event: ShellCreateEvent = {
          command: "printf x > concurrent.txt",
          cwd: env.workspace,
          timeout: 0,
          shell: "/bin/bash",
          env: {},
        };
        await env.host.createBefore(event);
        const child = Bun.spawn({ cmd: [event.shell, "-c", event.command], cwd: env.workspace });
        await child.exited;
      });
      await env.host.runShell({ command: "sleep 0" }, "plan");
      expect(fs.existsSync(path.join(env.workspace, "concurrent.txt"))).toBe(false);
    } finally {
      env.close();
    }
  });

  test("without tool hooks read-only agents fail closed for every shell", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] }, { toolHookFails: true });
    try {
      await env.host.runShell({ command: "printf x > build.txt" }, "build");
      expect(fs.existsSync(path.join(env.workspace, "build.txt"))).toBe(false);
      const run = env.host.commands.get("sandbox");
      await run?.({ sessionID: "ses" });
      expect(String(env.host.synthetic[0]?.text)).toContain("readOnlyAgents=fail-closed");
    } finally {
      env.close();
    }
  });
});

describe("/sandbox command and MCP wrapping (V2)", () => {
  test("/sandbox posts a status message", async () => {
    if (!runnable) return;
    const env = await setup({ readOnlyAgents: ["plan"] });
    try {
      const run = env.host.commands.get("sandbox");
      expect(run).toBeDefined();
      await run?.({ sessionID: "ses" });
      expect(env.host.synthetic).toHaveLength(1);
      expect(env.host.synthetic[0]).toMatchObject({
        sessionID: "ses",
        description: "opencode-sandbox status",
      });
      expect(String(env.host.synthetic[0]?.text)).toContain("escalation=network");
      expect(String(env.host.synthetic[0]?.text)).toContain("readOnlyAgents=plan");
    } finally {
      env.close();
    }
  });

  test("MCP wrapping is opt-in, idempotent and leaves remote servers alone", async () => {
    if (!runnable) return;
    const off = await setup();
    try {
      off.host.mcpServers.set("local", { type: "local", command: ["server"] });
      off.host.applyMcp();
      expect(off.host.mcpServers.get("local")?.command).toEqual(["server"]);
    } finally {
      off.close();
    }
    const env = await setup({ sandboxMcp: true, sandboxMcpExclude: ["skip"] });
    try {
      env.host.mcpServers.set("local", {
        type: "local",
        command: ["server", "--x"],
        environment: { TOKEN: "v" },
      });
      env.host.mcpServers.set("skip", { type: "local", command: ["kept"] });
      env.host.mcpServers.set("remote", { type: "remote", url: "https://x.example/mcp" });
      env.host.applyMcp();
      env.host.applyMcp();
      const command = env.host.mcpServers.get("local")?.command as string[];
      expect(command.filter((token) => token === "mcp")).toHaveLength(1);
      expect(command.slice(-3)).toEqual(["--", "server", "--x"]);
      expect(command).toContain("--workspace");
      expect(command.slice(command.indexOf("--env"), command.indexOf("--env") + 2)).toEqual([
        "--env",
        "TOKEN",
      ]);
      expect(env.host.mcpServers.get("skip")?.command).toEqual(["kept"]);
      expect(env.host.mcpServers.get("remote")).toEqual({
        type: "remote",
        url: "https://x.example/mcp",
      });
    } finally {
      env.close();
    }
  });
});
