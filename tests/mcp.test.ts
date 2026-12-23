import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseMcpArgs } from "../scripts/mcp.ts";
import { resolveSandboxBinary } from "../src/binary.ts";
import { probe } from "../src/probe.ts";

function tempDir(prefix = "osb-mcp-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function cli(
  args: string[],
  options: {
    env?: Record<string, string | undefined>;
    stdin?: string;
  } = {}
): { code: number; stdout: string; stderr: string } {
  const result = Bun.spawnSync({
    cmd: [process.execPath, path.resolve(import.meta.dir, "..", "scripts", "cli.ts"), ...args],
    env: { ...process.env, ...(options.env ?? {}) },
    stdin: options.stdin === undefined ? "ignore" : Buffer.from(options.stdin),
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    code: result.exitCode ?? 1,
    stdout: result.stdout.toString(),
    stderr: result.stderr.toString(),
  };
}

function isolatedEnv(root: string): Record<string, string> {
  const env: Record<string, string> = {
    OPENCODE_CONFIG_DIR: path.join(root, "config"),
    XDG_CONFIG_HOME: path.join(root, "xdg"),
    OPENCODE_SANDBOX_AUDIT: "0",
  };
  // On macOS the runtime directory must live outside the OS temp dirs (the
  // Seatbelt profile allows writes there), so keep the real HOME for it.
  if (process.platform !== "darwin") env.HOME = path.join(root, "home");
  return env;
}

describe("parseMcpArgs", () => {
  test("parses workspace flags and the server command after --", () => {
    expect(
      parseMcpArgs(["mcp", "--workspace", "/ws", "--", "npx", "-y", "server", "--flag"])
    ).toEqual({
      workspace: "/ws",
      env: [],
      command: ["npx", "-y", "server", "--flag"],
      help: false,
    });
    expect(parseMcpArgs(["--workspace=/ws", "--", "cat"])).toEqual({
      workspace: "/ws",
      env: [],
      command: ["cat"],
      help: false,
    });
  });

  test("rejects missing commands, unknown options and missing workspace values", () => {
    expect(() => parseMcpArgs(["mcp"])).toThrow("missing server command");
    expect(() => parseMcpArgs(["--"])).toThrow("missing server command");
    expect(() => parseMcpArgs(["--bogus", "--", "cat"])).toThrow("unknown option");
    expect(() => parseMcpArgs(["--workspace"])).toThrow("requires a directory");
    expect(() => parseMcpArgs(["--workspace="])).toThrow("requires a directory");
  });
});

describe("mcp CLI", () => {
  test("prints usage on stderr so stdout stays protocol-clean", () => {
    const result = cli(["mcp", "--help"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toBe("");
    expect(result.stderr).toContain("Usage: opencode-sandbox mcp");
  });

  test("fails closed on an invalid workspace without starting the server", () => {
    const result = cli(["mcp", "--workspace", "/definitely/not/here", "--", "cat"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("not a directory");
  });

  test("runs a stdio server inside the sandbox with clean stdout", async () => {
    const platform = process.platform === "darwin" ? "darwin" : "linux";
    const binary = resolveSandboxBinary(platform);
    const available = binary.ok ? (await probe(platform, binary.path)).available : false;
    const required =
      platform === "linux"
        ? process.env.SANDBOX_REQUIRE_BWRAP === "1"
        : process.env.SANDBOX_REQUIRE_SANDBOX_EXEC === "1";
    if (!available && !required) return;

    const root = tempDir();
    const workspace = path.join(root, "ws");
    fs.mkdirSync(workspace);
    fs.mkdirSync(path.join(root, "home"));
    try {
      const result = cli(
        [
          "mcp",
          "--workspace",
          workspace,
          "--",
          "/bin/sh",
          "-c",
          'read line; printf "reply:%s\\n" "$line"',
        ],
        { env: isolatedEnv(root), stdin: "ping\n" }
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toBe("reply:ping\n");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("SIGTERM stops a server promptly in a repository workspace", async () => {
    const platform = process.platform === "darwin" ? "darwin" : "linux";
    const binary = resolveSandboxBinary(platform);
    const available = binary.ok ? (await probe(platform, binary.path)).available : false;
    const required =
      platform === "linux"
        ? process.env.SANDBOX_REQUIRE_BWRAP === "1"
        : process.env.SANDBOX_REQUIRE_SANDBOX_EXEC === "1";
    if (!available && !required) return;

    const root = tempDir();
    const workspace = path.join(root, "ws");
    fs.mkdirSync(path.join(workspace, ".git", "objects"), { recursive: true });
    fs.mkdirSync(path.join(workspace, ".git", "refs"), { recursive: true });
    fs.writeFileSync(path.join(workspace, ".git", "HEAD"), "ref: refs/heads/main\n");
    fs.writeFileSync(path.join(workspace, ".git", "config"), "[core]\n\tbare = false\n");
    fs.mkdirSync(path.join(root, "home"));
    try {
      const child = Bun.spawn({
        cmd: [
          process.execPath,
          path.resolve(import.meta.dir, "..", "scripts", "cli.ts"),
          "mcp",
          "--workspace",
          workspace,
          "--",
          "/bin/sh",
          "-c",
          "printf ready; exec sleep 30",
        ],
        env: { ...process.env, ...isolatedEnv(root) },
        stdin: "ignore",
        stdout: "pipe",
        stderr: "ignore",
      });
      const reader = child.stdout.getReader();
      await reader.read(); // "ready": the server runs inside the sandbox
      const started = Date.now();
      child.kill("SIGTERM");
      expect(await child.exited).toBe(143);
      expect(Date.now() - started).toBeLessThan(5000);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("applies the trusted policy network allowlist to the MCP server", async () => {
    const platform = process.platform === "darwin" ? "darwin" : "linux";
    const binary = resolveSandboxBinary(platform);
    const available = binary.ok ? (await probe(platform, binary.path)).available : false;
    const required =
      platform === "linux"
        ? process.env.SANDBOX_REQUIRE_BWRAP === "1"
        : process.env.SANDBOX_REQUIRE_SANDBOX_EXEC === "1";
    if (!available && !required) return;

    const root = tempDir();
    const workspace = path.join(root, "ws");
    const config = path.join(root, "config");
    fs.mkdirSync(workspace);
    fs.mkdirSync(config, { recursive: true });
    // A port-specific rule with a live local server is covered by the network
    // proxy unit tests; here assert the bridge environment is injected.
    fs.writeFileSync(
      path.join(config, "opencode-sandbox.json"),
      JSON.stringify({ networkAllowlist: ["localhost:80"] }),
      { mode: 0o600 }
    );
    try {
      const result = cli(
        [
          "mcp",
          "--workspace",
          workspace,
          "--",
          "/bin/sh",
          "-c",
          'printf "%s|%s\\n" "$HTTP_PROXY" "$ALL_PROXY"',
        ],
        { env: isolatedEnv(root) }
      );
      expect(result.code).toBe(0);
      const [http, socks] = result.stdout.trim().split("|");
      expect(http).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
      expect(socks).toMatch(/^socks5h:\/\/127\.0\.0\.1:\d+$/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
