import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertNotSudoWrite,
  assertNotSystemPolicy,
  assertPolicyUsed,
  assertTargetOutsideWritable,
  normalizeMountPaths,
  parseInitArgs,
  policyFromArgs,
  runWizard,
  validatePolicy,
  type WizardIO,
  writePolicyFile,
} from "../scripts/init.ts";
import { parseOptionsSafe } from "../src/options.ts";
import { MAX_POLICY_BYTES, projectPolicyPath } from "../src/policy.ts";

function tempDir(prefix = "osb-init-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function fixture() {
  const root = tempDir();
  const workspace = path.join(root, "ws");
  const config = path.join(root, "config");
  const home = path.join(root, "home");
  fs.mkdirSync(workspace);
  fs.mkdirSync(home);
  return {
    root,
    workspace,
    config,
    home,
    target: path.join(config, "opencode-sandbox.json"),
  };
}

function cleanup(root: string): void {
  fs.rmSync(root, { recursive: true, force: true });
}

function fakeIO(answers: string[]): WizardIO {
  let index = 0;
  return {
    question: async () => {
      if (index >= answers.length) throw new Error("no wizard answer left");
      return answers[index++];
    },
  };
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

function isolatedEnv(f: ReturnType<typeof fixture>): Record<string, string> {
  return {
    HOME: f.home,
    XDG_CONFIG_HOME: path.join(f.root, "xdg"),
    OPENCODE_CONFIG_DIR: f.config,
  };
}

describe("parseInitArgs", () => {
  test("parses repeatable and equals-form options", () => {
    const args = parseInitArgs([
      "init",
      "--workspace=/tmp/ws",
      "--network=allow",
      "--writable",
      "/tmp/a",
      "--writable",
      "/tmp/b",
      "--pass-env",
      "TOKEN",
      "--webfetch-allow",
      "example.com",
      "--denied",
      ".env",
      "--force",
      "--print",
    ]);
    expect(args.workspace).toBe("/tmp/ws");
    expect(args.network).toBe("allow");
    expect(args.writablePaths).toEqual(["/tmp/a", "/tmp/b"]);
    expect(args.passEnv).toEqual(["TOKEN"]);
    expect(args.webfetchAllowlist).toEqual(["example.com"]);
    expect(args.deniedPaths).toEqual([".env"]);
    expect(args.force).toBe(true);
    expect(args.print).toBe(true);
  });

  test("rejects unknown, missing and unsafe values", () => {
    expect(() => parseInitArgs(["--bogus"])).toThrow("unknown option");
    expect(() => parseInitArgs(["--network"])).toThrow("requires a value");
    expect(() => parseInitArgs(["--network", "maybe"])).toThrow("deny or allow");
    expect(() => parseInitArgs(["--pass-env", "1TOKEN"])).toThrow(
      "not a valid environment variable"
    );
    expect(() => parseInitArgs(["--pass-env", "HOME"])).toThrow("reserved");
    expect(() => parseInitArgs(["--webfetch", "deny", "--webfetch-allow", "example.com"])).toThrow(
      "cannot be used"
    );
    expect(() => parseInitArgs(["--network-allow", "127.0.0.1"])).toThrow("not a hostname");
    expect(() => parseInitArgs(["--network-allow", "https://example.com"])).toThrow(
      "not a hostname"
    );
    expect(() => parseInitArgs(["--preset", "ruby"])).toThrow("auto, node, python, rust or go");
  });

  test("parses network allowlist, presets and project mode", () => {
    const args = parseInitArgs([
      "init",
      "--network-allow",
      "Example.COM",
      "--network-allow=*.npmjs.org:443",
      "--preset",
      "node",
      "--preset",
      "auto",
      "--project",
    ]);
    expect(args.networkAllowlist).toEqual(["Example.COM", "*.npmjs.org:443"]);
    expect(args.presets).toEqual(["node", "auto"]);
    expect(args.project).toBe(true);
  });
});

describe("policyFromArgs", () => {
  test("emits only the requested keys in a stable order", () => {
    const args = parseInitArgs([
      "--network",
      "allow",
      "--writable",
      "/tmp/a",
      "--readable",
      "/tmp/b",
      "--pass-env",
      "TOKEN",
      "--webfetch",
      "deny",
      "--denied",
      ".env",
    ]);
    expect(policyFromArgs(args)).toEqual({
      network: "allow",
      writablePaths: ["/tmp/a"],
      readablePaths: ["/tmp/b"],
      passEnv: ["TOKEN"],
      webfetch: "deny",
      deniedPaths: [".env"],
    });
  });

  test("normalizes network allowlist entries and expands presets", () => {
    const f = fixture();
    fs.writeFileSync(path.join(f.workspace, "package.json"), "{}\n");
    try {
      const args = parseInitArgs([
        "--workspace",
        f.workspace,
        "--network-allow",
        "Example.COM",
        "--preset",
        "node",
      ]);
      const policy = policyFromArgs(args);
      expect(policy.networkAllowlist).toEqual([
        "example.com",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "nodejs.org",
      ]);
      expect(policy).not.toHaveProperty("network");
    } finally {
      cleanup(f.root);
    }
  });
});

describe("validatePolicy", () => {
  test("accepts a normal widening and warns about it", () => {
    const f = fixture();
    const writable = path.join(f.root, "writable");
    const readable = path.join(f.root, "readable");
    fs.mkdirSync(writable);
    fs.mkdirSync(readable);
    try {
      const validated = validatePolicy(
        {
          network: "allow",
          writablePaths: [writable],
          readablePaths: [readable],
          passEnv: ["TOKEN"],
          deniedPaths: [".env"],
          webfetchAllowlist: ["example.com", "*.github.com"],
        },
        f.workspace
      );
      expect(validated.warnings.join("\n")).toContain("network: allow");
      expect(validated.warnings.join("\n")).toContain("TOKEN");
      expect(validated.warnings.join("\n")).toContain("readablePaths");
    } finally {
      cleanup(f.root);
    }
  });

  test("accepts a network allowlist and warns about the proxy boundary", () => {
    const f = fixture();
    try {
      const validated = validatePolicy(
        { networkAllowlist: ["registry.npmjs.org", "*.github.com:443"] },
        f.workspace
      );
      expect(validated.warnings.join("\n")).toContain("host proxy");
      expect(() => validatePolicy({ networkAllowlist: ["127.0.0.1"] }, f.workspace)).toThrow(
        "not a hostname"
      );
    } finally {
      cleanup(f.root);
    }
  });

  test("rejects paths and values the runtime would silently drop", () => {
    const f = fixture();
    const missing = path.join(f.root, "missing");
    try {
      expect(() => validatePolicy({ writablePaths: ["/"] }, f.workspace)).toThrow(
        "filesystem root"
      );
      expect(() => validatePolicy({ writablePaths: [missing] }, f.workspace)).toThrow(
        "does not exist"
      );
      expect(() => validatePolicy({ passEnv: ["1TOKEN"] }, f.workspace)).toThrow(
        "not a valid environment variable"
      );
      expect(() => validatePolicy({ deniedPaths: [""] }, f.workspace)).toThrow("must not be empty");
      expect(() =>
        validatePolicy({ webfetch: "deny", webfetchAllowlist: ["example.com"] }, f.workspace)
      ).toThrow("cannot be combined");
      expect(() => validatePolicy({ writablePaths: [os.homedir()] }, f.workspace)).toThrow(
        "host home"
      );
    } finally {
      cleanup(f.root);
    }
  });

  test("rejects a writable path that is also readable", () => {
    const f = fixture();
    const shared = path.join(f.root, "shared");
    fs.mkdirSync(shared);
    try {
      expect(() =>
        validatePolicy({ writablePaths: [shared], readablePaths: [shared] }, f.workspace)
      ).toThrow("both writable and readable");
    } finally {
      cleanup(f.root);
    }
  });

  test("rejects a policy the runtime would ignore as too large", () => {
    const f = fixture();
    try {
      expect(() =>
        validatePolicy({ deniedPaths: ["x".repeat(MAX_POLICY_BYTES)] }, f.workspace)
      ).toThrow("byte limit");
    } finally {
      cleanup(f.root);
    }
  });
});

describe("normalizeMountPaths", () => {
  test("pins mounts to absolute canonical paths and keeps denied paths relative", () => {
    const f = fixture();
    const writable = path.join(f.root, "writable");
    const readable = path.join(f.root, "readable");
    fs.mkdirSync(writable);
    fs.mkdirSync(readable);
    try {
      const normalized = normalizeMountPaths(
        {
          writablePaths: ["../writable"],
          readablePaths: ["../readable"],
          deniedPaths: [".env"],
        },
        f.workspace
      );
      expect(normalized.writablePaths).toEqual([fs.realpathSync.native(writable)]);
      expect(normalized.readablePaths).toEqual([fs.realpathSync.native(readable)]);
      expect(normalized.deniedPaths).toEqual([".env"]);
    } finally {
      cleanup(f.root);
    }
  });
});

describe("assertNotSystemPolicy", () => {
  test("refuses the system policy path, including through a symlink", () => {
    const f = fixture();
    const system = path.join(f.root, "etc", "opencode-sandbox.json");
    fs.mkdirSync(path.dirname(system), { recursive: true });
    fs.mkdirSync(f.config, { recursive: true });
    const link = path.join(f.config, "opencode-sandbox.json");
    fs.symlinkSync(system, link);
    try {
      expect(() => assertNotSystemPolicy(system, system)).toThrow("system policy");
      expect(() => assertNotSystemPolicy(link, system)).toThrow("system policy");
      expect(() => assertNotSystemPolicy(path.join(f.config, "other.json"), system)).not.toThrow();
    } finally {
      cleanup(f.root);
    }
  });
});

describe("assertNotSudoWrite", () => {
  test("refuses root-via-sudo user policies but allows the real user", () => {
    expect(() => assertNotSudoWrite(0, "1000")).toThrow("sudo");
    expect(() => assertNotSudoWrite(1000, "1000")).not.toThrow();
    expect(() => assertNotSudoWrite(0, undefined)).not.toThrow();
    expect(() => assertNotSudoWrite(0, "0")).not.toThrow();
  });
});

describe("assertTargetOutsideWritable", () => {
  test("refuses a policy inside a writable mount, including a symlinked mount", () => {
    const f = fixture();
    const linked = path.join(f.root, "linked");
    fs.symlinkSync(f.root, linked);
    try {
      expect(() => assertTargetOutsideWritable(f.target, [f.root], f.workspace)).toThrow(
        "writablePaths"
      );
      expect(() => assertTargetOutsideWritable(f.target, [linked], f.workspace)).toThrow(
        "writablePaths"
      );
      expect(() => assertTargetOutsideWritable(f.target, [f.home], f.workspace)).not.toThrow();
    } finally {
      cleanup(f.root);
    }
  });
});

describe("assertPolicyUsed", () => {
  test("fails when the runtime would ignore the written file", () => {
    expect(() => assertPolicyUsed(true, false)).not.toThrow();
    expect(() => assertPolicyUsed(false, true)).toThrow("system policy is invalid");
    expect(() => assertPolicyUsed(false, false)).toThrow("not active");
  });
});

describe("writePolicyFile", () => {
  test("creates the parent, writes mode 0600 and parses as a policy", () => {
    const f = fixture();
    try {
      const policy = { network: "allow", deniedPaths: [".env"] };
      writePolicyFile(f.target, policy, false, f.workspace);
      const stat = fs.statSync(f.target);
      expect(stat.mode & 0o777).toBe(0o600);
      expect(JSON.parse(fs.readFileSync(f.target, "utf8"))).toEqual(policy);
      const parsed = parseOptionsSafe(JSON.parse(fs.readFileSync(f.target, "utf8")), f.workspace);
      expect(parsed.errors).toEqual([]);
      expect(parsed.options.network).toBe("allow");
    } finally {
      cleanup(f.root);
    }
  });

  test("refuses to overwrite without --force and overwrites with --force", () => {
    const f = fixture();
    try {
      writePolicyFile(f.target, { network: "allow" }, false, f.workspace);
      expect(() => writePolicyFile(f.target, { network: "deny" }, false, f.workspace)).toThrow(
        "already exists"
      );
      expect(JSON.parse(fs.readFileSync(f.target, "utf8"))).toEqual({ network: "allow" });
      writePolicyFile(f.target, { network: "deny" }, true, f.workspace);
      expect(JSON.parse(fs.readFileSync(f.target, "utf8"))).toEqual({ network: "deny" });
    } finally {
      cleanup(f.root);
    }
  });

  test("refuses a symlink target even with --force", () => {
    const f = fixture();
    const real = path.join(f.root, "real.json");
    fs.writeFileSync(real, "keep\n");
    fs.mkdirSync(f.config);
    const link = path.join(f.config, "policy.json");
    fs.symlinkSync(real, link);
    try {
      expect(() => writePolicyFile(link, { network: "allow" }, true, f.workspace)).toThrow(
        "symlink"
      );
      expect(fs.readFileSync(real, "utf8")).toBe("keep\n");
    } finally {
      cleanup(f.root);
    }
  });

  test("refuses a target inside the workspace without creating it", () => {
    const f = fixture();
    const nested = path.join(f.workspace, "config");
    try {
      expect(() =>
        writePolicyFile(path.join(nested, "policy.json"), {}, false, f.workspace)
      ).toThrow("inside the workspace");
      expect(fs.existsSync(nested)).toBe(false);
    } finally {
      cleanup(f.root);
    }
  });
});

describe("runWizard", () => {
  test("defaults to secure values and hides .env", async () => {
    const policy = await runWizard(fakeIO(["", "", "", "", "", "", ""]));
    expect(policy).toEqual({ deniedPaths: [".env"] });
  });

  test("collects network, mounts, env and a webfetch allowlist", async () => {
    const policy = await runWizard(
      fakeIO([
        "y",
        "/tmp/a, /tmp/b",
        "/tmp/c",
        "TOKEN, CI",
        "n",
        "cache",
        "y",
        "y",
        "example.com, *.github.com",
      ])
    );
    expect(policy).toEqual({
      network: "allow",
      writablePaths: ["/tmp/a", "/tmp/b"],
      readablePaths: ["/tmp/c"],
      passEnv: ["TOKEN", "CI"],
      deniedPaths: ["cache"],
      webfetch: "allow",
      webfetchAllowlist: ["example.com", "*.github.com"],
    });
  });

  test("rejects an empty webfetch allowlist", async () => {
    await expect(runWizard(fakeIO(["", "", "", "", "n", "", "y", "y", ""]))).rejects.toThrow(
      "at least one hostname"
    );
  });
});

describe("init CLI", () => {
  test("prints usage and routes the init help", () => {
    const top = cli(["--help"]);
    expect(top.code).toBe(0);
    expect(top.stdout).toContain("init");
    const init = cli(["init", "--help"]);
    expect(init.code).toBe(0);
    expect(init.stdout).toContain("Usage: opencode-sandbox init");
  });

  test("--print emits JSON without writing and keeps warnings on stderr", () => {
    const f = fixture();
    try {
      const result = cli(
        ["init", "--workspace", f.workspace, "--network", "allow", "--denied", ".env", "--print"],
        isolatedEnv(f)
      );
      expect(result.code).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({
        network: "allow",
        deniedPaths: [".env"],
      });
      expect(result.stderr).toContain("network: allow");
      expect(fs.existsSync(f.target)).toBe(false);
    } finally {
      cleanup(f.root);
    }
  });

  test("writes and verifies a per-project policy with --project", () => {
    const f = fixture();
    try {
      const result = cli(
        [
          "init",
          "--workspace",
          f.workspace,
          "--project",
          "--network-allow",
          "Example.COM",
          "--denied",
          ".env",
        ],
        isolatedEnv(f)
      );
      expect(result.code).toBe(0);
      const target = projectPolicyPath(f.workspace, isolatedEnv(f), "linux");
      expect(result.stdout).toContain(`init: wrote ${target}`);
      expect(JSON.parse(fs.readFileSync(target, "utf8"))).toEqual({
        networkAllowlist: ["example.com"],
        deniedPaths: [".env"],
      });
      expect(fs.statSync(target).mode & 0o777).toBe(0o600);
      expect(result.stdout).toContain("network=allowlist(1)");
    } finally {
      cleanup(f.root);
    }
  });

  test("--print with no flags is an empty policy", () => {
    const f = fixture();
    try {
      const result = cli(["init", "--workspace", f.workspace, "--print"], isolatedEnv(f));
      expect(result.code).toBe(0);
      expect(JSON.parse(result.stdout)).toEqual({});
    } finally {
      cleanup(f.root);
    }
  });

  test("writes the user policy and reports the effective policy", () => {
    const f = fixture();
    const shared = path.join(f.root, "shared");
    fs.mkdirSync(shared);
    try {
      const result = cli(
        [
          "init",
          "--workspace",
          f.workspace,
          "--network",
          "allow",
          "--writable",
          shared,
          "--denied",
          ".env",
        ],
        isolatedEnv(f)
      );
      expect(result.code).toBe(0);
      expect(result.stdout).toContain(`init: wrote ${f.target}`);
      expect(result.stdout).toContain("effective: network=allow");
      const stat = fs.statSync(f.target);
      expect(stat.mode & 0o777).toBe(0o600);
      const policy = JSON.parse(fs.readFileSync(f.target, "utf8"));
      expect(policy).toEqual({
        network: "allow",
        writablePaths: [shared],
        deniedPaths: [".env"],
      });
    } finally {
      cleanup(f.root);
    }
  });

  test("refuses overwrite and accepts --force", () => {
    const f = fixture();
    fs.mkdirSync(f.config);
    fs.writeFileSync(f.target, "{}\n", { mode: 0o600 });
    try {
      const refused = cli(
        ["init", "--workspace", f.workspace, "--network", "allow"],
        isolatedEnv(f)
      );
      expect(refused.code).toBe(1);
      expect(refused.stderr).toContain("already exists");
      const forced = cli(
        ["init", "--workspace", f.workspace, "--network", "allow", "--force"],
        isolatedEnv(f)
      );
      expect(forced.code).toBe(0);
      expect(JSON.parse(fs.readFileSync(f.target, "utf8"))).toEqual({ network: "allow" });
    } finally {
      cleanup(f.root);
    }
  });

  test("writes relative mounts as absolute paths", () => {
    const f = fixture();
    const shared = path.join(f.root, "shared");
    fs.mkdirSync(shared);
    try {
      const result = cli(
        ["init", "--workspace", f.workspace, "--writable", "../shared", "--denied", ".env"],
        isolatedEnv(f)
      );
      expect(result.code).toBe(0);
      const policy = JSON.parse(fs.readFileSync(f.target, "utf8"));
      expect(policy.writablePaths).toEqual([fs.realpathSync.native(shared)]);
      expect(policy.deniedPaths).toEqual([".env"]);
    } finally {
      cleanup(f.root);
    }
  });

  test("requires options when stdin is not a TTY", () => {
    const f = fixture();
    try {
      const result = cli(["init", "--workspace", f.workspace], isolatedEnv(f));
      expect(result.code).toBe(2);
      expect(result.stderr).toContain("interactive terminal");
    } finally {
      cleanup(f.root);
    }
  });

  test("reports an invalid policy before writing", () => {
    const f = fixture();
    try {
      const result = cli(
        ["init", "--workspace", f.workspace, "--writable", path.join(f.root, "missing")],
        isolatedEnv(f)
      );
      expect(result.code).toBe(1);
      expect(result.stderr).toContain("does not exist");
      expect(fs.existsSync(f.target)).toBe(false);
    } finally {
      cleanup(f.root);
    }
  });

  test("refuses a policy inside a writable mount", () => {
    const f = fixture();
    const writable = path.join(f.root, "writable");
    const config = path.join(writable, "config");
    const target = path.join(config, "opencode-sandbox.json");
    fs.mkdirSync(writable);
    try {
      const result = cli(
        ["init", "--workspace", f.workspace, "--writable", writable, "--denied", ".env"],
        { ...isolatedEnv(f), OPENCODE_CONFIG_DIR: config }
      );
      expect(result.code).toBe(1);
      expect(result.stderr).toContain("writablePaths");
      expect(fs.existsSync(target)).toBe(false);
    } finally {
      cleanup(f.root);
    }
  });

  test("rejects an unknown command", () => {
    const result = cli(["bogus"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("unknown command");
  });

  test("keeps version and option-only doctor invocations working", () => {
    const version = cli(["--version"]);
    expect(version.code).toBe(0);
    expect(version.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);

    const optionOnly = cli(["--bogus"]);
    expect(optionOnly.code).toBe(2);
    expect(optionOnly.stderr).toContain("Usage: opencode-sandbox doctor");
  });
});
