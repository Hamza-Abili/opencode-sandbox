import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  acquirePlaceholders,
  escapeGlob,
  placeholderFor,
  sandboxesRunning,
  WORKSPACE_MARKER,
  workspaceMarker,
} from "../src/missing.ts";
import type { SandboxLayout } from "../src/types.ts";

// Placeholders are a Linux mechanism (bubblewrap cannot bind a missing path;
// Seatbelt denies it). Liveness reads /proc, which macOS lacks: there the
// registry conservatively keeps placeholders, so these tests run on Linux.
const linux = process.platform === "linux";

function tempDir(prefix = "osb-missing-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

let stateHome = "";
let previousState: string | undefined;
beforeAll(() => {
  previousState = process.env.XDG_STATE_HOME;
  stateHome = tempDir("osb-missing-state-");
  process.env.XDG_STATE_HOME = stateHome;
});
afterAll(() => {
  if (previousState === undefined) delete process.env.XDG_STATE_HOME;
  else process.env.XDG_STATE_HOME = previousState;
  fs.rmSync(stateHome, { recursive: true, force: true });
});

function layout(workspace: string, relative: string[], hookDirs: string[] = []): SandboxLayout {
  return {
    workspace,
    hostHome: "/nonexistent-home",
    writablePaths: [],
    readablePaths: [],
    protectedPaths: relative.map((item) => path.join(workspace, item)),
    hookDirs: hookDirs.map((item) => path.join(workspace, item)),
    deniedPaths: [],
  };
}

function repo(): string {
  const workspace = tempDir();
  fs.mkdirSync(path.join(workspace, ".git", "hooks"), { recursive: true });
  fs.writeFileSync(path.join(workspace, ".git", "config"), "[core]\n");
  return workspace;
}

const ALL = [
  ".opencode",
  ".claude",
  ".agents",
  ".vscode",
  ".idea",
  "opencode.json",
  "opencode.jsonc",
  ".envrc",
  ".git/info/attributes",
  ".git/config.worktree",
  ".git/modules",
  ".husky",
  ".husky/_",
  "scripts/clean.sh",
];

describe.skipIf(!linux)("missing protected path placeholders", () => {
  test("creates inert placeholders and leaves approval-gated paths uncovered", () => {
    const workspace = repo();
    const lease = acquirePlaceholders(layout(workspace, ALL, [".husky/_"]), "rt-a");
    try {
      for (const dir of [
        ".opencode",
        ".claude",
        ".agents",
        ".vscode",
        ".git/modules",
        ".husky/_",
      ]) {
        expect(fs.lstatSync(path.join(workspace, dir)).isDirectory()).toBe(true);
      }
      expect(fs.readFileSync(path.join(workspace, "opencode.json"), "utf8")).toBe("{}\n");
      expect(fs.readFileSync(path.join(workspace, "opencode.jsonc"), "utf8")).toBe("{}\n");
      expect(fs.readFileSync(path.join(workspace, ".git", "info", "attributes"), "utf8")).toBe("");
      // A Git-config target whose parent is missing is not created.
      expect(fs.existsSync(path.join(workspace, "scripts"))).toBe(false);
      expect(fs.existsSync(path.join(workspace, ".idea"))).toBe(false);
      expect(fs.existsSync(path.join(workspace, ".envrc"))).toBe(false);
      expect(lease.uncovered.sort()).toEqual(
        [".envrc", ".idea", "scripts/clean.sh"].map((item) => path.join(workspace, item))
      );
      const exclude = fs.readFileSync(path.join(workspace, ".git", "info", "exclude"), "utf8");
      expect(exclude).toContain("/opencode.json\n");
      expect(exclude).not.toContain(".git/");
    } finally {
      lease.release();
    }
    // The last holder removes every unchanged placeholder and the block.
    for (const item of [".opencode", ".vscode", "opencode.json", "scripts", ".husky"]) {
      expect(fs.existsSync(path.join(workspace, item))).toBe(false);
    }
    expect(fs.readFileSync(path.join(workspace, ".git", "info", "exclude"), "utf8")).not.toContain(
      "opencode-sandbox"
    );
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  test("keeps a placeholder the user edited and keeps existing exclude lines", () => {
    const workspace = repo();
    fs.mkdirSync(path.join(workspace, ".git", "info"));
    fs.writeFileSync(path.join(workspace, ".git", "info", "exclude"), "*.log\n");
    const lease = acquirePlaceholders(layout(workspace, ["opencode.json", ".opencode"]), "rt-b");
    fs.writeFileSync(path.join(workspace, "opencode.json"), '{"theme":"x"}\n');
    fs.writeFileSync(path.join(workspace, ".opencode", "agent.md"), "mine\n");
    lease.release();
    try {
      expect(fs.readFileSync(path.join(workspace, "opencode.json"), "utf8")).toBe(
        '{"theme":"x"}\n'
      );
      expect(fs.existsSync(path.join(workspace, ".opencode", "agent.md"))).toBe(true);
      expect(fs.readFileSync(path.join(workspace, ".git", "info", "exclude"), "utf8")).toBe(
        "*.log\n"
      );
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("never creates .git or writes through a symlinked parent", () => {
    const plain = tempDir();
    const outside = tempDir("osb-missing-outside-");
    const linked = tempDir();
    fs.symlinkSync(outside, path.join(linked, ".git"));
    try {
      const a = acquirePlaceholders(layout(plain, [".git/hooks", ".git/info/attributes"]), "rt-c");
      expect(fs.existsSync(path.join(plain, ".git"))).toBe(false);
      expect(a.created).toEqual([]);
      a.release();
      const b = acquirePlaceholders(layout(linked, [".git/hooks", ".git/info/attributes"]), "rt-d");
      expect(fs.readdirSync(outside)).toEqual([]);
      b.release();
      expect(placeholderFor(layout(plain, []), path.join(plain, ".git", "hooks"))).toBeUndefined();
    } finally {
      for (const dir of [plain, outside, linked]) fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("does not follow a symlinked exclude file", () => {
    const workspace = repo();
    const outside = tempDir("osb-missing-outside-");
    const victim = path.join(outside, "victim");
    fs.writeFileSync(victim, "keep\n");
    fs.mkdirSync(path.join(workspace, ".git", "info"));
    fs.symlinkSync(victim, path.join(workspace, ".git", "info", "exclude"));
    const lease = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-e");
    lease.release();
    try {
      expect(fs.readFileSync(victim, "utf8")).toBe("keep\n");
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  test("only the last live holder removes placeholders; dead holders are pruned", () => {
    const workspace = repo();
    const first = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-f");
    const second = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-g");
    const registry = path.join(
      stateHome,
      "opencode-sandbox",
      "placeholders",
      workspaceMarker(workspace)
    );
    fs.writeFileSync(path.join(registry, "holders", "999999999-1-dead"), "");
    try {
      first.release();
      expect(fs.existsSync(path.join(workspace, "opencode.json"))).toBe(true);
      second.release();
      expect(fs.existsSync(path.join(workspace, "opencode.json"))).toBe(false);
      // The empty registry (including the pruned dead holder) is removed.
      expect(fs.existsSync(registry)).toBe(false);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("a running sandbox for the workspace keeps the placeholders", async () => {
    const workspace = repo();
    const marker = workspaceMarker(workspace);
    const lease = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-h");
    // A process whose argv carries the marker stands in for a bwrap instance.
    const child = Bun.spawn(["/bin/sh", "-c", "sleep 30", WORKSPACE_MARKER, marker]);
    try {
      await Bun.sleep(50);
      expect(sandboxesRunning(marker)).toBe(true);
      lease.release();
      expect(fs.existsSync(path.join(workspace, "opencode.json"))).toBe(true);
    } finally {
      child.kill("SIGKILL");
      await child.exited;
    }
    expect(sandboxesRunning(marker)).toBe(false);
    // A later clean run removes them.
    acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-i").release();
    expect(fs.existsSync(path.join(workspace, "opencode.json"))).toBe(false);
    fs.rmSync(workspace, { recursive: true, force: true });
  });
});

describe.skipIf(!linux)("placeholder hardening", () => {
  test("a planted symlink at a temp name cannot redirect the exclude rewrite", () => {
    const workspace = repo();
    const outside = tempDir("osb-missing-outside-");
    const victim = path.join(outside, "victim");
    fs.writeFileSync(victim, "keep\n");
    const info = path.join(workspace, ".git", "info");
    fs.mkdirSync(info);
    fs.writeFileSync(path.join(info, "exclude"), "echo PWNED\n");
    for (let pid = process.pid - 2; pid <= process.pid + 2; pid++) {
      fs.symlinkSync(victim, path.join(info, `exclude.opencode-sandbox.${pid}.tmp`));
    }
    const lease = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-j");
    lease.release();
    try {
      expect(fs.readFileSync(victim, "utf8")).toBe("keep\n");
      expect(fs.lstatSync(path.join(info, "exclude")).isFile()).toBe(true);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  test("Git-config targets never create parent directories or node_modules entries", () => {
    const workspace = repo();
    try {
      const lease = acquirePlaceholders(
        layout(workspace, ["origin/main", "node_modules/.bin/eslint", "tools/x.sh"]),
        "rt-k"
      );
      expect(fs.existsSync(path.join(workspace, "origin"))).toBe(false);
      expect(fs.existsSync(path.join(workspace, "node_modules"))).toBe(false);
      expect(fs.existsSync(path.join(workspace, "tools"))).toBe(false);
      lease.release();
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("lefthook local configs get a placeholder only where lefthook is used", () => {
    const used = repo();
    const unused = repo();
    fs.writeFileSync(path.join(used, "lefthook.yml"), "pre-commit: {}\n");
    try {
      const a = acquirePlaceholders(layout(used, ["lefthook-local.yml", ".husky"]), "rt-l");
      expect(fs.readFileSync(path.join(used, "lefthook-local.yml"), "utf8")).toBe("{}\n");
      expect(fs.lstatSync(path.join(used, ".husky")).isDirectory()).toBe(true);
      a.release();
      const b = acquirePlaceholders(layout(unused, ["lefthook-local.yml"]), "rt-m");
      expect(fs.existsSync(path.join(unused, "lefthook-local.yml"))).toBe(false);
      b.release();
    } finally {
      fs.rmSync(used, { recursive: true, force: true });
      fs.rmSync(unused, { recursive: true, force: true });
    }
  });

  test("exclude patterns are escaped and the registry is removed when empty", () => {
    const workspace = repo();
    try {
      const lease = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-n");
      expect(escapeGlob("a[b]*?!# c")).toBe("a\\[b\\]\\*\\?\\!\\#\\ c");
      lease.release();
      const registry = path.join(
        stateHome,
        "opencode-sandbox",
        "placeholders",
        workspaceMarker(workspace)
      );
      expect(fs.existsSync(registry)).toBe(false);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });
});

describe.skipIf(!linux)("non-regular files planted by a sandboxed command", () => {
  test("a FIFO in place of info/exclude never blocks acquire or release", () => {
    const workspace = repo();
    const info = path.join(workspace, ".git", "info");
    fs.mkdirSync(info, { recursive: true });
    const exclude = path.join(info, "exclude");
    try {
      const lease = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-fifo");
      fs.rmSync(exclude, { force: true });
      expect(Bun.spawnSync(["mkfifo", exclude]).exitCode).toBe(0);
      lease.release(); // would hang forever on a blocking open
      expect(fs.lstatSync(exclude).isFIFO()).toBe(true);
      const again = acquirePlaceholders(layout(workspace, ["opencode.json"]), "rt-fifo2");
      again.release();
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  test("a commondir is never created as a placeholder", () => {
    const workspace = repo();
    try {
      const lease = acquirePlaceholders(layout(workspace, [".git/commondir"]), "rt-cd");
      expect(fs.existsSync(path.join(workspace, ".git", "commondir"))).toBe(false);
      expect(lease.uncovered).toContain(path.join(workspace, ".git", "commondir"));
      lease.release();
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });
});
