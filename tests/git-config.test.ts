import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { findRepository, gitExecTargets, parseGitConfig, pathTokens } from "../src/git-config.ts";
import { protectedPaths } from "../src/protected.ts";

function tempDir(prefix = "osb-gitcfg-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

/** Isolated git sources: no system file, an empty fake home. */
function sources(home: string) {
  return { home, env: { GIT_CONFIG_NOSYSTEM: "1", XDG_CONFIG_HOME: path.join(home, ".config") } };
}

function repo(config: string): { workspace: string; home: string } {
  const workspace = tempDir();
  const home = tempDir("osb-gitcfg-home-");
  fs.mkdirSync(path.join(workspace, ".git", "hooks"), { recursive: true });
  fs.writeFileSync(path.join(workspace, ".git", "config"), config);
  return { workspace, home };
}

describe("git config parser", () => {
  test("parses sections, subsections, quotes, comments and continuations", () => {
    const entries = parseGitConfig(
      [
        "[core]",
        "\thooksPath = .husky/_ # husky",
        '[filter "lfs"]',
        '\tclean = "git-lfs clean -- %f"',
        "[alias]",
        "\tx = !./scripts/x.sh \\",
        "\t  --flag",
        "; comment",
        "[Include]",
        "\tpath = ../shared.gitconfig",
        "[core] editor = vim",
      ].join("\n"),
      "/repo/.git/config"
    );
    const map = Object.fromEntries(entries.map((entry) => [entry.key, entry.value]));
    expect(map["core.hookspath"]).toBe(".husky/_");
    expect(map["filter.lfs.clean"]).toBe("git-lfs clean -- %f");
    expect(map["alias.x"]).toBe("!./scripts/x.sh --flag");
    expect(map["include.path"]).toBe("../shared.gitconfig");
    expect(map["core.editor"]).toBe("vim");
  });

  test("extracts only path-like tokens", () => {
    expect(pathTokens("!./scripts/x.sh --flag $HOME")).toEqual(["./scripts/x.sh"]);
    expect(pathTokens("git-lfs clean -- %f")).toEqual([]);
    expect(pathTokens("sh tools/clean.sh")).toEqual(["tools/clean.sh"]);
  });
});

describe("workspace git exec targets", () => {
  test("covers less common command keys and the environment", () => {
    const { workspace, home } = repo(
      [
        '[submodule "x"]',
        "\tupdate = !./tools/update.sh",
        '[trailer "t"]',
        "\tcommand = ./tools/trailer.sh",
        "[init]",
        "\ttemplateDir = .git-template",
        "[core]",
        "\thooksPath",
      ].join("\n")
    );
    try {
      const targets = gitExecTargets(workspace, {
        home,
        env: {
          GIT_CONFIG_NOSYSTEM: "1",
          XDG_CONFIG_HOME: path.join(home, ".config"),
          GIT_CONFIG_COUNT: "1",
          GIT_CONFIG_KEY_0: "core.fsmonitor",
          GIT_CONFIG_VALUE_0: "./env-monitor.sh",
        },
      });
      expect(targets.files).toEqual(
        expect.arrayContaining(
          ["tools/update.sh", "tools/trailer.sh", "env-monitor.sh"].map((item) =>
            path.join(workspace, item)
          )
        )
      );
      // A valueless hooksPath is a boolean, not the path "true"; the
      // template directory is a directory target.
      expect(targets.hookDirs).toEqual([path.join(workspace, ".git-template")]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("protects workspace targets of hooks in an outside hooksPath", () => {
    const { workspace, home } = repo("[core]\n");
    const hooks = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "osb-hooks-")));
    fs.writeFileSync(path.join(home, ".gitconfig"), `[core]\n\thooksPath = ${hooks}\n`);
    fs.writeFileSync(path.join(workspace, "hook.sh"), "#!/bin/sh\n");
    fs.symlinkSync(path.join(workspace, "hook.sh"), path.join(hooks, "pre-commit"));
    try {
      expect(protectedPaths(workspace, [], sources(home))).toContain(
        path.join(workspace, "hook.sh")
      );
    } finally {
      for (const dir of [workspace, home, hooks]) fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("protects a relative core.hooksPath (Husky)", () => {
    const { workspace, home } = repo("[core]\n\thooksPath = .husky/_\n");
    try {
      const targets = gitExecTargets(workspace, sources(home));
      expect(targets.hookDirs).toEqual([path.join(workspace, ".husky", "_")]);
      const paths = protectedPaths(workspace, [], sources(home));
      expect(paths).toContain(path.join(workspace, ".husky", "_"));
      expect(paths).toContain(path.join(workspace, ".husky"));
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("a global relative hooksPath applies to every repository", () => {
    const { workspace, home } = repo("[core]\n");
    fs.writeFileSync(path.join(home, ".gitconfig"), "[core]\n\thooksPath = .githooks\n");
    try {
      expect(gitExecTargets(workspace, sources(home)).hookDirs).toEqual([
        path.join(workspace, ".githooks"),
      ]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("the last hooksPath wins and an outside hooksPath is ignored", () => {
    const { workspace, home } = repo("[core]\n\thooksPath = .husky\n");
    fs.writeFileSync(path.join(home, ".gitconfig"), "[core]\n\thooksPath = ~/hooks\n");
    try {
      // Local config comes after global: .husky wins.
      expect(gitExecTargets(workspace, sources(home)).hookDirs).toEqual([
        path.join(workspace, ".husky"),
      ]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
    const outside = repo("[core]\n\thooksPath = ~/hooks\n");
    try {
      expect(gitExecTargets(outside.workspace, sources(outside.home)).hookDirs).toEqual([]);
    } finally {
      fs.rmSync(outside.workspace, { recursive: true, force: true });
      fs.rmSync(outside.home, { recursive: true, force: true });
    }
  });

  test("refuses a hooksPath that is the workspace root", () => {
    const { workspace, home } = repo("[core]\n\thooksPath = .\n");
    try {
      expect(() => gitExecTargets(workspace, sources(home))).toThrow(/workspace root/);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("protects included config files and command scripts inside the workspace", () => {
    const { workspace, home } = repo(
      [
        "[include]",
        "\tpath = ../shared.gitconfig",
        '[includeIf "gitdir:/nowhere/"]',
        "\tpath = ../conditional.gitconfig",
        '[filter "x"]',
        "\tclean = ./bin/clean %f",
        "[alias]",
        "\tsafe = log --oneline ./docs",
        "\trun = !sh tools/run.sh",
      ].join("\n")
    );
    fs.writeFileSync(
      path.join(workspace, "shared.gitconfig"),
      "[core]\n\tfsmonitor = ./scripts/monitor.sh\n"
    );
    try {
      const targets = gitExecTargets(workspace, sources(home));
      expect(targets.files).toEqual(
        expect.arrayContaining([
          path.join(workspace, "bin", "clean"),
          path.join(workspace, "conditional.gitconfig"),
          path.join(workspace, "scripts", "monitor.sh"),
          path.join(workspace, "shared.gitconfig"),
        ])
      );
      // Aliases run only when the user types them: never protected.
      expect(targets.files).not.toContain(path.join(workspace, "tools", "run.sh"));
      expect(targets.files).not.toContain(path.join(workspace, "docs"));
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("resolves the repository from a subdirectory workspace", () => {
    const { workspace: root, home } = repo("[core]\n\thooksPath = app/hooks\n");
    const workspace = path.join(root, "app");
    fs.mkdirSync(workspace);
    try {
      expect(findRepository(workspace)?.worktree).toBe(root);
      expect(gitExecTargets(workspace, sources(home)).hookDirs).toEqual([
        path.join(workspace, "hooks"),
      ]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("protects workspace targets of symlinked hooks", () => {
    const { workspace, home } = repo("[core]\n");
    fs.mkdirSync(path.join(workspace, "scripts"));
    fs.writeFileSync(path.join(workspace, "scripts", "hook.sh"), "#!/bin/sh\n");
    fs.mkdirSync(path.join(workspace, ".husky"));
    fs.symlinkSync("../scripts/hook.sh", path.join(workspace, ".husky", "pre-commit"));
    fs.symlinkSync("../../scripts/hook.sh", path.join(workspace, ".git", "hooks", "pre-push"));
    try {
      const paths = protectedPaths(workspace, [], sources(home));
      expect(paths).toContain(path.join(workspace, "scripts", "hook.sh"));
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test("ignores unreadable and oversized config without widening anything", () => {
    const { workspace, home } = repo("[core]\n");
    fs.writeFileSync(path.join(home, ".gitconfig"), "x".repeat(1024 * 1024 + 1));
    try {
      const targets = gitExecTargets(workspace, sources(home));
      expect(targets.hookDirs).toEqual([]);
      expect(targets.hookScanDirs).toEqual([path.join(workspace, ".git", "hooks")]);
      expect(targets.files.every((file) => file.startsWith(path.join(workspace, ".git")))).toBe(
        true
      );
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("git aliases and loose tokens", () => {
  test("aliases and non-path tokens do not become targets", () => {
    const { workspace, home } = repo("[core]\n");
    fs.writeFileSync(
      path.join(home, ".gitconfig"),
      "[alias]\n\tsync = !git fetch && git rebase origin/main\n\tlint = !./node_modules/.bin/eslint .\n" +
        '[filter "x"]\n\tclean = node_modules/.bin/tool %f\n\tsmudge = sh tools/missing.sh\n'
    );
    try {
      const targets = gitExecTargets(workspace, sources(home));
      expect(
        targets.files.filter((file) => !file.startsWith(path.join(workspace, ".git")))
      ).toEqual([]);
    } finally {
      fs.rmSync(workspace, { recursive: true, force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
