import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyPresets, detectPresets } from "../src/presets.ts";

function tempDir(prefix = "osb-preset-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

describe("toolchain presets", () => {
  test("detects toolchains from workspace markers", () => {
    const root = tempDir();
    try {
      expect(detectPresets(root)).toEqual([]);
      fs.writeFileSync(path.join(root, "package.json"), "{}\n");
      expect(detectPresets(root)).toEqual(["node"]);
      fs.writeFileSync(path.join(root, "pyproject.toml"), "");
      expect(detectPresets(root)).toEqual(["node", "python"]);
      fs.writeFileSync(path.join(root, "Cargo.toml"), "");
      fs.writeFileSync(path.join(root, "go.mod"), "");
      expect(detectPresets(root)).toEqual(["node", "python", "rust", "go"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("adds only existing caches and public registry hosts", () => {
    const root = tempDir();
    const home = path.join(root, "home");
    const workspace = path.join(root, "ws");
    const bunCache = path.join(home, ".cache", "bun");
    fs.mkdirSync(bunCache, { recursive: true });
    fs.mkdirSync(workspace);
    fs.writeFileSync(path.join(workspace, "package.json"), "{}\n");
    try {
      const applied = applyPresets(["auto"], workspace, { HOME: home });
      expect(applied.applied).toEqual(["node"]);
      expect(applied.writablePaths).toEqual([fs.realpathSync.native(bunCache)]);
      expect(applied.networkAllowlist).toEqual([
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "nodejs.org",
      ]);
      expect(applied.skipped).toContain(path.join(home, ".npm"));
      expect(Object.keys(applied).sort()).toEqual([
        "applied",
        "networkAllowlist",
        "skipped",
        "writablePaths",
      ]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("rejects unknown preset names", () => {
    expect(() => applyPresets(["ruby"], "/tmp")).toThrow("unknown preset");
    expect(applyPresets(["auto"], tempDir()).applied).toEqual([]);
  });
});

describe("rust preset security", () => {
  test("never mounts the ~/.cargo root or credential/config files", () => {
    const root = tempDir();
    const home = path.join(root, "home");
    const workspace = path.join(root, "ws");
    const registry = path.join(home, ".cargo", "registry");
    const git = path.join(home, ".cargo", "git");
    fs.mkdirSync(registry, { recursive: true });
    fs.mkdirSync(git, { recursive: true });
    fs.writeFileSync(path.join(home, ".cargo", "credentials.toml"), 'token = "secret"\n');
    fs.writeFileSync(
      path.join(home, ".cargo", "config.toml"),
      '[build]\nrustc-wrapper = "/bin/true"\n'
    );
    fs.mkdirSync(workspace);
    fs.writeFileSync(path.join(workspace, "Cargo.toml"), "");
    try {
      const applied = applyPresets(["auto"], workspace, { HOME: home });
      expect(applied.applied).toEqual(["rust"]);
      expect(applied.writablePaths.sort()).toEqual(
        [fs.realpathSync.native(git), fs.realpathSync.native(registry)].sort()
      );
      for (const target of applied.writablePaths) {
        expect(target).not.toBe(path.join(home, ".cargo"));
        expect(path.relative(path.join(home, ".cargo"), target)).toMatch(/^(registry|git)/);
      }
      expect(applied.networkAllowlist).toContain("crates.io");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
