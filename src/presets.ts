/**
 * opencode-sandbox — toolchain presets for `init`.
 *
 * Presets only add common, existing cache directories as writable mounts and
 * public package-registry hostnames to the shell network allowlist. They never
 * widen mode, toolGuard, passEnv or secret paths: the secure defaults remain.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandPath } from "./options.ts";

export const PRESET_NAMES = ["node", "python", "rust", "go"] as const;
export type PresetName = (typeof PRESET_NAMES)[number];

interface PresetDefinition {
  caches: readonly string[];
  networkAllowlist: readonly string[];
  markers: readonly string[];
}

const PRESETS: Record<PresetName, PresetDefinition> = {
  node: {
    caches: ["~/.npm", "~/.cache/yarn", "~/.cache/bun", "~/.bun/install/cache"],
    networkAllowlist: ["registry.npmjs.org", "registry.yarnpkg.com", "nodejs.org"],
    markers: [
      "package.json",
      "bun.lock",
      "bun.lockb",
      "package-lock.json",
      "yarn.lock",
      "pnpm-lock.yaml",
    ],
  },
  python: {
    caches: ["~/.cache/uv", "~/.cache/pip", "~/.cache/pypoetry", "~/.local/share/virtualenvs"],
    networkAllowlist: ["pypi.org", "files.pythonhosted.org"],
    markers: ["pyproject.toml", "requirements.txt", "uv.lock", "Pipfile", "poetry.lock"],
  },
  rust: {
    caches: ["~/.cargo/registry", "~/.cargo/git"],
    networkAllowlist: ["crates.io", "static.crates.io", "index.crates.io"],
    markers: ["Cargo.toml", "Cargo.lock"],
  },
  go: {
    caches: ["~/go/pkg/mod", "~/.cache/go-build"],
    networkAllowlist: ["proxy.golang.org", "sum.golang.org"],
    markers: ["go.mod", "go.sum"],
  },
};

export function isPresetName(value: string): value is PresetName {
  return (PRESET_NAMES as readonly string[]).includes(value);
}

/** Detect project toolchains from well-known lockfiles and manifests. */
export function detectPresets(workspace: string): PresetName[] {
  const found: PresetName[] = [];
  for (const name of PRESET_NAMES) {
    if (PRESETS[name].markers.some((marker) => fs.existsSync(path.join(workspace, marker)))) {
      found.push(name);
    }
  }
  return found;
}

export interface PresetApplication {
  writablePaths: string[];
  networkAllowlist: string[];
  /** Preset cache paths that do not exist and were therefore skipped. */
  skipped: string[];
  /** Presets actually applied (after `auto` detection). */
  applied: PresetName[];
}

export function applyPresets(
  requested: readonly string[],
  workspace: string,
  env: NodeJS.ProcessEnv = process.env
): PresetApplication {
  const names: PresetName[] = [];
  for (const requestedName of requested) {
    if (requestedName === "auto") {
      for (const detected of detectPresets(workspace)) {
        if (!names.includes(detected)) names.push(detected);
      }
    } else if (isPresetName(requestedName)) {
      if (!names.includes(requestedName)) names.push(requestedName);
    } else {
      throw new Error(
        `unknown preset ${JSON.stringify(requestedName)}; use ${[...PRESET_NAMES, "auto"].join(", ")}`
      );
    }
  }

  const home = env.HOME ?? os.homedir();
  const writable = new Set<string>();
  const allowlist = new Set<string>();
  const skipped: string[] = [];
  for (const name of names) {
    const definition = PRESETS[name];
    for (const cache of definition.caches) {
      const resolved =
        cache === "~"
          ? home
          : cache.startsWith("~/")
            ? path.join(home, cache.slice(2))
            : expandPath(cache, workspace);
      if (!fs.existsSync(resolved)) {
        skipped.push(resolved);
        continue;
      }
      try {
        if (!fs.statSync(resolved).isDirectory()) continue;
        writable.add(fs.realpathSync.native(resolved));
      } catch {
        skipped.push(resolved);
      }
    }
    for (const host of definition.networkAllowlist) allowlist.add(host);
  }
  return {
    writablePaths: [...writable],
    networkAllowlist: [...allowlist],
    skipped,
    applied: names,
  };
}
