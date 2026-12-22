/**
 * opencode-sandbox — workspace files that host Git executes or loads.
 *
 * `.git/config` and `.git/hooks` are read-only inside the sandbox, but Git
 * configuration can point *into* the writable workspace:
 *
 * - `core.hooksPath = .husky/_` (Husky), `.githooks`, `scripts/hooks`, …
 * - `[include] path = ../shared.gitconfig` or `includeIf` targets;
 * - command-valued keys such as `core.fsmonitor`, `filter.*.clean` or
 *   `diff.*.textconv` that name a workspace script (aliases are excluded:
 *   they run only when the user types them, like any workspace script).
 *
 * A sandboxed command that rewrites such a target gets code execution on the
 * host at the next `git commit`/`git status`. This module reads the trusted
 * host Git configuration (repository, worktree, global and system files) and
 * returns those workspace targets so they are protected like `.git/hooks`.
 *
 * The parser is deliberately conservative: every `includeIf` is followed
 * regardless of its condition, every token that looks like a path is
 * considered, and parse errors never widen anything (they only skip a file).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalTarget, contains, readRegularFile } from "./path-utils.ts";

const MAX_CONFIG_BYTES = 1024 * 1024;
const MAX_INCLUDE_DEPTH = 10;

/** Keys whose value Git runs as a command (lowercase; `*` = any subsection). */
const COMMAND_KEYS = [
  /^core\.(fsmonitor|editor|pager|sshcommand|askpass|hookspath)$/,
  /^sequence\.editor$/,
  /^diff\.external$/,
  /^diff\.[^.]+\.(command|textconv)$/,
  /^difftool\.[^.]+\.cmd$/,
  /^mergetool\.[^.]+\.cmd$/,
  /^merge\.[^.]+\.driver$/,
  /^filter\.[^.]+\.(clean|smudge|process)$/,
  /^gpg\.program$/,
  /^gpg\.[^.]+\.program$/,
  /^credential(\.[^.]+)?\.helper$/,
  /^pager\.[^.]+$/,
  /^interactive\.difffilter$/,
  /^core\.gitproxy$/,
  /^core\.alternaterefscommand$/,
  /^uploadpack\.packobjectshook$/,
  /^submodule\.[^.]+\.update$/,
  /^difftool\.[^.]+\.path$/,
  /^mergetool\.[^.]+\.path$/,
  /^trailer\.[^.]+\.(command|cmd)$/,
  /^lfs\.customtransfer\.[^.]+\.path$/,
  /^gpg\.ssh\.defaultkeycommand$/,
];

/** Packaged system config files some Git builds read besides /etc/gitconfig. */
const PACKAGED_SYSTEM_FILES = [
  "/opt/homebrew/etc/gitconfig",
  "/usr/local/etc/gitconfig",
  "/Library/Developer/CommandLineTools/usr/share/git-core/gitconfig",
  "/Applications/Xcode.app/Contents/Developer/usr/share/git-core/gitconfig",
];

export interface GitConfigEntry {
  key: string;
  value: string;
  file: string;
  /** A key without `=` (boolean true); never a path. */
  implicit?: boolean;
}

function readSmall(file: string): string | undefined {
  return readRegularFile(file, MAX_CONFIG_BYTES, { follow: true })?.toString("utf8");
}

function unquote(raw: string): string {
  let out = "";
  let quoted = false;
  for (let index = 0; index < raw.length; index++) {
    const char = raw[index];
    if (char === '"') {
      quoted = !quoted;
      continue;
    }
    if (char === "\\" && index + 1 < raw.length) {
      const next = raw[++index];
      out += next === "n" ? "\n" : next === "t" ? "\t" : next;
      continue;
    }
    if (!quoted && (char === "#" || char === ";")) break;
    out += char;
  }
  return out.trim();
}

/** Minimal git-config parser: sections, subsections, key = value, continuations. */
export function parseGitConfig(text: string, file: string): GitConfigEntry[] {
  const entries: GitConfigEntry[] = [];
  const lines = text.replaceAll("\r\n", "\n").split("\n");
  let section = "";
  for (let index = 0; index < lines.length; index++) {
    let line = lines[index].trim();
    while (line.endsWith("\\") && index + 1 < lines.length) {
      line = `${line.slice(0, -1)}${lines[++index].trim()}`;
    }
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    if (line.startsWith("[")) {
      const close = line.indexOf("]");
      if (close < 0) continue;
      const header = line.slice(1, close).trim();
      const sub = /^([^\s"]+)\s+"(.*)"$/.exec(header);
      section = sub === null ? header.toLowerCase() : `${sub[1].toLowerCase()}.${sub[2]}`;
      line = line.slice(close + 1).trim();
      if (line === "") continue;
    }
    const eq = line.indexOf("=");
    const name = (eq < 0 ? line : line.slice(0, eq)).trim().toLowerCase();
    if (name === "" || section === "") continue;
    const value = eq < 0 ? "true" : unquote(line.slice(eq + 1));
    const implicit = eq < 0;
    const dot = section.indexOf(".");
    const key =
      dot < 0 ? `${section}.${name}` : `${section.slice(0, dot)}.${section.slice(dot + 1)}.${name}`;
    entries.push(implicit ? { key, value, file, implicit } : { key, value, file });
  }
  return entries;
}

/** `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` command-scope entries. */
export function environmentEntries(env: Record<string, string | undefined>): GitConfigEntry[] {
  const count = Number.parseInt(env.GIT_CONFIG_COUNT ?? "", 10);
  const entries: GitConfigEntry[] = [];
  if (!Number.isInteger(count) || count <= 0) return entries;
  for (let index = 0; index < Math.min(count, 1000); index++) {
    const key = env[`GIT_CONFIG_KEY_${index}`];
    const value = env[`GIT_CONFIG_VALUE_${index}`];
    if (key === undefined || value === undefined) continue;
    entries.push({ key: key.toLowerCase(), value, file: "(environment)" });
  }
  return entries;
}

function expandHome(value: string, home: string): string {
  if (value === "~") return home;
  if (value.startsWith("~/")) return path.join(home, value.slice(2));
  return value;
}

function collect(
  file: string,
  home: string,
  depth: number,
  seen: Set<string>,
  out: GitConfigEntry[],
  files: string[]
): void {
  if (depth > MAX_INCLUDE_DEPTH) return;
  const canonical = canonicalTarget(file);
  if (seen.has(canonical)) return;
  seen.add(canonical);
  files.push(canonical);
  const text = readSmall(canonical);
  if (text === undefined) return;
  for (const entry of parseGitConfig(text, canonical)) {
    out.push(entry);
    const lower = entry.key.toLowerCase();
    if (lower === "include.path" || (lower.startsWith("includeif.") && lower.endsWith(".path"))) {
      const expanded = expandHome(entry.value, home);
      const target = path.isAbsolute(expanded)
        ? expanded
        : path.join(path.dirname(canonical), expanded);
      collect(target, home, depth + 1, seen, out, files);
    }
  }
}

export interface GitRepository {
  /** Top of the working tree (the directory that contains `.git`). */
  worktree: string;
  /** Per-worktree git directory. */
  gitDir: string;
  /** Shared git directory (`commondir`), equal to gitDir for a main worktree. */
  commonDir: string;
}

/** Find the repository that contains `workspace`, walking up to `/`. */
export function findRepository(workspace: string): GitRepository | undefined {
  let current = workspace;
  while (true) {
    const dotGit = path.join(current, ".git");
    let info: fs.Stats | undefined;
    try {
      info = fs.lstatSync(dotGit);
    } catch {
      info = undefined;
    }
    if (info?.isDirectory()) {
      // A main `.git` directory never has a legitimate `commondir` (Git
      // writes one only under `.git/worktrees/<name>`); one planted by a
      // sandboxed command must not redirect our own config discovery.
      return { worktree: current, gitDir: dotGit, commonDir: dotGit };
    }
    if (info?.isFile()) {
      const text = readSmall(dotGit) ?? "";
      const match = /^gitdir:\s*(.+?)\s*$/m.exec(text);
      if (match !== null) {
        const gitDir = canonicalTarget(
          path.isAbsolute(match[1]) ? match[1] : path.join(current, match[1])
        );
        return { worktree: current, gitDir, commonDir: commonDirOf(gitDir) };
      }
    }
    const parent = path.dirname(current);
    if (parent === current) return undefined;
    current = parent;
  }
}

function commonDirOf(gitDir: string): string {
  const text = readSmall(path.join(gitDir, "commondir"));
  if (text === undefined) return gitDir;
  const raw = text.trim();
  if (raw === "") return gitDir;
  return canonicalTarget(path.isAbsolute(raw) ? raw : path.join(gitDir, raw));
}

export interface GitConfigSources {
  home: string;
  env: Record<string, string | undefined>;
}

/** Trusted host config files Git reads, in Git's order (system, global, local, worktree). */
export function gitConfigFiles(
  repo: GitRepository | undefined,
  sources: GitConfigSources
): string[] {
  const files: string[] = [];
  const { env, home } = sources;
  if (env.GIT_CONFIG_NOSYSTEM === undefined) {
    files.push(...PACKAGED_SYSTEM_FILES, env.GIT_CONFIG_SYSTEM ?? "/etc/gitconfig");
  }
  if (env.GIT_CONFIG_GLOBAL !== undefined) {
    files.push(env.GIT_CONFIG_GLOBAL);
  } else {
    const xdg = env.XDG_CONFIG_HOME ?? path.join(home, ".config");
    files.push(path.join(xdg, "git", "config"), path.join(home, ".gitconfig"));
  }
  if (repo !== undefined) {
    files.push(path.join(repo.commonDir, "config"), path.join(repo.gitDir, "config.worktree"));
  }
  return files;
}

/** Package-manager trees are regenerated by installs and never protected. */
function underNodeModules(workspace: string, target: string): boolean {
  return path.relative(workspace, target).split(path.sep).includes("node_modules");
}

/** Path-like tokens of a command value (`!` alias prefix and quotes stripped). */
export function pathTokens(value: string): string[] {
  const body = value.startsWith("!") ? value.slice(1) : value;
  const tokens: string[] = [];
  for (const raw of body.split(/[\s;&|()<>`'"=]+/)) {
    const token = raw.trim();
    if (token === "" || token.startsWith("-") || token.startsWith("$")) continue;
    if (token.includes("/") || token.startsWith(".")) tokens.push(token);
  }
  return tokens;
}

export interface GitExecTargets {
  /** Hook directories inside the workspace (`core.hooksPath`). */
  hookDirs: string[];
  /** Workspace files Git executes or loads as configuration. */
  files: string[];
  /**
   * The effective hooks directory wherever it lives (`core.hooksPath` or the
   * shared `hooks`). Its symlinked entries may point into the workspace.
   */
  hookScanDirs: string[];
}

/**
 * Workspace paths that host Git would execute or load as configuration.
 * Paths are lexical absolute paths inside `workspace` (they may not exist).
 */
export function gitExecTargets(
  workspace: string,
  sources: GitConfigSources = { home: os.homedir(), env: process.env }
): GitExecTargets {
  const repo = findRepository(workspace);
  const base = repo?.worktree ?? workspace;
  const entries: GitConfigEntry[] = [];
  const files: string[] = [];
  const seen = new Set<string>();
  for (const file of gitConfigFiles(repo, sources)) {
    collect(file, sources.home, 0, seen, entries, files);
  }
  entries.push(...environmentEntries(sources.env));

  const inside = (target: string): string | undefined => {
    const lexical = path.resolve(base, expandHome(target, sources.home));
    if (contains(workspace, lexical)) return lexical;
    const resolved = canonicalTarget(lexical);
    return contains(workspace, resolved) ? resolved : undefined;
  };

  const hookDirs = new Set<string>();
  const targets = new Set<string>();
  for (const file of files) {
    if (contains(workspace, file)) targets.add(file);
  }
  let hooksPath: GitConfigEntry | undefined;
  for (const entry of entries) {
    const key = entry.key.toLowerCase();
    if (key === "core.hookspath") {
      hooksPath = entry.implicit === true ? undefined : entry;
      continue;
    }
    if (key === "init.templatedir") {
      // Hook templates copied by `git init`/`clone`: a directory target.
      const target = inside(entry.value);
      if (target !== undefined && target !== workspace && !underNodeModules(workspace, target)) {
        hookDirs.add(target);
      }
      continue;
    }
    if (!COMMAND_KEYS.some((pattern) => pattern.test(key))) continue;
    for (const token of pathTokens(entry.value)) {
      const target = inside(token);
      if (target === undefined || target === workspace) continue;
      if (underNodeModules(workspace, target)) continue;
      // A bare `a/b` token is often not a path (`origin/main`); consider it
      // only when it exists. Explicit relative/absolute paths always count.
      const explicit = /^(\.\.?|~)\//.test(token) || path.isAbsolute(token);
      if (explicit || fs.existsSync(target)) targets.add(target);
    }
  }
  // The last definition wins, as in Git.
  const hookScanDirs = new Set<string>();
  if (hooksPath !== undefined && hooksPath.value !== "") {
    const target = inside(hooksPath.value);
    if (target !== undefined && target !== workspace) hookDirs.add(target);
    if (target === workspace) {
      throw new Error(
        "core.hooksPath points at the workspace root; Git would run hooks from a writable directory. Move the hooks to a subdirectory"
      );
    }
    hookScanDirs.add(
      target ?? canonicalTarget(path.resolve(base, expandHome(hooksPath.value, sources.home)))
    );
  } else if (repo !== undefined) {
    hookScanDirs.add(path.join(repo.commonDir, "hooks"));
  }
  return {
    hookDirs: [...hookDirs].sort(),
    files: [...targets].sort(),
    hookScanDirs: [...hookScanDirs].sort(),
  };
}
