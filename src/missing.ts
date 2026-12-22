/**
 * opencode-sandbox — protected workspace paths that do not exist yet (Linux).
 *
 * bubblewrap can only bind an existing path read-only. A protected path that
 * is missing at startup (`.opencode/`, `opencode.json`, a `core.hooksPath`
 * directory, …) would otherwise be creatable by a sandboxed command, and the
 * host would load or execute it later.
 *
 * The trusted host process therefore creates inert placeholders *before* the
 * sandbox profile is built, so they are bound read-only like any existing
 * path. Prevention, not detection: a sandboxed command never gets a window in
 * which the real name is writable.
 *
 * - Directories are created empty (empty directories are invisible to Git):
 *   `.opencode`, `.claude`, `.agents`, `.vscode`, `.cursor`, missing
 *   `core.hooksPath` directories, and Git-internal `hooks`/`modules`/
 *   `worktrees` under a real `.git` directory.
 * - Git-internal files (`.git/info/attributes`, `config.worktree`) are created
 *   empty: Git treats an empty file as no configuration.
 * - `opencode.json`/`opencode.jsonc` get `{}` (OpenCode V1 and V2 accept it)
 *   and missing workspace files named by the Git configuration get an empty
 *   file. Visible files are listed in a marked block of the repository's
 *   `info/exclude` so Git does not see them.
 *
 * Placeholders persist while any OpenCode process uses the workspace and
 * after a crash (they keep protecting). On the last clean shutdown, after the
 * runtime's own sandboxes are killed, unchanged placeholders are removed and
 * the exclude block is dropped. A placeholder the user edited is kept.
 * Nothing here ever follows a symlink, renames or deletes user content.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { findRepository } from "./git-config.ts";
import { contains, readRegularFile } from "./path-utils.ts";
import { MATERIALIZE_DIRS, PROTECTED_WORKSPACE_PATHS } from "./protected.ts";
import type { SandboxLayout } from "./types.ts";

/** Files that get placeholder content instead of an empty file. */
const PLACEHOLDER_CONTENT: Record<string, string> = {
  "opencode.json": "{}\n",
  "opencode.jsonc": "{}\n",
};

const EXCLUDE_BEGIN = "# >>> opencode-sandbox placeholders (removed when OpenCode exits)";
const EXCLUDE_END = "# <<< opencode-sandbox placeholders";
const LOCK_STALE_MS = 10_000;

type Kind = "dir" | "file";

export interface Placeholder {
  path: string;
  kind: Kind;
  content?: string;
  /** Missing parents inside the workspace may be created (hook/Git dirs only). */
  parents?: boolean;
}

const DIR_PLACEHOLDERS = [...MATERIALIZE_DIRS, ".vscode", ".cursor", ".husky"];
const LEFTHOOK_MAIN = ["lefthook.yml", "lefthook.yaml", ".lefthook.yml", ".lefthook.yaml"];
const LEFTHOOK_LOCAL = [
  "lefthook-local.yml",
  "lefthook-local.yaml",
  ".lefthook-local.yml",
  ".lefthook-local.yaml",
];

function lstatOrNull(target: string): fs.Stats | null {
  try {
    return fs.lstatSync(target);
  } catch {
    return null;
  }
}

function realDirectory(target: string): boolean {
  // lstat: a symlink is never reported as a directory.
  return lstatOrNull(target)?.isDirectory() === true;
}

/** Every component from the workspace to `target`'s parent is a real directory. */
export function parentsAreReal(workspace: string, target: string): boolean {
  let current = path.dirname(target);
  while (contains(workspace, current)) {
    if (!realDirectory(current)) return false;
    if (current === workspace) return true;
    current = path.dirname(current);
  }
  return false;
}

function gitInternal(workspace: string, target: string): boolean {
  const git = path.join(workspace, ".git");
  return contains(git, target) && target !== git;
}

/**
 * Decide the placeholder for one missing protected path, or undefined when
 * the path is left uncovered (documented: approval-gated loaders, `.git` in a
 * non-repository workspace, editor dirs that change IDE behavior).
 */
export function placeholderFor(layout: SandboxLayout, target: string): Placeholder | undefined {
  const { workspace } = layout;
  const relative = path.relative(workspace, target);
  if (gitInternal(workspace, target)) {
    if (!realDirectory(path.join(workspace, ".git"))) return undefined;
    // Any `commondir` file, even empty, makes Git fail: never create one.
    if (relative === path.join(".git", "commondir")) return undefined;
    const base = path.basename(target);
    const kind: Kind =
      base === "hooks" || base === "modules" || base === "worktrees" ? "dir" : "file";
    return { path: target, kind, parents: true, ...(kind === "file" ? { content: "" } : {}) };
  }
  if (DIR_PLACEHOLDERS.includes(relative)) return { path: target, kind: "dir" };
  if ((layout.hookDirs ?? []).includes(target)) return { path: target, kind: "dir", parents: true };
  const content = PLACEHOLDER_CONTENT[relative];
  if (content !== undefined) return { path: target, kind: "file", content };
  if (LEFTHOOK_LOCAL.includes(relative)) {
    // Only where lefthook is in use: its hook merges the local config.
    const used = LEFTHOOK_MAIN.some((name) => lstatOrNull(path.join(workspace, name)) !== null);
    return used ? { path: target, kind: "file", content: "{}\n" } : undefined;
  }
  // Any other missing protected path comes from the Git configuration (an
  // included file or a script named by a command key): an empty file is inert.
  if (!PROTECTED_WORKSPACE_PATHS.includes(relative)) {
    return { path: target, kind: "file", content: "" };
  }
  return undefined;
}

function create(workspace: string, item: Placeholder, created: Placeholder[]): boolean {
  // Create missing parents inside the workspace (for example `.husky/_` or
  // `.git/info`), never through a symlink and never `.git` itself.
  const parents: string[] = [];
  let parent = path.dirname(item.path);
  while (contains(workspace, parent) && lstatOrNull(parent) === null) {
    if (parent === path.join(workspace, ".git") || item.parents !== true) return false;
    parents.unshift(parent);
    parent = path.dirname(parent);
  }
  if (!realDirectory(parent) || !contains(workspace, parent)) return false;
  try {
    for (const dir of parents) {
      if (!parentsAreReal(workspace, dir)) return false;
      fs.mkdirSync(dir, { mode: 0o755 });
      created.push({ path: dir, kind: "dir" });
    }
    if (!parentsAreReal(workspace, item.path)) return false;
    if (item.kind === "dir") fs.mkdirSync(item.path, { mode: 0o755 });
    else fs.writeFileSync(item.path, item.content ?? "", { flag: "wx", mode: 0o644 });
    created.push(item);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Shared registry: one directory per workspace under the user's state dir.

function stateRoot(): string {
  const base = process.env.XDG_STATE_HOME;
  const root =
    base !== undefined && path.isAbsolute(base) ? base : path.join(os.homedir(), ".local", "state");
  return path.join(root, "opencode-sandbox", "placeholders");
}

function registryDir(workspace: string): string {
  const hash = crypto.createHash("sha256").update(workspace).digest("hex").slice(0, 16);
  return path.join(stateRoot(), hash);
}

function processStart(pid: number): string | undefined {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  } catch {
    return undefined;
  }
}

function withLock<T>(dir: string, fn: () => T): T {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = path.join(dir, "lock");
  const deadline = Date.now() + 5_000;
  while (true) {
    try {
      fs.mkdirSync(lock, { mode: 0o700 });
      break;
    } catch {
      const info = lstatOrNull(lock);
      if (info !== null && Date.now() - info.mtimeMs > LOCK_STALE_MS) {
        fs.rmSync(lock, { recursive: true, force: true });
        continue;
      }
      if (Date.now() > deadline) throw new Error(`placeholder registry ${dir} is locked`);
      Bun.sleepSync(10);
    }
  }
  try {
    return fn();
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
}

interface Registry {
  workspace: string;
  created: Placeholder[];
}

function readRegistry(dir: string, workspace: string): Registry {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(dir, "created.json"), "utf8")) as Registry;
    if (parsed.workspace === workspace && Array.isArray(parsed.created)) return parsed;
  } catch {
    // Missing or unreadable: start fresh.
  }
  return { workspace, created: [] };
}

/** Write via a fresh, unpredictable temp file (O_EXCL never follows a planted link). */
function atomicWrite(target: string, text: string, mode: number): void {
  const temp = `${target}.opencode-sandbox-${crypto.randomBytes(8).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(temp, text, { flag: "wx", mode });
    fs.renameSync(temp, target);
  } catch (error) {
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

function writeRegistry(dir: string, registry: Registry): void {
  atomicWrite(
    path.join(dir, "created.json"),
    `${JSON.stringify(registry, null, 2)}
`,
    0o600
  );
}

/** Live holders after pruning dead ones. A holder is `<pid>-<start>-<id>`. */
function liveHolders(dir: string): string[] {
  const holders = path.join(dir, "holders");
  fs.mkdirSync(holders, { recursive: true, mode: 0o700 });
  const live: string[] = [];
  for (const name of fs.readdirSync(holders)) {
    const [pid, start] = name.split("-");
    const alive = processStart(Number(pid)) === start;
    if (alive) live.push(name);
    else fs.rmSync(path.join(holders, name), { force: true });
  }
  return live;
}

// ---------------------------------------------------------------------------
// Git exclude block for visible placeholder files.

function writeExclude(workspace: string, files: string[]): void {
  const repo = findRepository(workspace);
  if (repo === undefined) return;
  const target = path.join(repo.commonDir, "info", "exclude");
  if (!realDirectory(path.dirname(target))) {
    if (lstatOrNull(path.dirname(target)) !== null || files.length === 0) return;
    fs.mkdirSync(path.dirname(target), { mode: 0o755 });
  }
  // A sandboxed command can replace the exclude file (its parent is pinned,
  // the entry itself is writable) with a symlink or a FIFO: read it without
  // following links or blocking, and leave anything but a regular file alone.
  let original = "";
  let mode = 0o644;
  const existing = lstatOrNull(target);
  if (existing !== null) {
    const content = readRegularFile(target, 1024 * 1024, { follow: false });
    if (content === undefined) return;
    mode = existing.mode & 0o777;
    original = content.toString("utf8");
  }
  let text = original;
  const begin = text.indexOf(EXCLUDE_BEGIN);
  const end = text.indexOf(EXCLUDE_END);
  if (begin >= 0 && end > begin) {
    text = `${text.slice(0, begin)}${text.slice(end + EXCLUDE_END.length).replace(/^\n/, "")}`;
  }
  if (files.length > 0) {
    const lines = files.map(
      (file) => `/${escapeGlob(path.relative(repo.worktree, file).split(path.sep).join("/"))}`
    );
    if (text !== "" && !text.endsWith("\n")) text += "\n";
    text += `${EXCLUDE_BEGIN}\n${lines.join("\n")}\n${EXCLUDE_END}\n`;
  }
  if (text === original) return;
  atomicWrite(target, text, mode);
}

/** Escape gitignore pattern characters so a path matches only itself. */
export function escapeGlob(relative: string): string {
  return relative.replace(/[\\[\]*?!# ]/g, (char) => `\\${char}`);
}

function visibleFiles(registry: Registry): string[] {
  return registry.created
    .filter((item) => item.kind === "file" && !gitInternal(registry.workspace, item.path))
    .map((item) => item.path);
}

/** Remove an unchanged placeholder; never follows symlinks, keeps edited content. */
function removeIfUnchanged(workspace: string, item: Placeholder): boolean {
  const info = lstatOrNull(item.path);
  if (info === null) return true;
  if (!parentsAreReal(workspace, item.path)) return false;
  try {
    if (item.kind === "dir") {
      if (!info.isDirectory() || fs.readdirSync(item.path).length > 0) return false;
      fs.rmdirSync(item.path);
      return true;
    }
    const content = info.isFile()
      ? readRegularFile(item.path, 64 * 1024, { follow: false })
      : undefined;
    if (content === undefined || content.toString("utf8") !== (item.content ?? "")) return false;
    fs.unlinkSync(item.path);
    return true;
  } catch {
    return false;
  }
}

export interface PlaceholderLease {
  /** Placeholders created by this call. */
  created: string[];
  /** Missing protected paths that remain uncovered. */
  uncovered: string[];
  /** Drop this runtime's hold; the last holder removes unchanged placeholders. */
  release(): void;
}

/**
 * Create the placeholders for `layout` and register this runtime as a holder.
 * `runtimeId` must be unique per runtime (the runtime directory name).
 */
export function acquirePlaceholders(layout: SandboxLayout, runtimeId: string): PlaceholderLease {
  const { workspace } = layout;
  const dir = registryDir(workspace);
  const self = `${process.pid}-${processStart(process.pid) ?? "0"}-${runtimeId}`;
  const created: Placeholder[] = [];
  const uncovered: string[] = [];

  withLock(dir, () => {
    liveHolders(dir);
    fs.writeFileSync(path.join(dir, "holders", self), "", { mode: 0o600 });
    const registry = readRegistry(dir, workspace);
    const sorted = [...new Set(layout.protectedPaths)].sort(
      (left, right) => left.split(path.sep).length - right.split(path.sep).length
    );
    for (const target of sorted) {
      if (!contains(workspace, target) || target === workspace) continue;
      if (lstatOrNull(target) !== null) continue;
      const item = placeholderFor(layout, target);
      if (item !== undefined) create(workspace, item, created);
    }
    // A created parent can cover another entry (`.husky` for `.husky/_`).
    for (const target of sorted) {
      if (contains(workspace, target) && target !== workspace && lstatOrNull(target) === null) {
        uncovered.push(target);
      }
    }
    if (created.length > 0) {
      const known = new Set(registry.created.map((item) => item.path));
      for (const item of created) if (!known.has(item.path)) registry.created.push(item);
      writeRegistry(dir, registry);
    }
    // Refresh the block even when nothing new was created: an earlier crash
    // may have left placeholders whose block a later run must keep.
    writeExclude(
      workspace,
      visibleFiles(registry).filter((file) => lstatOrNull(file) !== null)
    );
  });

  let released = false;
  return {
    created: created.map((item) => item.path),
    uncovered,
    release() {
      if (released) return;
      released = true;
      try {
        withLock(dir, () => {
          fs.rmSync(path.join(dir, "holders", self), { force: true });
          if (liveHolders(dir).length > 0) return;
          // A sandbox that outlived its runtime still needs the read-only
          // binds; removing a mountpoint would detach them.
          if (sandboxesRunning(workspaceMarker(workspace))) return;
          const registry = readRegistry(dir, workspace);
          // Deepest first so a created parent goes only when it is empty.
          const kept = [...registry.created]
            .filter((item) => contains(workspace, item.path) && item.path !== workspace)
            .sort((left, right) => right.path.length - left.path.length)
            .filter((item) => !removeIfUnchanged(workspace, item));
          writeExclude(workspace, []);
          const dirs = kept.filter((item) => item.kind === "dir");
          if (dirs.length > 0) {
            writeRegistry(dir, { workspace, created: dirs });
            return;
          }
          fs.rmSync(path.join(dir, "created.json"), { force: true });
          fs.rmSync(path.join(dir, "holders"), { recursive: true, force: true });
        });
        try {
          fs.rmdirSync(dir); // empty registry: nothing left to track
        } catch {
          // Still in use or not empty.
        }
      } catch (error) {
        console.error(
          `[opencode-sandbox] cannot remove workspace placeholders: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Running sandboxes: every bwrap for a workspace carries a marker argument
// (`--setenv OPENCODE_SANDBOX_WORKSPACE <id>`), so the last holder can tell
// whether any sandbox for this workspace still runs before removing the
// placeholders that protect it. Nothing is killed: a live sandbox simply keeps
// the placeholders until a later clean shutdown.

export const WORKSPACE_MARKER = "OPENCODE_SANDBOX_WORKSPACE";

/** Marker value for a workspace (the registry id). */
export function workspaceMarker(workspace: string): string {
  return path.basename(registryDir(workspace));
}

export function sandboxesRunning(marker: string): boolean {
  const needle = `${WORKSPACE_MARKER}\0${marker}\0`;
  let entries: string[];
  try {
    entries = fs.readdirSync("/proc");
  } catch {
    return true; // cannot tell: keep the placeholders
  }
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) continue;
    try {
      if (!fs.readFileSync(`/proc/${entry}/cmdline`, "utf8").includes(needle)) continue;
      const stat = fs.readFileSync(`/proc/${entry}/stat`, "utf8");
      if (stat.slice(stat.lastIndexOf(")") + 2)[0] !== "Z") return true;
    } catch {
      // Exited meanwhile.
    }
  }
  return false;
}
