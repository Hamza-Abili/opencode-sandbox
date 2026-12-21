#!/usr/bin/env bun
/**
 * opencode-sandbox init — generate a validated trusted user policy.
 *
 * The generator starts from the secure defaults and only writes the widening
 * the user asks for. Every mount and denied path is validated with the same
 * layout code the sandbox uses; the file is written atomically outside the
 * workspace with mode 0600. It never edits the system policy and never emits
 * `mode: "permissive"`, `toolGuard: "off"` or `unsandboxedCommands`.
 */

import fs from "node:fs";
import path from "node:path";
import * as readline from "node:readline/promises";
import { normalizeNetworkPattern } from "../src/network.ts";
import { expandPath, parseOptionsSafe } from "../src/options.ts";
import { canonicalTarget, contains } from "../src/path-utils.ts";
import { resolveLayout } from "../src/paths.ts";
import {
  MAX_POLICY_BYTES,
  projectPolicyPath,
  type ResolvedPolicy,
  resolveEffectiveOptions,
  trustedPolicyPaths,
} from "../src/policy.ts";
import { applyPresets, isPresetName } from "../src/presets.ts";
import { RESERVED_ENV } from "../src/types.ts";

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const USAGE = `Usage: opencode-sandbox init [options]

Generate the trusted user policy, validate it against a project, and write it
with mode 0600. With no options on a TTY, a short wizard asks for the common
widening settings.

Options:
  --workspace DIR        Project used to validate relative paths (default: cwd)
  --network deny|allow   Sandbox network: deny (default) or allow
  --network-allow HOST   Allow shell network only to HOST via the host proxy
                         (host[:port] or *.host; repeatable)
  --preset NAME          Add toolchain caches/registries: node, python, rust,
                         go or auto (repeatable)
  --project              Write a per-project trusted policy for --workspace
                         instead of the global user policy
  --writable PATH        Extra read-write mount (repeatable)
  --readable PATH        Extra read-only mount (repeatable)
  --pass-env NAME        Environment variable to pass (repeatable)
  --webfetch deny|allow  Webfetch policy (default: deny; allow enables it)
  --webfetch-allow HOST  Restrict webfetch to hostnames (repeatable)
  --denied PATH          Hide a path from the sandbox (repeatable)
  --print                Print JSON to stdout instead of writing
  --force                Overwrite an existing policy file
  -h, --help             Show this help

Examples:
  opencode-sandbox init
  opencode-sandbox init --network allow --writable ~/.cache/uv
  opencode-sandbox init --preset node --network-allow registry.npmjs.org
  opencode-sandbox init --project --preset auto
  opencode-sandbox init --webfetch allow --webfetch-allow example.com --print`;

export interface InitArgs {
  workspace: string;
  network?: "deny" | "allow";
  networkAllowlist: string[];
  writablePaths: string[];
  readablePaths: string[];
  passEnv: string[];
  webfetch?: "allow" | "deny";
  webfetchAllowlist: string[];
  deniedPaths: string[];
  presets: string[];
  project: boolean;
  force: boolean;
  print: boolean;
  help: boolean;
}

export interface ValidatedPolicy {
  policy: Record<string, unknown>;
  warnings: string[];
  /** Expanded writable paths the runtime would mount read-write. */
  writablePaths: string[];
}

export interface WizardIO {
  question(prompt: string): Promise<string>;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function unique(values: readonly string[]): string[] {
  return [...new Set(values)];
}

function readOption(
  argv: readonly string[],
  index: number,
  option: string
): { value: string; next: number } {
  const current = argv[index] ?? "";
  if (current.startsWith(`${option}=`)) {
    const value = current.slice(option.length + 1);
    if (value === "") throw new Error(`${option} requires a value`);
    return { value, next: index };
  }
  const next = argv[index + 1];
  if (next === undefined || next.startsWith("--")) throw new Error(`${option} requires a value`);
  return { value: next, next: index + 1 };
}

export function parseInitArgs(argv: readonly string[]): InitArgs {
  const args: InitArgs = {
    workspace: process.cwd(),
    networkAllowlist: [],
    writablePaths: [],
    readablePaths: [],
    passEnv: [],
    webfetchAllowlist: [],
    deniedPaths: [],
    presets: [],
    project: false,
    force: false,
    print: false,
    help: false,
  };

  for (let index = 0; index < argv.length; index++) {
    const current = argv[index];
    if (current === "init") continue;
    const name =
      current.startsWith("--") && current.includes("=")
        ? current.slice(0, current.indexOf("="))
        : current;

    switch (name) {
      case "-h":
      case "--help":
        if (current !== name) throw new Error(`unknown option: ${current}`);
        args.help = true;
        break;
      case "--force":
        if (current !== name) throw new Error(`unknown option: ${current}`);
        args.force = true;
        break;
      case "--print":
        if (current !== name) throw new Error(`unknown option: ${current}`);
        args.print = true;
        break;
      case "--project":
        if (current !== name) throw new Error(`unknown option: ${current}`);
        args.project = true;
        break;
      case "--workspace": {
        const parsed = readOption(argv, index, "--workspace");
        args.workspace = parsed.value;
        index = parsed.next;
        break;
      }
      case "--network": {
        const parsed = readOption(argv, index, "--network");
        if (parsed.value !== "deny" && parsed.value !== "allow") {
          throw new Error("--network must be deny or allow");
        }
        args.network = parsed.value;
        index = parsed.next;
        break;
      }
      case "--network-allow": {
        const parsed = readOption(argv, index, "--network-allow");
        if (normalizeNetworkPattern(parsed.value) === undefined) {
          throw new Error(
            `--network-allow ${JSON.stringify(parsed.value)} is not a hostname (host or host:port)`
          );
        }
        args.networkAllowlist.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--preset": {
        const parsed = readOption(argv, index, "--preset");
        if (parsed.value !== "auto" && !isPresetName(parsed.value)) {
          throw new Error(`--preset must be auto, node, python, rust or go`);
        }
        args.presets.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--writable": {
        const parsed = readOption(argv, index, "--writable");
        if (parsed.value.trim() === "") throw new Error("--writable requires a path");
        args.writablePaths.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--readable": {
        const parsed = readOption(argv, index, "--readable");
        if (parsed.value.trim() === "") throw new Error("--readable requires a path");
        args.readablePaths.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--pass-env": {
        const parsed = readOption(argv, index, "--pass-env");
        if (!ENV_NAME.test(parsed.value)) {
          throw new Error(`--pass-env ${parsed.value} is not a valid environment variable name`);
        }
        if (RESERVED_ENV.has(parsed.value)) {
          throw new Error(`--pass-env ${parsed.value} is reserved by the sandbox`);
        }
        args.passEnv.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--webfetch": {
        const parsed = readOption(argv, index, "--webfetch");
        if (parsed.value !== "deny" && parsed.value !== "allow") {
          throw new Error("--webfetch must be deny or allow");
        }
        args.webfetch = parsed.value;
        index = parsed.next;
        break;
      }
      case "--webfetch-allow": {
        const parsed = readOption(argv, index, "--webfetch-allow");
        if (parsed.value.trim() === "") throw new Error("--webfetch-allow requires a hostname");
        args.webfetchAllowlist.push(parsed.value);
        index = parsed.next;
        break;
      }
      case "--denied": {
        const parsed = readOption(argv, index, "--denied");
        if (parsed.value.trim() === "") throw new Error("--denied requires a path");
        args.deniedPaths.push(parsed.value);
        index = parsed.next;
        break;
      }
      default:
        throw new Error(`unknown option: ${current}`);
    }
  }

  if (args.webfetch === "deny" && args.webfetchAllowlist.length > 0) {
    throw new Error("--webfetch-allow cannot be used with --webfetch deny");
  }
  return args;
}

export function policyFromArgs(args: InitArgs): Record<string, unknown> {
  const policy: Record<string, unknown> = {};
  if (args.network !== undefined) policy.network = args.network;
  const networkAllowlist = new Map<string, string>();
  for (const entry of args.networkAllowlist) {
    const normalized = normalizeNetworkPattern(entry);
    if (normalized !== undefined) networkAllowlist.set(normalized, normalized);
  }
  const writable = [...args.writablePaths];
  if (args.presets.length > 0) {
    const preset = applyPresets(args.presets, args.workspace);
    for (const target of preset.writablePaths) writable.push(target);
    for (const entry of preset.networkAllowlist) {
      const normalized = normalizeNetworkPattern(entry);
      if (normalized !== undefined) networkAllowlist.set(normalized, normalized);
    }
  }
  if (networkAllowlist.size > 0) policy.networkAllowlist = [...networkAllowlist.values()];
  if (writable.length > 0) policy.writablePaths = unique(writable);
  if (args.readablePaths.length > 0) policy.readablePaths = unique(args.readablePaths);
  if (args.passEnv.length > 0) policy.passEnv = unique(args.passEnv);
  if (args.webfetch !== undefined) policy.webfetch = args.webfetch;
  if (args.webfetchAllowlist.length > 0) {
    policy.webfetchAllowlist = unique(args.webfetchAllowlist);
  }
  if (args.deniedPaths.length > 0) policy.deniedPaths = unique(args.deniedPaths);
  return policy;
}

/**
 * The policy is global, so a mount validated against one workspace must not
 * later resolve against another. Pin writable/readable mounts to their
 * canonical absolute paths; deniedPaths deliberately stay workspace-relative.
 */
export function normalizeMountPaths(
  policy: Record<string, unknown>,
  workspace: string
): Record<string, unknown> {
  const normalized = { ...policy };
  for (const key of ["writablePaths", "readablePaths"] as const) {
    const values = normalized[key];
    if (!Array.isArray(values)) continue;
    normalized[key] = values.map((value) =>
      typeof value === "string" ? canonicalTarget(expandPath(value, workspace)) : value
    );
  }
  return normalized;
}

function hasConfig(args: InitArgs): boolean {
  return (
    args.network !== undefined ||
    args.networkAllowlist.length > 0 ||
    args.presets.length > 0 ||
    args.writablePaths.length > 0 ||
    args.readablePaths.length > 0 ||
    args.passEnv.length > 0 ||
    args.webfetch !== undefined ||
    args.webfetchAllowlist.length > 0 ||
    args.deniedPaths.length > 0
  );
}

function assertWorkspace(workspace: string): void {
  resolveLayout(workspace, { writablePaths: [], readablePaths: [], deniedPaths: [] });
}

/**
 * Validate the policy with the same parser and layout checks used at runtime.
 * Values that the parser would silently drop (an invalid env name, `/` as a
 * mount) are rejected instead of being written into a policy that looks wider
 * than it is.
 */
export function validatePolicy(
  policy: Record<string, unknown>,
  workspace: string
): ValidatedPolicy {
  if (Buffer.byteLength(`${JSON.stringify(policy, null, 2)}\n`) > MAX_POLICY_BYTES) {
    throw new Error(`policy would exceed the ${MAX_POLICY_BYTES}-byte limit and be ignored`);
  }

  const pathLists = [
    ["writablePaths", policy.writablePaths],
    ["readablePaths", policy.readablePaths],
  ] as const;
  for (const [option, values] of pathLists) {
    if (!Array.isArray(values)) continue;
    for (const value of values) {
      if (typeof value !== "string") continue;
      if (expandPath(value, workspace) === "/") {
        throw new Error(`${option} must not be the filesystem root`);
      }
    }
  }

  if (Array.isArray(policy.passEnv)) {
    for (const value of policy.passEnv) {
      if (typeof value !== "string") continue;
      if (!ENV_NAME.test(value)) {
        throw new Error(
          `passEnv ${JSON.stringify(value)} is not a valid environment variable name`
        );
      }
      if (RESERVED_ENV.has(value)) {
        throw new Error(`passEnv ${value} is reserved by the sandbox`);
      }
    }
  }

  if (Array.isArray(policy.deniedPaths)) {
    for (const value of policy.deniedPaths) {
      if (typeof value === "string" && value.trim() === "") {
        throw new Error("deniedPaths entries must not be empty");
      }
    }
  }

  if (
    policy.webfetch === "deny" &&
    Array.isArray(policy.webfetchAllowlist) &&
    policy.webfetchAllowlist.length > 0
  ) {
    throw new Error("webfetchAllowlist cannot be combined with webfetch: deny");
  }

  const parsed = parseOptionsSafe(policy, workspace);
  if (parsed.errors.length > 0) throw new Error(parsed.errors.join("; "));
  resolveLayout(workspace, parsed.options);

  const warnings: string[] = [];
  if (parsed.options.network === "allow" && parsed.options.networkAllowlist.length === 0) {
    warnings.push("network: allow removes the sandbox network isolation");
  }
  if (parsed.options.networkAllowlist.length > 0) {
    warnings.push(
      `networkAllowlist routes shell traffic through the host proxy (${parsed.options.networkAllowlist.length} host pattern(s)); ` +
        "HTTPS is authorized by the CONNECT hostname without TLS interception"
    );
  }
  if (parsed.options.passEnv.length > 0) {
    warnings.push(
      `passEnv exposes the values of ${parsed.options.passEnv.join(", ")} to sandboxed commands`
    );
  }
  if (parsed.options.readablePaths.length > 0) {
    warnings.push("readablePaths are readable by sandboxed commands and guarded tools");
  }
  if (parsed.options.writablePaths.length > 0) {
    warnings.push("writablePaths are writable by sandboxed commands");
  }
  return { policy, warnings, writablePaths: parsed.options.writablePaths };
}

/**
 * A user policy written through a privilege wrapper is rejected by the user's
 * runtime (the loader requires the file owner to match the sandbox UID).
 */
export function assertNotSudoWrite(uid: number | undefined, sudoUid: string | undefined): void {
  if (uid === 0 && sudoUid !== undefined && sudoUid !== "" && sudoUid !== "0") {
    throw new Error(
      "refusing to write a user policy as root via sudo; run init as the user who runs OpenCode"
    );
  }
}

/**
 * The sandbox runs as the same user, so a policy inside a writable mount can
 * be rewritten by a sandboxed command and widen the next session.
 */
export function assertTargetOutsideWritable(
  target: string,
  writablePaths: readonly string[],
  workspace: string
): void {
  const targetReal = canonicalTarget(target);
  for (const writable of writablePaths) {
    const writableReal = canonicalTarget(expandPath(writable, workspace));
    if (contains(writableReal, targetReal)) {
      throw new Error(
        `refusing to write ${target}: it is inside writablePaths ${writable}; the sandbox could rewrite its own policy`
      );
    }
  }
}

/** A written policy is only useful when the runtime actually loads it. */
export function assertPolicyUsed(used: boolean, ignored: boolean, shadowed = false): void {
  if (used) return;
  throw new Error(
    ignored
      ? "policy was written but is not active: the system policy is invalid, so the user policy is ignored"
      : shadowed
        ? "policy was written but is not active: a per-project policy is active for this workspace"
        : "policy was written but is not active: the runtime would ignore the user policy"
  );
}

/**
 * The user path can collide with /etc/opencode when OPENCODE_CONFIG_DIR is
 * pointed there. Refuse: init promises never to edit the system policy.
 */
export function assertNotSystemPolicy(target: string, system: string): void {
  if (canonicalTarget(target) === canonicalTarget(system)) {
    throw new Error(
      `refusing to write ${target}: it is the system policy path; unset OPENCODE_CONFIG_DIR`
    );
  }
}

/**
 * Write JSON outside the workspace, atomically and with mode 0600. Refuse a
 * symlink target even with --force: a trusted policy must never be redirected
 * by a link planted in a writable directory.
 */
export function writePolicyFile(
  target: string,
  policy: Record<string, unknown>,
  force: boolean,
  workspace: string
): void {
  const data = `${JSON.stringify(policy, null, 2)}\n`;
  if (Buffer.byteLength(data) > MAX_POLICY_BYTES) {
    throw new Error(`policy would exceed the ${MAX_POLICY_BYTES}-byte limit and be ignored`);
  }

  const workspaceReal = fs.realpathSync.native(workspace);
  if (contains(workspaceReal, canonicalTarget(target))) {
    throw new Error(`refusing to write ${target} inside the workspace`);
  }

  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const dirReal = fs.realpathSync.native(path.dirname(target));
  const targetPath = path.join(dirReal, path.basename(target));
  if (contains(workspaceReal, targetPath)) {
    throw new Error(`refusing to write ${targetPath} inside the workspace`);
  }

  let existing: fs.Stats | undefined;
  try {
    existing = fs.lstatSync(targetPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (existing?.isSymbolicLink()) {
    throw new Error(`refusing to write through a symlink: ${targetPath}`);
  }
  if (existing !== undefined && !existing.isFile()) {
    throw new Error(`${targetPath} is not a regular file`);
  }
  if (existing !== undefined && !force) {
    throw new Error(`${targetPath} already exists; pass --force to overwrite`);
  }

  const temp = path.join(dirReal, `.opencode-sandbox-${process.pid}-${crypto.randomUUID()}.tmp`);
  let fd: number | undefined;
  try {
    fd = fs.openSync(temp, "wx", 0o600);
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.chmodSync(temp, 0o600);

    if (existing !== undefined) {
      fs.renameSync(temp, targetPath);
    } else {
      // Atomic no-clobber: link fails if another process created the file.
      fs.linkSync(temp, targetPath);
      fs.rmSync(temp, { force: true });
    }
  } catch (error) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // already closed
      }
    }
    fs.rmSync(temp, { force: true });
    throw error;
  }
}

async function ask(io: WizardIO, prompt: string, fallback = ""): Promise<string> {
  const answer = (await io.question(prompt)).trim();
  return answer === "" ? fallback : answer;
}

async function yesNo(io: WizardIO, prompt: string, fallback: boolean): Promise<boolean> {
  while (true) {
    const suffix = fallback ? "[Y/n]" : "[y/N]";
    const answer = (await ask(io, `${prompt} ${suffix} `)).toLowerCase();
    if (answer === "") return fallback;
    if (answer === "y" || answer === "yes") return true;
    if (answer === "n" || answer === "no") return false;
    console.error("Please answer yes or no.");
  }
}

function list(value: string): string[] {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item !== "");
}

/** Short interactive wizard; only common policy settings are offered. */
export async function runWizard(io: WizardIO): Promise<Record<string, unknown>> {
  const policy: Record<string, unknown> = {};

  if (await yesNo(io, "Allow network access inside the sandbox?", false)) {
    policy.network = "allow";
  }

  const writable = list(await ask(io, "Extra writable paths (comma-separated, empty for none): "));
  if (writable.length > 0) policy.writablePaths = writable;

  const readable = list(await ask(io, "Extra readable paths (comma-separated, empty for none): "));
  if (readable.length > 0) policy.readablePaths = readable;

  const passEnv = list(
    await ask(io, "Environment variables to pass (comma-separated, empty for none): ")
  );
  if (passEnv.length > 0) policy.passEnv = passEnv;

  const denied = (await yesNo(io, "Hide the workspace .env file?", true)) ? [".env"] : [];
  const extraDenied = list(
    await ask(io, "Additional paths to hide (comma-separated, empty for none): ")
  );
  const allDenied = [...denied, ...extraDenied];
  if (allDenied.length > 0) policy.deniedPaths = allDenied;

  // webfetch is denied by default; the wizard only offers enabling it.
  if (await yesNo(io, "Enable webfetch?", false)) {
    policy.webfetch = "allow";
    if (await yesNo(io, "Restrict webfetch to a hostname allowlist?", false)) {
      const hosts = list(await ask(io, "Allowed hostnames (comma-separated): "));
      if (hosts.length === 0) throw new Error("at least one hostname is required");
      policy.webfetchAllowlist = hosts;
    }
  }

  return policy;
}

function printUsage(): void {
  console.log(USAGE);
}

export async function main(argv: readonly string[]): Promise<number> {
  let args: InitArgs;
  try {
    args = parseInitArgs(argv);
  } catch (error) {
    console.error(`init: ${message(error)}`);
    console.error("Run `opencode-sandbox init --help` for usage.");
    return 2;
  }
  if (args.help) {
    printUsage();
    return 0;
  }

  try {
    assertWorkspace(args.workspace);
  } catch (error) {
    console.error(`init: ${message(error)}`);
    return 1;
  }
  if (args.presets.length > 0) {
    try {
      const preview = applyPresets(args.presets, args.workspace);
      if (preview.applied.length === 0) {
        console.warn("init: warning: preset auto detected no toolchain in the workspace");
      }
      for (const skipped of preview.skipped) {
        console.warn(`init: warning: preset cache ${skipped} does not exist; skipped`);
      }
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
  }

  const interactive =
    !args.print &&
    !hasConfig(args) &&
    !args.project &&
    process.stdin.isTTY === true &&
    process.stdout.isTTY === true;
  if (!args.print && !hasConfig(args) && !args.project && !interactive) {
    console.error("init: no options and no interactive terminal; pass options or use --print.");
    console.error("Run `opencode-sandbox init --help` for usage.");
    return 2;
  }
  if (!args.print) {
    const uid = typeof process.getuid === "function" ? process.getuid() : undefined;
    try {
      assertNotSudoWrite(
        uid,
        process.env.SUDO_UID ??
          process.env.PKEXEC_UID ??
          process.env.SUDO_USER ??
          process.env.DOAS_USER
      );
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
  }

  let terminal: readline.Interface | undefined;
  let io: WizardIO | undefined;
  try {
    let policy: Record<string, unknown>;
    if (interactive) {
      const created = readline.createInterface({ input: process.stdin, output: process.stdout });
      terminal = created;
      io = { question: (prompt) => created.question(prompt) };
      policy = await runWizard(io);
    } else if (hasConfig(args)) {
      policy = policyFromArgs(args);
    } else {
      policy = {};
    }
    policy = normalizeMountPaths(policy, args.workspace);

    let validated: ValidatedPolicy;
    try {
      validated = validatePolicy(policy, args.workspace);
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
    for (const warning of validated.warnings) console.warn(`init: warning: ${warning}`);

    if (args.print) {
      console.log(JSON.stringify(policy, null, 2));
      return 0;
    }

    const target = args.project ? projectPolicyPath(args.workspace) : trustedPolicyPaths().user;
    try {
      assertNotSystemPolicy(target, trustedPolicyPaths().system);
      assertTargetOutsideWritable(target, validated.writablePaths, args.workspace);
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
    if (interactive && io !== undefined) {
      console.log(`\nPolicy target: ${target}`);
      console.log(JSON.stringify(policy, null, 2));
      if (!(await yesNo(io, "Write this policy?", false))) {
        console.log("init: not written");
        return 0;
      }
    }

    try {
      writePolicyFile(target, policy, args.force, args.workspace);
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
    console.log(`init: wrote ${target} (mode 0600)`);

    let effective: ResolvedPolicy;
    try {
      effective = resolveEffectiveOptions({}, args.workspace);
    } catch (error) {
      console.error(`init: wrote ${target} but could not verify it: ${message(error)}`);
      return 1;
    }
    const network =
      effective.options.networkAllowlist.length > 0
        ? `allowlist(${effective.options.networkAllowlist.length})`
        : effective.options.network;
    console.log(
      `effective: network=${network}, mode=${effective.options.mode}, ` +
        `toolGuard=${effective.options.toolGuard}, webfetch=${effective.options.webfetch}, ` +
        `writable=${effective.options.writablePaths.length}, ` +
        `readable=${effective.options.readablePaths.length}, ` +
        `passEnv=${effective.options.passEnv.length}, ` +
        `denied=${effective.options.deniedPaths.length}`
    );
    for (const error of effective.errors) console.warn(`init: warning: policy: ${error}`);
    const source = args.project ? effective.project : effective.user;
    try {
      assertPolicyUsed(source.used, source.ignored, source.shadowed);
    } catch (error) {
      console.error(`init: ${message(error)}`);
      return 1;
    }
    return 0;
  } catch (error) {
    if ((error as NodeJS.ErrnoException | undefined)?.code === "ABORT_ERR") {
      console.error("\ninit: cancelled");
      return 130;
    }
    console.error(`init: ${message(error)}`);
    return 1;
  } finally {
    terminal?.close();
  }
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
