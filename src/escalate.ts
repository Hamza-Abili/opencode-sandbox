/**
 * opencode-sandbox — approved escalation (`sandbox_escalate`, V2).
 *
 * The agent asks to re-run one command with fewer restrictions. The user
 * approves every call through OpenCode's permission prompt (never saved, a
 * project config cannot auto-approve it). An approval registers a grant keyed
 * on the exact command and working directory that lives only while this tool
 * call runs, and the command then runs through OpenCode's own shell tool, so
 * the user keeps the normal shell UX and history. The `create.before` hook
 * applies the grant at most once and marks it used; the result says whether
 * the escalation was actually applied.
 */

import path from "node:path";
import { audit } from "./audit.ts";
import type { GrantStore } from "./calls.ts";
import { type HostRule, parseNetworkAllowlist } from "./network.ts";
import { escalationAllows } from "./options.ts";
import { trace } from "./trace.ts";
import type { EscalationLevel, SandboxOptions } from "./types.ts";
import type { OneShotWrapper } from "./wrapper.ts";

export const ESCALATE_TOOL = "sandbox_escalate";
export const ESCALATE_ACTION = "sandbox_escalate";
/** Bound the wait for an answer: a headless client may never show the prompt. */
export const APPROVAL_TIMEOUT_MS = 120_000;
const MAX_HOSTS = 16;

type Level = Exclude<EscalationLevel, "off">;

/** Normalized cwd key: OpenCode passes a raw workdir or the session directory. */
export function cwdKey(workspace: string, cwd: string | undefined): string {
  return path.resolve(workspace, cwd === undefined || cwd === "" ? "." : cwd);
}

export interface EscalateInput {
  command: string;
  level: Level;
  reason: string;
  workdir?: string;
  timeout?: number;
  hosts?: string[];
}

export interface ToolCallContext {
  sessionID: string;
  agent?: string;
  messageID?: string;
  id?: string;
  tool?: { call?: (name: string, input: unknown) => unknown };
}

export interface PermissionApi {
  assert(input: Record<string, unknown>): Promise<void>;
  list?(input: { sessionID: string }): Promise<unknown>;
  reply?(input: { sessionID: string; requestID: string; decision: "reject" }): Promise<unknown>;
}

export interface EscalationRuntime {
  variant(spec: { network?: "allow"; readOnly?: boolean }): Promise<string>;
  oneShotNetwork(rules: readonly HostRule[], readOnly: boolean): Promise<OneShotWrapper>;
}

export interface EscalateDeps {
  options: Pick<SandboxOptions, "escalation" | "readOnlyAgents" | "networkAllowlist">;
  workspace: string;
  runtime: EscalationRuntime;
  grants: GrantStore;
  permission: PermissionApi;
  /** Test seam: run another tool (default: context.tool.call). */
  callTool?: (context: ToolCallContext, name: string, input: unknown) => Promise<unknown>;
  approvalTimeoutMs?: number;
}

/** Build a host-provided tool error (falls back to a named Error). */
export async function toolError(message: string): Promise<Error> {
  try {
    const specifier = "@opencode/plugin";
    const module = (await import(specifier)) as {
      Tool?: { Error?: new (input: { message: string }) => Error };
    };
    if (module.Tool?.Error !== undefined) return new module.Tool.Error({ message });
  } catch {
    // authoring package unavailable
  }
  const error = new Error(message);
  error.name = "Tool.Error";
  return error;
}

/**
 * Call another registered tool from inside a tool. OpenCode 2.6.x hands
 * plugins `context.tool.call` returning an Effect (not a Promise); it runs
 * with the host's own `effect` module, which every 2.x binary provides to
 * plugins. A Promise result is awaited directly.
 */
export async function callTool(
  context: ToolCallContext,
  name: string,
  input: unknown
): Promise<unknown> {
  const call = context.tool?.call;
  if (typeof call !== "function") {
    throw await toolError("this OpenCode version does not let a plugin tool run the shell tool");
  }
  const value = call.call(context.tool, name, input);
  if (typeof (value as { then?: unknown } | null)?.then === "function") return await value;
  const specifier = "effect";
  const module = (await import(specifier)) as {
    Effect?: { isEffect(value: unknown): boolean; runPromise(value: unknown): Promise<unknown> };
  };
  if (module.Effect?.isEffect(value) === true) return await module.Effect.runPromise(value);
  return value;
}

export function escalationLevels(allowed: EscalationLevel): Level[] {
  return (["network", "host"] as const).filter((level) => escalationAllows(allowed, level));
}

export function escalateToolInfo(allowed: EscalationLevel) {
  const levels = escalationLevels(allowed);
  return {
    name: ESCALATE_TOOL,
    description:
      "Re-run one shell command with fewer sandbox restrictions, only after it failed because of the sandbox (for example no network). " +
      "The user must approve every call; an approval runs exactly this command once in this working directory. " +
      (levels.includes("host")
        ? 'level "network": network access, filesystem rules unchanged (optionally only `hosts`). level "host": runs unsandboxed on the host. '
        : 'level "network": network access, filesystem rules unchanged (optionally only `hosts`). ') +
      "Give a short, honest reason. Do not use it to get around protected config or secrets.",
    input: {
      type: "object",
      properties: {
        command: { type: "string", minLength: 1, description: "Exact shell command to run" },
        level: { type: "string", enum: levels, description: "Restriction to lift" },
        reason: {
          type: "string",
          minLength: 1,
          maxLength: 500,
          description: "Why the command needs it; shown to the user",
        },
        workdir: { type: "string", description: "Working directory (default: project)" },
        timeout: { type: "integer", minimum: 0, description: "Timeout in milliseconds" },
        hosts: {
          type: "array",
          items: { type: "string" },
          maxItems: MAX_HOSTS,
          description:
            'level "network" only: allow just these hostnames (host or host:port) through a one-shot proxy instead of direct network',
        },
      },
      required: ["command", "level", "reason"],
      additionalProperties: false,
    },
    options: { codemode: false },
  };
}

function parseInput(raw: unknown, allowed: EscalationLevel): EscalateInput | string {
  if (typeof raw !== "object" || raw === null) return "input must be an object";
  const input = raw as Record<string, unknown>;
  if (typeof input.command !== "string" || input.command.trim() === "") {
    return "command must be a non-empty string";
  }
  if (input.level !== "network" && input.level !== "host") {
    return 'level must be "network" or "host"';
  }
  if (!escalationAllows(allowed, input.level)) {
    return `level "${input.level}" is not allowed by the trusted policy (escalation=${allowed}); ask the user to change it`;
  }
  if (typeof input.reason !== "string" || input.reason.trim() === "") {
    return "reason must be a non-empty string";
  }
  if (input.workdir !== undefined && typeof input.workdir !== "string") {
    return "workdir must be a string";
  }
  if (
    input.timeout !== undefined &&
    (typeof input.timeout !== "number" || !Number.isInteger(input.timeout) || input.timeout < 0)
  ) {
    return "timeout must be a non-negative integer";
  }
  let hosts: string[] | undefined;
  if (input.hosts !== undefined) {
    if (
      !Array.isArray(input.hosts) ||
      !input.hosts.every((host) => typeof host === "string") ||
      input.hosts.length === 0 ||
      input.hosts.length > MAX_HOSTS
    ) {
      return `hosts must be 1..${MAX_HOSTS} hostnames`;
    }
    if (input.level !== "network") return 'hosts is only valid with level "network"';
    hosts = input.hosts as string[];
  }
  return {
    command: input.command,
    level: input.level,
    reason: input.reason.trim().slice(0, 500),
    workdir: input.workdir as string | undefined,
    timeout: input.timeout as number | undefined,
    hosts,
  };
}

type Decision = "approved" | "denied" | "unavailable";

function decisionOf(error: unknown): Decision {
  const tag = (error as { _tag?: unknown; error?: { _tag?: unknown; feedback?: unknown } })?.error
    ?._tag;
  const feedback = (error as { error?: { feedback?: unknown } })?.error?.feedback;
  if (
    tag === "Permission.CorrectedError" &&
    typeof feedback === "string" &&
    /non-interactive/i.test(feedback)
  ) {
    return "unavailable";
  }
  return "denied";
}

class ApprovalTimeout extends Error {}

async function rejectPending(
  permission: PermissionApi,
  sessionID: string,
  callID: string | undefined
): Promise<void> {
  if (permission.list === undefined || permission.reply === undefined) return;
  try {
    const listed = (await permission.list({ sessionID })) as unknown;
    const items = Array.isArray(listed)
      ? listed
      : Array.isArray((listed as { data?: unknown })?.data)
        ? (listed as { data: unknown[] }).data
        : [];
    for (const item of items as Array<{
      id?: unknown;
      action?: unknown;
      source?: { id?: unknown };
    }>) {
      if (item.action !== ESCALATE_ACTION || typeof item.id !== "string") continue;
      if (callID !== undefined && item.source?.id !== callID) continue;
      await permission.reply({ sessionID, requestID: item.id, decision: "reject" });
    }
  } catch {
    // best effort: the prompt may already be gone
  }
}

/** Ask the user; resolves on approval, throws otherwise (with the decision audited). */
async function approve(
  deps: EscalateDeps,
  context: ToolCallContext,
  input: EscalateInput,
  auditBase: Record<string, string | number | boolean>
): Promise<void> {
  const timeoutMs = deps.approvalTimeoutMs ?? APPROVAL_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new ApprovalTimeout()), timeoutMs);
  });
  try {
    await Promise.race([
      deps.permission.assert({
        sessionID: context.sessionID,
        ...(context.agent === undefined ? {} : { agent: context.agent }),
        action: ESCALATE_ACTION,
        // The full command is the resource so the prompt shows it verbatim.
        resources: [input.command],
        save: [],
        metadata: {
          level: input.level,
          reason: input.reason,
          workdir: cwdKey(deps.workspace, input.workdir),
          ...(input.hosts === undefined ? {} : { hosts: input.hosts }),
          source: "opencode-sandbox",
        },
        ...(context.messageID === undefined || context.id === undefined
          ? {}
          : { source: { type: "tool", messageID: context.messageID, id: context.id } }),
      }),
      timeout,
    ]);
  } catch (error) {
    if (error instanceof ApprovalTimeout) {
      audit("escalation_decision", { ...auditBase, decision: "unavailable" });
      trace("escalation_decision", { ...auditBase, decision: "unavailable" });
      await rejectPending(deps.permission, context.sessionID, context.id);
      throw await toolError(
        `no answer to the sandbox_escalate approval within ${Math.round(timeoutMs / 1000)} s; nobody can approve it here. Continue without it or ask the user.`
      );
    }
    const decision = decisionOf(error);
    audit("escalation_decision", { ...auditBase, decision });
    trace("escalation_decision", { ...auditBase, decision });
    // A plain rejection ends the step: rethrow it unchanged, as documented.
    throw error;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  audit("escalation_decision", { ...auditBase, decision: "approved" });
  trace("escalation_decision", { ...auditBase, decision: "approved" });
}

function levelLine(input: EscalateInput): string {
  if (input.level === "host") {
    return "[opencode-sandbox] escalated: level=host (ran unsandboxed on the host, approved once)";
  }
  return input.hosts === undefined
    ? "[opencode-sandbox] escalated: level=network (direct network; filesystem rules unchanged, approved once)"
    : `[opencode-sandbox] escalated: level=network hosts=${input.hosts.join(",")} (filesystem rules unchanged, approved once)`;
}

export const CONTESTED =
  "[opencode-sandbox] escalation applied to one of several identical shell starts; this result may come from a sandboxed run";
export const NOT_APPLIED =
  "[opencode-sandbox] escalation not applied (no matching shell start); the command ran sandboxed";

/** Prefix the shell result with the level line; everything else is kept. */
export function prefixResult(result: unknown, line: string): Record<string, unknown> {
  const record =
    typeof result === "object" && result !== null ? (result as Record<string, unknown>) : {};
  const content = record.content;
  const items =
    typeof content === "string"
      ? [{ type: "text", text: content }]
      : Array.isArray(content)
        ? content
        : [];
  const next: Record<string, unknown> = { content: [{ type: "text", text: line }, ...items] };
  if (record.metadata !== undefined) next.metadata = record.metadata;
  return next;
}

/** The `execute` of `sandbox_escalate`. */
export function createEscalateExecute(deps: EscalateDeps) {
  return async (raw: unknown, context: ToolCallContext): Promise<Record<string, unknown>> => {
    const input = parseInput(raw, deps.options.escalation);
    if (typeof input === "string") throw await toolError(`sandbox_escalate: ${input}`);

    let rules: HostRule[] | undefined;
    if (input.hosts !== undefined) {
      rules = parseNetworkAllowlist(input.hosts);
      if (rules === undefined) {
        throw await toolError(
          "sandbox_escalate: hosts must be hostnames (host, *.host or host:port); IP literals are not accepted"
        );
      }
    }
    const readOnly =
      context.agent !== undefined && deps.options.readOnlyAgents.includes(context.agent);
    const auditBase = {
      level: input.level,
      hosts: input.hosts?.length ?? 0,
      readOnly,
    };
    audit("escalation_requested", auditBase);
    trace("escalation_requested", auditBase);
    await approve(deps, context, input, auditBase);

    let oneShot: OneShotWrapper | undefined;
    let removeGrant: (() => void) | undefined;
    try {
      let shell: string | undefined;
      if (input.level === "network") {
        if (rules !== undefined) {
          oneShot = await deps.runtime.oneShotNetwork(rules, readOnly);
          shell = oneShot.wrapper;
        } else {
          shell = await deps.runtime.variant({ network: "allow", readOnly });
        }
      }
      const added = deps.grants.add({
        command: input.command,
        cwd: cwdKey(deps.workspace, input.workdir),
        level: input.level,
        shell,
        readOnly,
      });
      removeGrant = added.remove;
      // Omit absent keys: the shell tool rejects explicit undefined values.
      const shellInput: Record<string, unknown> = { command: input.command };
      if (input.workdir !== undefined) shellInput.workdir = input.workdir;
      if (input.timeout !== undefined) shellInput.timeout = input.timeout;
      const result = await (deps.callTool ?? callTool)(context, "shell", shellInput);
      if (added.grant.contested) {
        // Two identical shells started while this call ran; only one of
        // them was escalated and it may not be the one behind this result.
        audit("escalation_contested", auditBase);
        trace("escalation_contested", auditBase);
        return prefixResult(result, CONTESTED);
      }
      if (!added.grant.used) {
        // The shell started with a different command or cwd (another plugin
        // rewrote it), or an identical call took the grant first.
        audit("escalation_unused", auditBase);
        trace("escalation_unused", auditBase);
        return prefixResult(result, NOT_APPLIED);
      }
      return prefixResult(result, levelLine(input));
    } finally {
      // The grant never outlives this call.
      removeGrant?.();
      oneShot?.close();
    }
  };
}
