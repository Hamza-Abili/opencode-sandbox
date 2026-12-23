/**
 * opencode-sandbox — agent-legible sandbox failures (V2).
 *
 * After a sandboxed shell call, a small, tested set of signatures recognises
 * failures the sandbox causes and appends one `[opencode-sandbox]` line with
 * the smallest next step. The original output is never rewritten, escalated
 * or unsandboxed runs never get a hint, and only a bounded slice is scanned.
 */

import { normalizeNetworkPattern } from "./network.ts";
import type { EscalationLevel, Platform } from "./types.ts";

/** Bytes of output scanned (head and tail) for signatures. */
export const HINT_SCAN_BYTES = 16_384;

export const HINT_PREFIX = "[opencode-sandbox]";

export interface HintPolicy {
  platform: Platform;
  network: "deny" | "allow" | "allowlist";
  escalation: EscalationLevel;
  /** The call came from a read-only agent (workspace mounted read-only). */
  readOnly?: boolean;
}

// Without network the sandbox has only loopback: DNS fails and other
// addresses are unreachable. "Connection refused" is loopback and is left out.
const NETWORK_FAILURE =
  /Could not resolve host|Temporary failure in name resolution|getaddrinfo (?:EAI_AGAIN|ENOTFOUND)|Name or service not known|nodename nor servname|No address associated with hostname|Network is unreachable|ENETUNREACH/i;

const PROXY_DENIAL = /opencode-sandbox proxy: \S+ is not in networkAllowlist/;

const READ_ONLY_FS = /Read-only file system|\bEROFS\b/;
const NOT_PERMITTED = /Operation not permitted|\bEPERM\b/;
const SETUP_FAILURE =
  /^(?:opencode-sandbox: (?:working directory outside the sandbox|cannot determine the working directory|unsupported shell invocation)|bwrap: |sandbox-exec: )/m;

const HOST_PATTERNS = [
  /Could not resolve host: ([A-Za-z0-9.-]+)/,
  /getaddrinfo (?:EAI_AGAIN|ENOTFOUND) ([A-Za-z0-9.-]+)/,
  /unable to access '[a-z]+:\/\/(?:[^@/']*@)?([A-Za-z0-9.-]+)/,
  /Failed to connect to ([A-Za-z0-9.-]+) port/,
  /opencode-sandbox proxy: ([A-Za-z0-9.-]+):\d+ is not in networkAllowlist/,
];

/** Head and tail of the text, bounded. */
export function scanWindow(text: string, limit = HINT_SCAN_BYTES): string {
  if (text.length <= limit) return text;
  const half = Math.floor(limit / 2);
  return `${text.slice(0, half)}\n${text.slice(-half)}`;
}

/** A hostname named in a network error, if it is a plain allowlistable name. */
export function failedHost(text: string): string | undefined {
  for (const pattern of HOST_PATTERNS) {
    const match = pattern.exec(text);
    const host = match?.[1]?.toLowerCase().replace(/\.$/, "");
    if (host === undefined || host === "localhost") continue;
    // IP literals and junk are rejected by the allowlist parser.
    if (normalizeNetworkPattern(host) !== undefined) return host;
  }
  return undefined;
}

function networkHint(text: string, failed: boolean, policy: HintPolicy): string | undefined {
  const proxied = PROXY_DENIAL.test(text);
  // A DNS error in successful output (a log, a test fixture) is not a failure.
  if (!proxied && !(failed && NETWORK_FAILURE.test(text))) return undefined;
  const host = failedHost(text);
  const canEscalate = policy.escalation !== "off";
  if (policy.network === "allow") {
    // Network is open: a DNS or connect failure is a real host/network
    // problem, not a sandbox denial. Say so, so the agent does not escalate.
    return proxied
      ? undefined
      : `${HINT_PREFIX} network is allowed in this sandbox; this failure is not a sandbox denial.`;
  }
  if (policy.network === "allowlist") {
    if (!proxied && !/Could not resolve|getaddrinfo|Name or service|nodename/i.test(text)) {
      return undefined;
    }
    const target = host === undefined ? "this host" : host;
    return canEscalate
      ? `${HINT_PREFIX} shell network goes only through the host allowlist and ${target} is not on it. If the command needs it, call sandbox_escalate with level "network"${host === undefined ? "" : ` and hosts ["${host}"]`} (the user must approve), or ask the user to add it to networkAllowlist in the trusted policy.`
      : `${HINT_PREFIX} shell network goes only through the host allowlist and ${target} is not on it. Ask the user to add it to networkAllowlist in the trusted policy.`;
  }
  const scope = host === undefined ? "" : ` and hosts ["${host}"]`;
  return canEscalate
    ? `${HINT_PREFIX} network is disabled in this sandbox. If the command needs it, call sandbox_escalate with level "network"${scope} (the user must approve); do not work around the sandbox.`
    : `${HINT_PREFIX} network is disabled in this sandbox. Ask the user to allow it in the trusted policy; do not work around the sandbox.`;
}

function filesystemHint(text: string, failed: boolean, policy: HintPolicy): string | undefined {
  const readOnly = READ_ONLY_FS.test(text);
  // Linux reports blocked writes as EROFS; Seatbelt reports EPERM. On Linux
  // EPERM is ambiguous (dropped capabilities), so it needs a failed exit.
  const notPermitted = NOT_PERMITTED.test(text) && (policy.platform === "darwin" || failed);
  if (!readOnly && !notPermitted) return undefined;
  if (policy.readOnly === true) {
    return `${HINT_PREFIX} this agent runs with a read-only workspace (readOnlyAgents in the trusted policy); do not try to write. Hand the change to an agent that may edit, or ask the user.`;
  }
  const next =
    policy.escalation === "host"
      ? 'If the write is required outside the workspace, call sandbox_escalate with level "host" (the user must approve) or ask the user to add a writable path to the trusted policy.'
      : "If the write is required, ask the user to add a writable path to the trusted policy.";
  return readOnly || policy.platform === "darwin"
    ? `${HINT_PREFIX} the sandbox blocks writes outside the workspace and to protected config (.git/hooks, .opencode, opencode.json, ...). ${next}`
    : `${HINT_PREFIX} this may be the sandbox: capabilities are dropped and protected paths are read-only. ${next}`;
}

/**
 * Return one hint line for a sandboxed shell result, or undefined. `failed`
 * is a non-zero exit; signatures still need to match.
 */
export function sandboxHint(
  output: string,
  failed: boolean,
  policy: HintPolicy
): string | undefined {
  const text = scanWindow(output);
  if (SETUP_FAILURE.test(text)) {
    return `${HINT_PREFIX} the sandbox refused to start this command (see the error above). Use a working directory inside the workspace; ask the user if the sandbox itself is broken.`;
  }
  return networkHint(text, failed, policy) ?? filesystemHint(text, failed, policy);
}

/** Plain text of a V2 tool result for scanning. */
export function resultText(result: unknown): { text: string; failed: boolean } {
  if (typeof result !== "object" || result === null) return { text: "", failed: false };
  const record = result as {
    content?: unknown;
    output?: { output?: unknown; exitCode?: unknown };
    metadata?: { exit?: unknown };
  };
  const parts: string[] = [];
  if (typeof record.content === "string") parts.push(record.content);
  else if (Array.isArray(record.content)) {
    for (const item of record.content) {
      if (
        typeof item === "object" &&
        item !== null &&
        (item as { type?: unknown }).type === "text"
      ) {
        const text = (item as { text?: unknown }).text;
        if (typeof text === "string") parts.push(text);
      }
    }
  }
  if (parts.length === 0 && typeof record.output?.output === "string") {
    parts.push(record.output.output);
  }
  const exit = record.metadata?.exit ?? record.output?.exitCode;
  return { text: parts.join("\n"), failed: typeof exit === "number" && exit !== 0 };
}

/** Append the hint as a separate text item; the original content is kept. */
export function appendHint(result: { content?: unknown }, hint: string): void {
  if (typeof result.content === "string") {
    result.content = [
      { type: "text", text: result.content },
      { type: "text", text: hint },
    ];
  } else if (Array.isArray(result.content)) {
    result.content = [...result.content, { type: "text", text: hint }];
  } else {
    result.content = [{ type: "text", text: hint }];
  }
}
