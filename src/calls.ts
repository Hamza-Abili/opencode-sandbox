/**
 * opencode-sandbox — correlating shell starts with agent tool calls (V2).
 *
 * OpenCode's shell `create.before` hook does not say which agent or tool
 * call started the shell. The tool `execute.before` hook does, so in-flight
 * shell calls are tracked by call ID until `execute.after`. Live on 2.6.7,
 * `execute.after` fires for completed, invalid, failed and interrupted calls
 * but not when the user rejects the shell permission prompt; a cap and a long
 * safety expiry bound what such calls leave behind. `create.before` fires
 * before the shell permission prompt, so a call can be tracked (and its
 * shell attributed) for as long as the user takes to answer.
 *
 * Another plugin may rewrite the shell input after our hook (hooks run in
 * plugin order and each plugin sees the previous one's changes), so a
 * `create.before` command can differ from what we recorded. Matching is
 * therefore "stricter wins": an exact command+cwd match decides by its agent;
 * without one, any read-only call in flight makes the shell read-only.
 */

export const CALL_EXPIRY_MS = 30 * 60_000;
const MAX_CALLS = 1024;
const MAX_GRANTS = 64;

export interface ShellCall {
  id: string;
  agent?: string;
  command: string;
  cwd: string;
  readOnly: boolean;
  /** A create.before has been attributed to this call. */
  started: boolean;
  /** How the attributed shell ran (for the execute.after hint). */
  outcome?: "sandboxed" | "readonly" | "escalated" | "unsandboxed";
  expires: number;
}

export interface ShellMatch {
  /** The call this shell start was attributed to, if any. */
  call?: ShellCall;
  /** Exact command+cwd match (not a stricter-wins fallback). */
  exact: boolean;
  readOnly: boolean;
}

export class CallTracker {
  private readonly calls = new Map<string, ShellCall>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly expiryMs = CALL_EXPIRY_MS,
    private readonly max = MAX_CALLS
  ) {}

  private prune(): void {
    const now = this.now();
    for (const [id, call] of this.calls) {
      if (call.expires <= now) this.calls.delete(id);
    }
    // Oldest first; the cap only matters if calls never report back.
    for (const id of this.calls.keys()) {
      if (this.calls.size <= this.max) break;
      this.calls.delete(id);
    }
  }

  add(call: Omit<ShellCall, "started" | "expires">): void {
    this.calls.delete(call.id);
    this.calls.set(call.id, { ...call, started: false, expires: this.now() + this.expiryMs });
    this.prune();
  }

  remove(id: string): ShellCall | undefined {
    const call = this.calls.get(id);
    this.calls.delete(id);
    return call;
  }

  get(id: string): ShellCall | undefined {
    this.prune();
    return this.calls.get(id);
  }

  /** Attribute a shell start to an in-flight call (stricter wins). */
  match(command: string, cwd: string): ShellMatch {
    this.prune();
    const live = [...this.calls.values()];
    const exact = live.filter(
      (call) => !call.started && call.command === command && call.cwd === cwd
    );
    const chosen = exact.find((call) => call.readOnly) ?? exact[0];
    if (chosen !== undefined) {
      chosen.started = true;
      return { call: chosen, exact: true, readOnly: chosen.readOnly };
    }
    // No exact match (rewritten by another plugin, or a terminal shell):
    // any read-only call in flight makes this shell read-only.
    const readOnly = live.filter((call) => call.readOnly);
    const fallback = readOnly.find((call) => !call.started);
    if (fallback !== undefined) fallback.started = true;
    return { call: fallback, exact: false, readOnly: readOnly.length > 0 };
  }

  get size(): number {
    this.prune();
    return this.calls.size;
  }
}

export interface Grant {
  command: string;
  cwd: string;
  level: "network" | "host";
  /** Wrapper for network grants; undefined for host (unsandboxed). */
  shell?: string;
  /** The requesting agent is read-only; a writable grant never applies to a read-only shell. */
  readOnly: boolean;
  /** Set by create.before when the grant is applied. */
  used: boolean;
  /**
   * Another identical shell start arrived after the grant was used, so the
   * grant may have gone to a different call than the escalation's own shell.
   */
  contested: boolean;
}

/**
 * Approved escalations. A grant lives exactly as long as its
 * `sandbox_escalate` call (the caller removes it in `finally`), is applied
 * at most once, and reports whether it was applied. A used grant stays in
 * the store until removed so that a second identical start marks it
 * contested instead of silently running sandboxed under an "escalated" label.
 */
export class GrantStore {
  private readonly grants: Grant[] = [];

  constructor(private readonly max = MAX_GRANTS) {}

  add(grant: Omit<Grant, "used" | "contested">): { grant: Grant; remove(): void } {
    const entry: Grant = { ...grant, used: false, contested: false };
    this.grants.push(entry);
    while (this.grants.length > this.max) this.grants.shift();
    return {
      grant: entry,
      remove: () => {
        const index = this.grants.indexOf(entry);
        if (index >= 0) this.grants.splice(index, 1);
      },
    };
  }

  /**
   * Take the first grant for this exact command and cwd. A read-only shell
   * only takes a grant requested by a read-only agent.
   */
  take(command: string, cwd: string, readOnly: boolean): Grant | undefined {
    const matching = this.grants.filter((grant) => grant.command === command && grant.cwd === cwd);
    const grant = matching.find((entry) => !entry.used && (!readOnly || entry.readOnly));
    if (grant !== undefined) {
      grant.used = true;
      return grant;
    }
    for (const entry of matching) if (entry.used) entry.contested = true;
    return undefined;
  }

  get size(): number {
    return this.grants.length;
  }
}
