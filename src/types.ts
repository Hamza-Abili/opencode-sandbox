/**
 * opencode-sandbox — shared types.
 */

export type NetworkMode = "deny" | "allow";
export type SandboxMode = "enforce" | "permissive";
export type ToolGuardMode = "enforce" | "off";
export type WebFetchMode = "allow" | "deny";
export type Platform = "linux" | "darwin";
/** Highest escalation level the agent may request (each call needs approval). */
export type EscalationLevel = "off" | "network" | "host";

export interface SandboxOptions {
  /** Network access inside the sandbox. Default: deny. */
  network: NetworkMode;
  /**
   * Host allowlist for shell network access (trusted policy only). Non-empty
   * turns network access into an allowlist enforced by a host-side proxy:
   * the sandbox gets no direct network and must use HTTP/CONNECT/SOCKS5
   * through it. Each entry is `host`, `*.host` or `host:port`; default ports
   * are 80 and 443. IP literals are rejected.
   */
  networkAllowlist: string[];
  /**
   * enforce (default): refuse shell execution when the sandbox is
   * unavailable. permissive: run unsandboxed with a warning.
   */
  mode: SandboxMode;
  /** Extra host paths writable inside the sandbox (canonical paths). */
  writablePaths: string[];
  /** Extra host paths readable inside the sandbox (canonical paths). */
  readablePaths: string[];
  /** Environment variables copied into the sandbox (default: none). */
  passEnv: string[];
  /** Shell used inside the sandbox. Absolute path. */
  shell: string;
  /**
   * enforce (default): apply the in-process tool policy to file tools and
   * webfetch. off: shell sandbox only.
   */
  toolGuard: ToolGuardMode;
  /**
   * Webfetch policy: allow all, or deny every request. Default: deny, aligned
   * with the deny-by-default network policy. Set `webfetch: "allow"` (or a
   * non-empty webfetchAllowlist) in the trusted policy to enable it.
   */
  webfetch: WebFetchMode;
  /**
   * Hostnames allowed for webfetch. Empty means no host restriction; a
   * non-empty list turns webfetch into an allowlist. `*.example.com` matches
   * the apex and subdomains.
   */
  webfetchAllowlist: string[];
  /**
   * Workspace paths hidden from the sandbox (trusted policy only). Existing
   * files are masked, existing directories become empty, and the tool guard
   * denies both reads and writes.
   */
  deniedPaths: string[];
  /**
   * Exact commands (or `prefix *` patterns) that run outside the sandbox
   * (trusted policy only). A command containing shell metacharacters never
   * matches.
   */
  unsandboxedCommands: string[];
  /**
   * Highest level `sandbox_escalate` may request (V2, trusted policy only;
   * plugin options can only lower it). Every call needs the user's approval.
   * Default: network. off: the tool is not registered.
   */
  escalation: EscalationLevel;
  /**
   * Agents whose shell commands see the workspace read-only (V2). Plugin
   * options may add agents, never remove trusted ones.
   */
  readOnlyAgents: string[];
  /** Run enabled local MCP servers through `opencode-sandbox mcp` (V2). */
  sandboxMcp: boolean;
  /** MCP server names left unwrapped when sandboxMcp is on (trusted policy only). */
  sandboxMcpExclude: string[];
}

/** Validated, canonical paths the sandbox is built around. */
export interface SandboxLayout {
  /** Canonical workspace root (mounted read-write). */
  workspace: string;
  /** Canonical host home (never mounted). */
  hostHome: string;
  /** Canonical extra read-write mounts. */
  writablePaths: string[];
  /** Canonical extra read-only mounts. */
  readablePaths: string[];
  /**
   * Absolute workspace paths kept writable-proof inside the sandbox:
   * OpenCode/Git configuration and execution hooks. Existing paths become
   * read-only mounts; the tool guard also denies writes to paths that do not
   * exist yet.
   */
  protectedPaths: string[];
  /** Workspace hook directories named by `core.hooksPath` (subset of protectedPaths). */
  hookDirs?: string[];
  /** Absolute paths hidden from the sandbox and denied by the tool guard. */
  deniedPaths: string[];
}

export interface ProbeResult {
  available: boolean;
  reason?: string;
}

export interface LinuxProfileInput {
  layout: SandboxLayout;
  network: NetworkMode;
  passEnv: string[];
  shell: string;
  env: Record<string, string | undefined>;
  /** Mount the workspace and writable paths read-only (read-only agents). */
  readOnly?: boolean;
}

export interface DarwinProfileInput extends LinuxProfileInput {
  /** Synthetic home inside the sandbox. */
  home: string;
  /** Loopback port of the host allowlist proxy, when one is active. */
  proxyPort?: number;
}

export const DEFAULT_OPTIONS: SandboxOptions = {
  network: "deny",
  networkAllowlist: [],
  mode: "enforce",
  writablePaths: [],
  readablePaths: [],
  passEnv: [],
  shell: "/bin/bash",
  toolGuard: "enforce",
  webfetch: "deny",
  webfetchAllowlist: [],
  deniedPaths: [],
  unsandboxedCommands: [],
  escalation: "network",
  readOnlyAgents: [],
  sandboxMcp: false,
  sandboxMcpExclude: [],
};

/** Keys the sandbox always controls; `passEnv` may not override them. */
export const RESERVED_ENV = new Set([
  "HOME",
  "TMPDIR",
  "PATH",
  "SHELL",
  "USER",
  "LOGNAME",
  "PWD",
  "OLDPWD",
  "XDG_CACHE_HOME",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_RUNTIME_DIR",
]);

/** Environment variables copied when present (never credentials). */
export const ENV_ALLOWLIST = ["TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"] as const;
