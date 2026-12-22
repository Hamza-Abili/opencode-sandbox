/**
 * opencode-sandbox — host-side network allowlist proxy.
 *
 * When the trusted policy sets `networkAllowlist`, the sandboxed process gets
 * no direct network access. Instead the host OpenCode process runs this small
 * HTTP/CONNECT + SOCKS5 proxy and the sandbox talks only to it:
 *
 *   - Linux: the proxy listens on a 0600 Unix socket mounted into the network
 *     namespace; a tiny Node/Bun bridge inside the sandbox listens on loopback
 *     and forwards to that socket.
 *   - macOS: the proxy listens on loopback and Seatbelt allows only that
 *     outbound connection.
 *
 * The allowlist is a DNS host allowlist, not a TLS-intercepting proxy: HTTPS
 * is authorized from the CONNECT target host and port. IP literals are
 * rejected in patterns; use a hostname (for example `localhost`) instead.
 * Zero runtime dependencies: only Node built-ins.
 */

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import net, { isIP, type Socket } from "node:net";
import path from "node:path";
import type { Duplex } from "node:stream";

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

export interface HostRule {
  /** Canonical pattern: `host` or `*.host`, with `:port` when set. */
  pattern: string;
  host: string;
  wildcard: boolean;
  /** Matching port; undefined matches 80 and 443. */
  port?: number;
}

/**
 * Parse and normalize one allowlist entry (`example.com`, `*.example.com`,
 * optionally with `:port`). Returns undefined for anything else.
 */
export function parseHostRule(value: string): HostRule | undefined {
  let entry = value.trim().toLowerCase();
  if (entry === "") return undefined;

  let port: number | undefined;
  const colon = entry.lastIndexOf(":");
  if (colon !== -1) {
    const portText = entry.slice(colon + 1);
    if (!/^\d+$/.test(portText)) return undefined;
    port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
    entry = entry.slice(0, colon);
  }

  if (entry.endsWith(".")) entry = entry.slice(0, -1);
  let wildcard = false;
  if (entry.startsWith("*.")) {
    wildcard = true;
    entry = entry.slice(2);
  } else if (entry.startsWith(".")) {
    wildcard = true;
    entry = entry.slice(1);
  }

  if (entry === "" || entry === "*" || entry.includes("*")) return undefined;
  if (isIP(entry) !== 0) return undefined;
  if (wildcard && !entry.includes(".")) return undefined;
  const labels = entry.split(".");
  if (labels.length === 0 || !labels.every((label) => HOST_LABEL.test(label))) return undefined;

  const host = wildcard ? `*.${entry}` : entry;
  return { pattern: port === undefined ? host : `${host}:${port}`, host: entry, wildcard, port };
}

export function normalizeNetworkPattern(value: string): string | undefined {
  return parseHostRule(value)?.pattern;
}

export function parseNetworkAllowlist(entries: readonly string[]): HostRule[] | undefined {
  const rules: HostRule[] = [];
  for (const entry of entries) {
    const rule = parseHostRule(entry);
    if (rule === undefined) return undefined;
    rules.push(rule);
  }
  return rules;
}

/** True when host:port matches at least one allowlist rule. */
export function matchHost(host: string, port: number, rules: readonly HostRule[]): boolean {
  let normalized = host.trim().toLowerCase();
  if (normalized.startsWith("[") && normalized.endsWith("]")) {
    normalized = normalized.slice(1, -1);
  }
  if (normalized.endsWith(".")) normalized = normalized.slice(0, -1);
  // IP literals are never allowed: the policy is a DNS host policy.
  if (normalized === "" || isIP(normalized) !== 0) return false;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return false;

  return rules.some((rule) => {
    const portOk = rule.port !== undefined ? rule.port === port : port === 80 || port === 443;
    if (!portOk) return false;
    return rule.wildcard
      ? normalized === rule.host || normalized.endsWith(`.${rule.host}`)
      : normalized === rule.host;
  });
}

function splitAuthority(
  authority: string,
  defaultPort: number
): { host: string; port: number } | undefined {
  const value = authority.trim();
  if (value === "") return undefined;

  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    if (end === -1) return undefined;
    const host = value.slice(1, end);
    const rest = value.slice(end + 1);
    if (rest === "") return { host, port: defaultPort };
    if (!rest.startsWith(":")) return undefined;
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
    return { host, port };
  }

  const colon = value.lastIndexOf(":");
  if (colon === -1) return { host: value, port: defaultPort };
  const port = Number(value.slice(colon + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
  return { host: value.slice(0, colon), port };
}

function writeHttpError(res: ServerResponse, status: number, reason: string): void {
  if (res.headersSent) {
    res.end();
    return;
  }
  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    connection: "close",
  });
  res.end(`${reason}\n`);
}

const HOP_HEADERS = new Set([
  "proxy-authorization",
  "proxy-authenticate",
  "proxy-connection",
  "connection",
  "keep-alive",
]);

function forwardHeaders(headers: IncomingMessage["headers"]): IncomingMessage["headers"] {
  const next: IncomingMessage["headers"] = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined || HOP_HEADERS.has(key.toLowerCase())) continue;
    next[key] = value;
  }
  return next;
}

export interface ProxyEndpoint {
  kind: "unix" | "tcp";
  socketPath?: string;
  host?: string;
  port?: number;
}

export interface NetworkProxy {
  endpoint: ProxyEndpoint;
  close(): Promise<void>;
}

export interface StartProxyOptions {
  endpoint: { kind: "unix"; path: string } | { kind: "tcp" };
  timeoutMs?: number;
  /** Override the upstream socket factory (tests for slow connects). */
  connectUpstream?: (host: string, port: number) => Socket;
}

function forwardHttp(
  req: IncomingMessage,
  res: ServerResponse,
  rules: readonly HostRule[],
  timeoutMs: number
): void {
  let target: URL;
  try {
    target = new URL(req.url ?? "");
  } catch {
    writeHttpError(res, 400, "opencode-sandbox proxy: expected an absolute HTTP URL");
    return;
  }
  if (target.protocol !== "http:") {
    writeHttpError(
      res,
      403,
      "opencode-sandbox proxy: only http:// is forwarded; use CONNECT for TLS"
    );
    return;
  }
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const port = target.port === "" ? 80 : Number(target.port);
  if (!matchHost(host, port, rules)) {
    writeHttpError(res, 403, `opencode-sandbox proxy: ${host}:${port} is not in networkAllowlist`);
    return;
  }

  const headers = forwardHeaders(req.headers);
  headers.host = target.host;
  // Bound only the time to receive response headers. Once headers arrive the
  // response may stream idle for longer than timeoutMs (SSE, slow downloads).
  let timer: ReturnType<typeof setTimeout> | undefined;
  const requestOptions: http.RequestOptions & { autoSelectFamily: boolean } = {
    host,
    port,
    // Fall back across address families like the CONNECT path.
    autoSelectFamily: true,
    method: req.method,
    path: `${target.pathname}${target.search}`,
    headers,
  };
  const upstream = http.request(requestOptions, (response) => {
    if (timer !== undefined) clearTimeout(timer);
    res.writeHead(response.statusCode ?? 502, forwardHeaders(response.headers));
    response.pipe(res);
  });
  timer = setTimeout(() => upstream.destroy(new Error("upstream timeout")), timeoutMs);
  timer.unref?.();
  const clear = () => {
    if (timer !== undefined) clearTimeout(timer);
    timer = undefined;
  };
  upstream.on("error", () => {
    clear();
    // Never write HTTP error bytes into an already-started response stream.
    if (res.headersSent) res.destroy();
    else writeHttpError(res, 502, "opencode-sandbox proxy: upstream request failed");
  });
  res.on("close", () => {
    clear();
    upstream.destroy();
  });
  req.pipe(upstream);
}

function handleHttpConnect(
  req: IncomingMessage,
  clientSocket: Duplex,
  head: Buffer,
  rules: readonly HostRule[],
  timeoutMs: number,
  track: (socket: Socket | Duplex) => void,
  connectUpstream: (host: string, port: number) => Socket
): void {
  const authority = splitAuthority(req.url ?? "", 443);
  const deny = (message: string) => {
    if (clientSocket.destroyed) return;
    clientSocket.end(`HTTP/1.1 403 Forbidden\r\n\r\n${message}\n`, () => clientSocket.destroy());
  };
  if (authority === undefined) {
    deny("opencode-sandbox proxy: invalid CONNECT target");
    return;
  }
  if (!matchHost(authority.host, authority.port, rules)) {
    deny(`opencode-sandbox proxy: ${authority.host}:${authority.port} is not in networkAllowlist`);
    return;
  }

  const upstream = connectUpstream(authority.host, authority.port);
  track(upstream);
  let established = false;
  let connectTimer: ReturnType<typeof setTimeout> | undefined;
  const clearConnectTimer = () => {
    if (connectTimer !== undefined) {
      clearTimeout(connectTimer);
      connectTimer = undefined;
    }
  };
  const fail = () => {
    clearConnectTimer();
    if (!established) {
      if (!clientSocket.destroyed) {
        clientSocket.end(
          "HTTP/1.1 502 Bad Gateway\r\n\r\nopencode-sandbox proxy: upstream connect failed\n",
          () => clientSocket.destroy()
        );
      }
    } else if (!clientSocket.destroyed) {
      // The tunnel is already established: close both ends without injecting
      // HTTP error bytes into the tunnel stream.
      clientSocket.destroy();
    }
    upstream.destroy();
  };
  connectTimer = setTimeout(() => {
    if (!established) fail();
  }, timeoutMs);
  connectTimer.unref?.();
  upstream.once("connect", () => {
    established = true;
    clearConnectTimer();
    if (clientSocket.destroyed) {
      upstream.destroy();
      return;
    }
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head.length > 0) upstream.write(head);
    upstream.pipe(clientSocket);
    clientSocket.pipe(upstream);
  });
  upstream.on("error", fail);
  clientSocket.once("error", () => upstream.destroy());
  clientSocket.once("close", () => upstream.destroy());
}

function socksReply(code: number): Buffer {
  return Buffer.from([0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
}

function handleSocks5(
  client: Socket,
  initial: Buffer,
  rules: readonly HostRule[],
  timeoutMs: number,
  track: (socket: Socket) => void,
  connectUpstream: (host: string, port: number) => Socket
): void {
  let buffer = Buffer.from(initial);
  let stage: "greeting" | "request" = "greeting";
  let upstream: Socket | undefined;
  let finished = false;
  let established = false;
  let connectTimer: ReturnType<typeof setTimeout> | undefined;

  const clearConnectTimer = () => {
    if (connectTimer !== undefined) {
      clearTimeout(connectTimer);
      connectTimer = undefined;
    }
  };

  const fail = (reply?: Buffer) => {
    if (finished) return;
    finished = true;
    clearConnectTimer();
    if (reply !== undefined && !client.destroyed) {
      client.end(reply, () => client.destroy());
    } else if (!client.destroyed) {
      client.destroy();
    }
    upstream?.destroy();
  };

  const onData = (chunk: Buffer) => {
    if (finished) return;
    buffer = Buffer.concat([buffer, chunk]);
    if (buffer.length > 4096) {
      fail();
      return;
    }

    if (stage === "greeting") {
      if (buffer.length < 2) return;
      if (buffer[0] !== 0x05) {
        fail();
        return;
      }
      const count = buffer[1] ?? 0;
      if (buffer.length < 2 + count) return;
      const methods = buffer.subarray(2, 2 + count);
      buffer = buffer.subarray(2 + count);
      if (!methods.includes(0x00)) {
        fail(Buffer.from([0x05, 0xff]));
        return;
      }
      client.write(Buffer.from([0x05, 0x00]));
      stage = "request";
      if (buffer.length === 0) return;
    }

    if (buffer.length < 4) return;
    if (buffer[0] !== 0x05 || buffer[1] !== 0x01) {
      fail(socksReply(0x07));
      return;
    }
    const atyp = buffer[3];
    if (atyp === 0x01) {
      // IPv4 literal: rejected by the host allowlist policy.
      fail(socksReply(0x02));
      return;
    }
    if (atyp === 0x04) {
      fail(socksReply(0x02));
      return;
    }
    if (atyp !== 0x03) {
      fail(socksReply(0x08));
      return;
    }
    if (buffer.length < 5) return;
    const length = buffer[4] ?? 0;
    if (buffer.length < 5 + length + 2) return;
    const host = buffer.subarray(5, 5 + length).toString("utf8");
    const port = buffer.readUInt16BE(5 + length);
    buffer = buffer.subarray(5 + length + 2);
    if (!matchHost(host, port, rules)) {
      fail(socksReply(0x02));
      return;
    }

    // Hand the stream to pipe(); the SOCKS parser must not see tunnel bytes.
    // Pause while the upstream connects so payload sent immediately after the
    // request is buffered by the socket instead of being dropped.
    client.off("data", onData);
    client.pause();
    const connection = connectUpstream(host, port);
    upstream = connection;
    track(connection);
    const onFail = () => {
      clearConnectTimer();
      if (finished) return;
      finished = true;
      if (!established) {
        if (!client.destroyed) client.end(socksReply(0x05), () => client.destroy());
      } else if (!client.destroyed) {
        // The SOCKS reply was already sent; never inject a second reply into
        // the tunnel stream.
        client.destroy();
      }
      upstream?.destroy();
    };
    connectTimer = setTimeout(() => {
      if (!established) onFail();
    }, timeoutMs);
    connectTimer.unref?.();
    connection.once("connect", () => {
      established = true;
      clearConnectTimer();
      if (finished || client.destroyed) {
        if (!client.destroyed) client.destroy();
        connection.destroy();
        return;
      }
      client.write(socksReply(0x00));
      if (buffer.length > 0) connection.write(buffer);
      connection.pipe(client);
      client.pipe(connection);
      client.resume();
    });
    connection.on("error", onFail);
    client.once("error", () => connection.destroy());
    client.once("close", () => connection.destroy());
  };

  client.on("data", onData);
  client.once("error", () => fail());
  // Process the already-consumed first chunk (usually the SOCKS greeting).
  onData(Buffer.alloc(0));
}

/**
 * Start the allowlist proxy. Caller owns the returned handle and must call
 * close() on dispose. The listen socket is created 0600 for Unix endpoints.
 */
export async function startNetworkProxy(
  rules: readonly HostRule[],
  options: StartProxyOptions
): Promise<NetworkProxy> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  const sockets = new Set<Socket | Duplex>();
  const track = (socket: Socket | Duplex) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  };

  const connectUpstream =
    options.connectUpstream ??
    // Try every resolved address (Happy Eyeballs): `localhost` may resolve to
    // ::1 first while the service listens on 127.0.0.1 only (macOS).
    ((host: string, port: number) => net.connect({ host, port, autoSelectFamily: true }));
  const httpServer = http.createServer((req, res) => {
    forwardHttp(req, res, rules, timeoutMs);
  });
  httpServer.on("connect", (req, clientSocket, head) => {
    track(clientSocket);
    handleHttpConnect(req, clientSocket, head, rules, timeoutMs, track, connectUpstream);
  });
  httpServer.on("clientError", (_error, socket) => {
    if (!socket.destroyed) socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
  });

  const server = net.createServer((socket) => {
    track(socket);
    socket.once("data", (first: Buffer) => {
      if (first[0] === 0x05) {
        handleSocks5(socket, first, rules, timeoutMs, track, connectUpstream);
        return;
      }
      socket.unshift(first);
      httpServer.emit("connection", socket);
    });
    socket.on("error", () => {});
  });

  let endpoint: ProxyEndpoint;
  if (options.endpoint.kind === "unix") {
    const target = options.endpoint.path;
    fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    try {
      fs.rmSync(target, { force: true });
    } catch {
      // best effort stale socket
    }
    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(target, () => resolve());
      });
      fs.chmodSync(target, 0o600);
    } catch (error) {
      if (server.listening) {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      try {
        fs.rmSync(target, { force: true });
      } catch {
        // best effort cleanup
      }
      throw error;
    }
    endpoint = { kind: "unix", socketPath: target };
  } else {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const address = server.address();
    if (address === null || typeof address === "string") {
      throw new Error("network proxy did not bind a TCP port");
    }
    endpoint = { kind: "tcp", host: "127.0.0.1", port: address.port };
  }

  return {
    endpoint,
    async close() {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (endpoint.kind === "unix" && endpoint.socketPath !== undefined) {
        try {
          fs.rmSync(endpoint.socketPath, { force: true });
        } catch {
          // best effort
        }
      }
    },
  };
}

/**
 * In-sandbox TCP-to-Unix bridge for Linux `bwrap --unshare-net`.
 *
 * Runs under the same Bun/Node executable as OpenCode (bind-mounted read-only
 * into the sandbox), listens on sandbox loopback and pipes every connection to
 * the host proxy's Unix socket. It sets the conventional proxy environment on
 * the child shell so ordinary tools use the allowlist without extra flags.
 */
export const PROXY_BRIDGE_SCRIPT = `import { createConnection, createServer } from "node:net";
import { spawn } from "node:child_process";

const [socketPath, shell, ...args] = process.argv.slice(2);
if (!socketPath || !shell) {
  process.stderr.write("opencode-sandbox proxy bridge: missing arguments\\n");
  process.exit(125);
}

const active = new Set();
const server = createServer((client) => {
  const upstream = createConnection(socketPath);
  active.add(client);
  active.add(upstream);
  const drop = () => {
    active.delete(client);
    active.delete(upstream);
    client.destroy();
    upstream.destroy();
  };
  client.on("error", drop);
  upstream.on("error", drop);
  client.on("close", () => { active.delete(client); upstream.destroy(); });
  upstream.on("close", () => { active.delete(upstream); client.destroy(); });
  client.pipe(upstream);
  upstream.pipe(client);
});

const shutdown = (code) => {
  for (const socket of active) socket.destroy();
  server.close(() => process.exit(code));
  setTimeout(() => process.exit(code), 500).unref();
};

server.on("error", (error) => {
  process.stderr.write("opencode-sandbox proxy bridge: " + error.message + "\\n");
  process.exit(125);
});

server.listen(0, "127.0.0.1", () => {
  const address = server.address();
  if (!address || typeof address === "string") {
    process.stderr.write("opencode-sandbox proxy bridge: no listen port\\n");
    process.exit(125);
  }
  const httpUrl = "http://127.0.0.1:" + address.port;
  const socksUrl = "socks5h://127.0.0.1:" + address.port;
  const env = { ...process.env };
  delete env.BUN_BE_BUN;
  for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]) env[key] = httpUrl;
  for (const key of ["ALL_PROXY", "all_proxy"]) env[key] = socksUrl;
  delete env.NO_PROXY;
  delete env.no_proxy;

  const child = spawn(shell, args, { stdio: "inherit", env });
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(signal, () => {
      try { child.kill(signal); } catch {}
    });
  }
  child.on("error", (error) => {
    process.stderr.write("opencode-sandbox proxy bridge: " + error.message + "\\n");
    shutdown(126);
  });
  child.on("exit", (code, signal) => {
    if (signal) {
      const codes = { SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGKILL: 9, SIGTERM: 15 };
      shutdown(128 + (codes[signal] || 1));
    } else {
      shutdown(code === null ? 1 : code);
    }
  });
});
`;

/** Generate a unique Unix socket path inside a runtime directory. */
export function proxySocketPath(dir: string): string {
  return path.join(dir, `proxy-${process.pid}-${randomBytes(4).toString("hex")}.sock`);
}
