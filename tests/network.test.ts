import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import {
  type HostRule,
  matchHost,
  normalizeNetworkPattern,
  parseHostRule,
  parseNetworkAllowlist,
  startNetworkProxy,
} from "../src/network.ts";

function tempDir(prefix = "osb-net-"): string {
  return fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function rules(entries: string[]): HostRule[] {
  const parsed = parseNetworkAllowlist(entries);
  if (parsed === undefined) throw new Error("test allowlist did not parse");
  return parsed;
}

describe("network allowlist parsing", () => {
  test("normalizes hosts, wildcards and ports", () => {
    expect(normalizeNetworkPattern("Example.COM")).toBe("example.com");
    expect(normalizeNetworkPattern("*.Example.com")).toBe("*.example.com");
    expect(normalizeNetworkPattern(".example.com")).toBe("*.example.com");
    expect(normalizeNetworkPattern("registry.npmjs.org:443")).toBe("registry.npmjs.org:443");
    expect(normalizeNetworkPattern("localhost:8080")).toBe("localhost:8080");
  });

  test("rejects IP literals, bare wildcards and malformed entries", () => {
    for (const bad of [
      "",
      " ",
      "*",
      "*example.com",
      "https://example.com",
      "example.com/path",
      "example.com:0",
      "example.com:70000",
      "example.com:abc",
      "127.0.0.1",
      "127.0.0.1:8080",
      "::1",
      "[::1]:443",
      "*.com",
      "bad host",
      "-bad.example",
      "a..b",
    ]) {
      expect(normalizeNetworkPattern(bad)).toBeUndefined();
    }
  });

  test("parses a rule list and rejects if any entry is invalid", () => {
    const rules = parseNetworkAllowlist(["example.com", "*.npmjs.org:443"]);
    expect(rules?.map((rule) => rule.pattern)).toEqual(["example.com", "*.npmjs.org:443"]);
    expect(parseNetworkAllowlist(["example.com", "127.0.0.1"])).toBeUndefined();
  });
});

describe("network allowlist matching", () => {
  const allowed = rules([
    "example.com",
    "*.github.com",
    "localhost:8080",
    "registry.example.org:8443",
  ]);

  test("default ports are 80 and 443", () => {
    expect(matchHost("example.com", 80, allowed)).toBe(true);
    expect(matchHost("EXAMPLE.COM.", 443, allowed)).toBe(true);
    expect(matchHost("example.com", 8080, allowed)).toBe(false);
  });

  test("wildcards match apex and subdomains only", () => {
    expect(matchHost("github.com", 443, allowed)).toBe(true);
    expect(matchHost("api.github.com", 443, allowed)).toBe(true);
    expect(matchHost("evil-github.com", 443, allowed)).toBe(false);
    expect(matchHost("github.com.evil.net", 443, allowed)).toBe(false);
  });

  test("explicit ports and IP literal rejection", () => {
    expect(matchHost("localhost", 8080, allowed)).toBe(true);
    expect(matchHost("localhost", 80, allowed)).toBe(false);
    expect(matchHost("registry.example.org", 8443, allowed)).toBe(true);
    expect(matchHost("127.0.0.1", 8080, allowed)).toBe(false);
    expect(matchHost("::1", 8080, allowed)).toBe(false);
    expect(parseHostRule("example.com")).toEqual({
      pattern: "example.com",
      host: "example.com",
      wildcard: false,
      port: undefined,
    });
  });
});

describe("network allowlist proxy", () => {
  test("forwards allowed HTTP, CONNECT and SOCKS5 requests and denies others", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(request) {
        const url = new URL(request.url);
        return new Response(`proxied:${url.pathname}`, {
          headers: { "content-type": "text/plain" },
        });
      },
    });
    const port = server.port;
    if (port === undefined) throw new Error("test server did not bind a port");
    const proxy = await startNetworkProxy(rules([`localhost:${port}`]), {
      endpoint: { kind: "tcp" },
    });
    const proxyPort = proxy.endpoint.kind === "tcp" ? proxy.endpoint.port : undefined;
    expect(proxyPort).toBeGreaterThan(0);

    const curl = async (args: string[]) => {
      const child = Bun.spawn({
        cmd: ["/usr/bin/curl", "-fsS", "--max-time", "3", ...args],
        env: { ...process.env, NO_PROXY: "", no_proxy: "" },
        stdout: "pipe",
        stderr: "pipe",
      });
      const code = await child.exited;
      const stdout = await new Response(child.stdout).text();
      return { code, stdout };
    };

    try {
      const httpUrl = `http://127.0.0.1:${proxyPort}`;
      const allowed = await curl(["-x", httpUrl, `http://localhost:${port}/hello`]);
      expect(allowed.code).toBe(0);
      expect(allowed.stdout).toContain("proxied:/hello");

      // An IP literal is never allowed, even for a listed port.
      const ipLiteral = await curl(["-x", httpUrl, `http://127.0.0.1:${port}/hello`]);
      expect(ipLiteral.code).not.toBe(0);

      const deniedHost = await curl(["-x", httpUrl, "http://denied.example/hello"]);
      expect(deniedHost.code).not.toBe(0);

      // SOCKS5 with hostname resolution on the proxy side.
      const socks = await curl([
        "--socks5-hostname",
        `127.0.0.1:${proxyPort}`,
        `http://localhost:${port}/socks`,
      ]);
      expect(socks.code).toBe(0);
      expect(socks.stdout).toContain("proxied:/socks");

      const socksDenied = await curl([
        "--socks5-hostname",
        `127.0.0.1:${proxyPort}`,
        "http://denied.example/socks",
      ]);
      expect(socksDenied.code).not.toBe(0);
    } finally {
      await proxy.close();
      server.stop(true);
    }
  });

  test("CONNECT authorizes by target host and tunes a tunnel", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => new Response("tunnel-ok"),
    });
    const port = server.port;
    if (port === undefined) throw new Error("test server did not bind a port");
    const proxy = await startNetworkProxy(rules([`localhost:${port}`]), {
      endpoint: { kind: "tcp" },
    });
    const proxyPort = proxy.endpoint.kind === "tcp" ? (proxy.endpoint.port ?? 0) : 0;
    try {
      const connect = async (authority: string) => {
        const chunks: string[] = [];
        let resolveHeader: (value: string) => void = () => {};
        const header = new Promise<string>((resolve) => {
          resolveHeader = resolve;
        });
        const raw = await new Promise<net.Socket>((resolve, reject) => {
          const client = net.connect(proxyPort, "127.0.0.1", () => resolve(client));
          client.once("error", reject);
        });
        raw.on("data", (chunk) => {
          chunks.push(chunk.toString("utf8"));
          const joined = chunks.join("");
          if (joined.includes("\r\n\r\n")) resolveHeader(joined);
        });
        raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
        const first = await header;
        return { raw, first, text: () => chunks.join("") };
      };

      const allowed = await connect(`localhost:${port}`);
      expect(allowed.first).toContain("200 Connection Established");
      allowed.raw.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(allowed.text()).toContain("tunnel-ok");
      allowed.raw.destroy();

      const denied = await connect("denied.example:443");
      expect(denied.first).toContain("403 Forbidden");
      denied.raw.destroy();
    } finally {
      await proxy.close();
      server.stop(true);
    }
  });

  test("unix socket endpoint has tight permissions and is cleaned up", async () => {
    const dir = tempDir();
    const socketPath = path.join(dir, "proxy.sock");
    const proxy = await startNetworkProxy(rules(["example.com"]), {
      endpoint: { kind: "unix", path: socketPath },
    });
    try {
      expect(fs.existsSync(socketPath)).toBe(true);
      expect(fs.statSync(socketPath).mode & 0o777).toBe(0o600);
    } finally {
      await proxy.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(fs.existsSync(socketPath)).toBe(false);
  });
});

describe("network proxy robustness", () => {
  test("CONNECT tunnels survive idle time past the connect timeout", async () => {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => new Response("tunnel-alive"),
    });
    const port = server.port;
    if (port === undefined) throw new Error("test server did not bind a port");
    const proxy = await startNetworkProxy(rules([`localhost:${port}`]), {
      endpoint: { kind: "tcp" },
      timeoutMs: 100,
    });
    const proxyPort = proxy.endpoint.kind === "tcp" ? (proxy.endpoint.port ?? 0) : 0;
    try {
      const client = await new Promise<net.Socket>((resolve, reject) => {
        const socket = net.connect(proxyPort, "127.0.0.1", () => resolve(socket));
        socket.once("error", reject);
      });
      let payload = "";
      let resolveHeader: (value: string) => void = () => {};
      const header = new Promise<string>((resolve) => {
        resolveHeader = resolve;
      });
      client.on("data", (chunk) => {
        payload += chunk.toString("utf8");
        if (payload.includes("\r\n\r\n")) resolveHeader(payload);
      });
      client.write(`CONNECT localhost:${port} HTTP/1.1\r\nHost: localhost:${port}\r\n\r\n`);
      expect(await header).toContain("200 Connection Established");

      // Wait longer than timeoutMs with an idle tunnel; it must stay open.
      await Bun.sleep(250);
      client.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      const deadline = Date.now() + 2000;
      while (!payload.includes("tunnel-alive") && Date.now() < deadline) await Bun.sleep(10);
      expect(payload).toContain("tunnel-alive");
      expect(payload).not.toContain("502 Bad Gateway");
      client.destroy();
    } finally {
      await proxy.close();
      server.stop(true);
    }
  });

  test("HTTP streaming responses are not cut by the header timeout", async () => {
    const encoder = new TextEncoder();
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        const stream = new ReadableStream({
          async start(controller) {
            controller.enqueue(encoder.encode("head"));
            await Bun.sleep(250);
            controller.enqueue(encoder.encode("tail"));
            controller.close();
          },
        });
        return new Response(stream, { headers: { "content-type": "text/plain" } });
      },
    });
    const port = server.port;
    if (port === undefined) throw new Error("test server did not bind a port");
    const proxy = await startNetworkProxy(rules([`localhost:${port}`]), {
      endpoint: { kind: "tcp" },
      timeoutMs: 100,
    });
    const proxyPort = proxy.endpoint.kind === "tcp" ? (proxy.endpoint.port ?? 0) : 0;
    try {
      const child = Bun.spawn({
        cmd: [
          "/usr/bin/curl",
          "-fsS",
          "--max-time",
          "3",
          "-x",
          `http://127.0.0.1:${proxyPort}`,
          `http://localhost:${port}/stream`,
        ],
        env: { ...process.env, NO_PROXY: "", no_proxy: "" },
        stdout: "pipe",
        stderr: "pipe",
      });
      const code = await child.exited;
      const stdout = await new Response(child.stdout).text();
      expect(code).toBe(0);
      expect(stdout).toBe("headtail");
    } finally {
      await proxy.close();
      server.stop(true);
    }
  });

  test("SOCKS5 preserves payload that arrives while upstream connects", async () => {
    const upstream = net.createServer((socket) => {
      socket.on("data", (chunk) => socket.write(chunk));
    });
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()));
    const address = upstream.address();
    if (address === null || typeof address === "string") throw new Error("no upstream port");
    const upstreamPort = address.port;

    const proxy = await startNetworkProxy(rules([`localhost:${upstreamPort}`]), {
      endpoint: { kind: "tcp" },
      timeoutMs: 1000,
      connectUpstream(host, port) {
        const socket = new net.Socket();
        const timer = setTimeout(() => socket.connect({ host, port }), 80);
        timer.unref?.();
        const clear = () => clearTimeout(timer);
        socket.once("connect", clear);
        socket.once("error", clear);
        socket.once("close", clear);
        return socket;
      },
    });
    const proxyPort = proxy.endpoint.kind === "tcp" ? (proxy.endpoint.port ?? 0) : 0;
    try {
      const client = await new Promise<net.Socket>((resolve, reject) => {
        const socket = net.connect(proxyPort, "127.0.0.1", () => resolve(socket));
        socket.once("error", reject);
      });
      let received: Buffer = Buffer.alloc(0);
      client.on("data", (chunk: Buffer) => {
        received = Buffer.concat([received, chunk]);
      });
      client.write(Buffer.from([0x05, 0x01, 0x00]));
      const deadline = Date.now() + 2000;
      while (received.length < 2 && Date.now() < deadline) await Bun.sleep(5);
      expect([...received.subarray(0, 2)]).toEqual([0x05, 0x00]);

      const hostBytes = Buffer.from("localhost");
      const request = Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x03, hostBytes.length]),
        hostBytes,
        Buffer.from([(upstreamPort >> 8) & 0xff, upstreamPort & 0xff]),
      ]);
      const payload = "early-payload";
      client.write(request);
      // Send the payload as a separate chunk before the delayed connect finishes.
      await Bun.sleep(10);
      client.write(payload);

      // 2-byte greeting reply + 10-byte connect reply, then echoed payload.
      const expected = 12 + Buffer.byteLength(payload);
      const end = Date.now() + 2000;
      while (received.length < expected && Date.now() < end) await Bun.sleep(10);
      expect([...received.subarray(0, 2)]).toEqual([0x05, 0x00]);
      expect(received.subarray(2, 12)).toEqual(
        Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
      );
      expect(received.subarray(12).toString("utf8")).toBe(payload);
      client.destroy();
    } finally {
      await proxy.close();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });
});
