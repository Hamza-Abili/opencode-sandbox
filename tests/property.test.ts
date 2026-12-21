import { describe, expect, test } from "bun:test";
import path from "node:path";
import { normalizeUnsandboxedPattern } from "../src/escape.ts";
import { parseNetworkAllowlist } from "../src/network.ts";
import { parseOptionsSafe } from "../src/options.ts";

/** Small deterministic PRNG so failures are reproducible. */
function prng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state * 1664525 + 1013904223) >>> 0;
    return state / 0x1_0000_0000;
  };
}

const ALPHABET = `abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-*[]/\\ '"@%_+=$\n\t`;

function randomString(next: () => number, max = 40): string {
  const length = Math.floor(next() * max);
  let value = "";
  for (let index = 0; index < length; index++) {
    value += ALPHABET[Math.floor(next() * ALPHABET.length)];
  }
  return value;
}

describe("property checks", () => {
  test("parsers never throw on arbitrary input and reject malformed hosts", () => {
    const next = prng(0x5eed);
    for (let index = 0; index < 500; index++) {
      const text = randomString(next);
      expect(() => normalizeUnsandboxedPattern(text)).not.toThrow();
      const safe = parseOptionsSafe(
        {
          network: randomString(next, 10),
          mode: randomString(next, 10),
          toolGuard: randomString(next, 10),
          webfetch: randomString(next, 10),
          networkAllowlist: [text],
          webfetchAllowlist: [text],
          writablePaths: [text],
          passEnv: [text],
        },
        "/tmp"
      );
      expect(["deny", "allow"]).toContain(safe.options.network);
      expect(["enforce", "permissive"]).toContain(safe.options.mode);
      expect(["enforce", "off"]).toContain(safe.options.toolGuard);
      expect(["deny", "allow"]).toContain(safe.options.webfetch);
      expect(
        safe.options.networkAllowlist.every((entry) =>
          /^(?:\*\.)?[a-z0-9.-]+(?::\d+)?$/.test(entry)
        )
      ).toBe(true);
      const rules = parseNetworkAllowlist([text]);
      if (rules !== undefined) {
        expect(rules).toHaveLength(1);
        expect(rules[0]?.pattern).not.toContain(" ");
      }
    }
  });

  test("normalized patterns are idempotent and never include paths or credentials", () => {
    const next = prng(0xc0ffee);
    for (let index = 0; index < 300; index++) {
      const text = randomString(next);
      const parsed = parseNetworkAllowlist([text]);
      if (parsed === undefined) continue;
      const again = parseNetworkAllowlist([parsed[0]?.pattern ?? ""]);
      expect(again?.[0]?.pattern).toBe(parsed[0]?.pattern);
      expect(parsed[0]?.pattern).not.toContain("/");
      expect(parsed[0]?.pattern).not.toContain("@");
    }
  });

  test("option values never escape the secure defaults shape", () => {
    const next = prng(0x1234);
    const randomValue = (): unknown => {
      const kind = Math.floor(next() * 5);
      if (kind === 0) return randomString(next, 20);
      if (kind === 1) return Math.floor(next() * 1000);
      if (kind === 2) return next() < 0.5;
      if (kind === 3) return [randomString(next, 10), randomString(next, 10)];
      return { nested: randomString(next, 10) };
    };
    for (let index = 0; index < 300; index++) {
      const raw = {
        network: randomValue(),
        mode: randomValue(),
        toolGuard: randomValue(),
        webfetch: randomValue(),
        shell: randomValue(),
        writablePaths: randomValue(),
        passEnv: randomValue(),
      };
      const parsed = parseOptionsSafe(raw, "/tmp/ws");
      expect(path.isAbsolute(parsed.options.shell)).toBe(true);
      if (parsed.errors.length === 0) {
        expect(parsed.options.network === "deny" || parsed.options.network === "allow").toBe(true);
        expect(parsed.options.mode === "enforce" || parsed.options.mode === "permissive").toBe(
          true
        );
      }
    }
  });
});
