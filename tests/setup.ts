/**
 * Test isolation: placeholder registries and the audit log live under
 * XDG_STATE_HOME. Point it at a throwaway directory so test runs never write
 * the developer's real state. Tests that need their own value still set it.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const state = fs.mkdtempSync(path.join(os.tmpdir(), "osb-test-state-"));
process.env.XDG_STATE_HOME = state;
process.on("exit", () => fs.rmSync(state, { recursive: true, force: true }));
