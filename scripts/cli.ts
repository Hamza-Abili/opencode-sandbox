#!/usr/bin/env bun
/**
 * opencode-sandbox CLI — route `doctor` and `init`.
 *
 * The npm `bin` points here. `doctor` remains usable directly
 * (`bun scripts/doctor.ts doctor`) and through this router.
 */

const USAGE = `Usage: opencode-sandbox <command> [options]

Commands:
  doctor   Diagnose the sandbox, policy and platform (live probe)
  init     Generate the trusted user or per-project policy
  status   Show the effective policy and layout without probing
  log      Show the redacted local audit log
  mcp      Run a stdio MCP server inside the sandbox

Run \`opencode-sandbox <command> --help\` for command options.`;

function printUsage(): void {
  console.log(USAGE);
}

export async function main(): Promise<number> {
  const [command, ...args] = process.argv.slice(2);

  if (command === "-h" || command === "--help") {
    printUsage();
    return 0;
  }
  if (command === "-v" || command === "--version") {
    const doctor = await import("./doctor.ts");
    console.log(doctor.version());
    return 0;
  }
  if (command === "init") {
    const init = await import("./init.ts");
    return init.main(args);
  }
  if (command === "log") {
    const ops = await import("./ops.ts");
    const result = await ops.logMain(args);
    if (result.stdout !== "") process.stdout.write(result.stdout);
    if (result.stderr !== "") console.error(result.stderr);
    return result.code;
  }
  if (command === "mcp") {
    const mcp = await import("./mcp.ts");
    return await mcp.mcpMain(args);
  }
  if (command === "status") {
    const ops = await import("./ops.ts");
    const result = await ops.statusMain(args);
    if (result.stdout !== "") process.stdout.write(result.stdout);
    if (result.stderr !== "") console.error(result.stderr);
    return result.code;
  }
  // Keep `opencode-sandbox --json` / `--workspace DIR` working: the previous
  // bin was doctor.ts, so option-only invocations must still reach the doctor.
  if (command === undefined || command === "doctor" || command.startsWith("-")) {
    const doctor = await import("./doctor.ts");
    return doctor.main();
  }

  console.error(`opencode-sandbox: unknown command ${JSON.stringify(command)}`);
  printUsage();
  return 2;
}

if (import.meta.main) process.exit(await main());
