import { describe, expect, test } from "bun:test";
import { procMountDenied, usernsDenied } from "../scripts/doctor.ts";

describe("usernsDenied", () => {
  test("matches user-namespace denials from bwrap and AppArmor", () => {
    expect(usernsDenied("bwrap: setting up uid map: Permission denied")).toBe(true);
    expect(usernsDenied("bwrap: Creating new namespace failed: Operation not permitted")).toBe(
      true
    );
    expect(
      usernsDenied(
        "bwrap: No permissions to creating new namespace, likely because the kernel does not allow non-privileged user namespaces"
      )
    ).toBe(true);
    expect(usernsDenied("unshare: unshare(CLONE_NEWUSER) failed: Operation not permitted")).toBe(
      true
    );
  });

  test("ignores unrelated probe failures", () => {
    expect(usernsDenied(undefined)).toBe(false);
    expect(
      usernsDenied(
        "generated sandbox wrapper failed (exit 1: bwrap: execvp /definitely/not/a/shell: No such file or directory)"
      )
    ).toBe(false);
    expect(usernsDenied("bwrap: execvp /bin/sh: Permission denied")).toBe(false);
    expect(usernsDenied("probe timed out")).toBe(false);
  });
});

describe("procMountDenied", () => {
  test("matches bwrap's blocked proc mount in a container", () => {
    expect(procMountDenied("bwrap: Can't mount proc on /proc: Operation not permitted")).toBe(true);
    expect(
      procMountDenied(
        "generated sandbox wrapper failed (exit 1: bwrap: Can't mount proc on /proc: Operation not permitted)"
      )
    ).toBe(true);
  });

  test("ignores unrelated probe failures", () => {
    expect(procMountDenied(undefined)).toBe(false);
    expect(procMountDenied("bwrap: setting up uid map: Permission denied")).toBe(false);
    expect(procMountDenied("bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted")).toBe(
      false
    );
  });
});
