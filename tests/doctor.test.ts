import { describe, expect, test } from "bun:test";
import { usernsDenied } from "../scripts/doctor.ts";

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
