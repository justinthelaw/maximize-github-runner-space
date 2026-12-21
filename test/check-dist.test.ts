import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(
  new URL("../../scripts/check-dist.mjs", import.meta.url),
);

test("bundle drift reports paths without dumping generated code", () => {
  const cwd = mkdtempSync(join(tmpdir(), "runner-dist-"));
  try {
    function git(...args: string[]) {
      const result = spawnSync("git", args, { cwd, encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
    }
    function check() {
      return spawnSync(process.execPath, [script], { cwd, encoding: "utf8" });
    }
    git("init", "--quiet");
    mkdirSync(join(cwd, "dist"));
    writeFileSync(join(cwd, "dist", "index.js"), "original-bundle\n");
    git("add", "dist");
    assert.equal(check().status, 0);
    writeFileSync(join(cwd, "dist", "index.js"), "replacement-bundle\n");
    writeFileSync(join(cwd, "dist", "extra.js"), "extra-bundle\n");
    const result = check();
    const output = result.stdout + result.stderr;
    assert.equal(result.status, 1);
    assert.match(output, /dist\/index\.js/);
    assert.match(output, /dist\/extra\.js/);
    assert.doesNotMatch(
      output,
      /original-bundle|replacement-bundle|extra-bundle/,
    );
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
