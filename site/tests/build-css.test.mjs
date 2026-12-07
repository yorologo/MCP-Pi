import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../scripts/build-css.mjs", import.meta.url));

for (const [label, manifest] of [
  ["wrong version", JSON.stringify({ version: "3.4.19" })],
  ["missing manifest", null],
  ["invalid manifest", "{invalid"],
  ["null manifest", "null"],
]) {
  test("site CSS builder skips " + label + " before the pinned CLI", t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-css-test-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const site = path.join(root, "site");
    const script = path.join(site, "scripts", "build-css.mjs");
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.copyFileSync(source, script);
    const wrong = path.join(site, "node_modules", "tailwindcss");
    const pinned = path.join(root, "tailwind", "node_modules", "tailwindcss");
    for (const [dir, metadata, marker] of [
      [wrong, manifest, "wrong"],
      [pinned, JSON.stringify({ version: "3.4.17" }), "pinned"],
    ]) {
      fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
      if (metadata !== null) fs.writeFileSync(path.join(dir, "package.json"), metadata);
      fs.writeFileSync(path.join(dir, "lib", "cli.js"),
        'require("node:fs").writeFileSync("selected-cli", ' + JSON.stringify(marker) + ');');
    }
    const result = spawnSync(process.execPath, [script], {
      cwd: site, encoding: "utf8", timeout: 5000,
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(fs.readFileSync(path.join(site, "selected-cli"), "utf8"), "pinned");
  });
}
