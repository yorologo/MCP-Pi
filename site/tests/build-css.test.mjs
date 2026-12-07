import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const source = fileURLToPath(new URL("../scripts/build-css.mjs", import.meta.url));

for (const [label, manifest, lock, ok] of [
  ["matching lockfile", JSON.stringify({ version: "3.4.19" }), true, true],
  ["wrong version", JSON.stringify({ version: "3.4.17" }), true, false],
  ["missing manifest", null, true, false],
  ["invalid manifest", "{invalid", true, false],
  ["null manifest", "null", true, false],
  ["missing lockfile", JSON.stringify({ version: "3.4.19" }), false, false],
]) {
  test("site CSS builder enforces shared lockfile: " + label, t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-css-test-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const site = path.join(root, "site");
    const script = path.join(site, "scripts", "build-css.mjs");
    fs.mkdirSync(path.dirname(script), { recursive: true });
    fs.copyFileSync(source, script);
    const toolDir = path.join(root, "tailwind");
    if (lock) {
      fs.mkdirSync(toolDir, { recursive: true });
      fs.writeFileSync(path.join(toolDir, "package-lock.json"),
        JSON.stringify({ packages: { "node_modules/tailwindcss": { version: "3.4.19" } } }));
    }
    for (const [dir, metadata, marker] of [
      [path.join(site, "node_modules", "tailwindcss"), JSON.stringify({ version: "3.4.19" }), "wrong"],
      [path.join(toolDir, "node_modules", "tailwindcss"), manifest, "locked"],
    ]) {
      fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
      if (metadata !== null) fs.writeFileSync(path.join(dir, "package.json"), metadata);
      fs.writeFileSync(path.join(dir, "lib", "cli.js"),
        'require("node:fs").writeFileSync("selected-cli", ' + JSON.stringify(marker) + ');');
    }
    const result = spawnSync(process.execPath, [script], {
      cwd: site, encoding: "utf8", timeout: 5000,
    });
    if (ok) {
      assert.equal(result.status, 0, result.stderr);
      assert.equal(fs.readFileSync(path.join(site, "selected-cli"), "utf8"), "locked");
    } else {
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, /Run npm ci in tailwind/);
      assert.equal(fs.existsSync(path.join(site, "selected-cli")), false);
    }
  });
}
