import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { stageSite, publicFiles } from "../scripts/stage-site.mjs";

const site = fileURLToPath(new URL("..", import.meta.url));

test("the Pages artifact excludes tooling and arbitrary private files", t => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-pages-test-"));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  const source = path.join(temp, "source");
  fs.cpSync(site, source, { recursive: true });
  fs.writeFileSync(path.join(source, "private.env"), "not-public");
  const output = path.join(temp, "artifact");
  stageSite(source, output);
  const actual = fs.readdirSync(output, { recursive: true }).filter(f => fs.statSync(path.join(output, f)).isFile()).sort();
  assert.deepEqual(actual, [...publicFiles].sort());
  assert.equal(fs.existsSync(path.join(output, "private.env")), false);
  assert.equal(fs.existsSync(path.join(output, "tests")), false);
  assert.throws(() => stageSite(source, output), /must not exist/);

  fs.unlinkSync(path.join(source, "assets/js/site.js"));
  fs.symlinkSync(path.join(source, "private.env"), path.join(source, "assets/js/site.js"));
  const rejected = path.join(temp, "rejected");
  assert.throws(() => stageSite(source, rejected), /Symbolic link/);
  assert.equal(fs.existsSync(rejected), false);
});

test("every local link resolves inside the /MCP-Pi/ published artifact", () => {
  const origin = "https://yorologo.github.io/MCP-Pi/";
  for (const file of publicFiles.filter(f => f.endsWith(".html"))) {
    const html = fs.readFileSync(path.join(site, file), "utf8");
    for (const [, href] of html.matchAll(/(?:href|src)="([^"]+)"/g)) {
      const url = new URL(href, origin + file);
      if (url.origin !== new URL(origin).origin) continue;
      assert.ok(url.pathname.startsWith("/MCP-Pi/"), href);
      let target = url.pathname.slice("/MCP-Pi/".length);
      if (!target || target.endsWith("/")) target += "index.html";
      assert.ok(publicFiles.includes(target), `${file}: ${href} is not published`);
      if (url.hash) {
        assert.ok(fs.readFileSync(path.join(site, target), "utf8").includes(`id="${url.hash.slice(1)}"`), `${file}: ${href} has no anchor`);
      }
    }
  }
});

test("Mini artwork is allowlisted and the three pages use decorative poses", () => {
  const variants = ["mini-web.svg", "mini-feliz-web.svg", "mini-pensativo-web.svg",
    "mini-un-color-web.svg", "mini-silueta-negra-web.svg"];
  for (const variant of variants) {
    const file = "assets/brand/" + variant;
    assert.ok(publicFiles.includes(file), file);
    assert.match(fs.readFileSync(path.join(site, file), "utf8"), /<svg\b/);
  }
  const placements = [
    ["index.html", "./", variants[0]],
    ["demo/index.html", "../", variants[1]],
    ["guide/index.html", "../", variants[2]],
  ];
  for (const [page, prefix, variant] of placements) {
    const html = fs.readFileSync(path.join(site, page), "utf8");
    assert.ok(html.includes('<img src="' + prefix + 'assets/brand/' + variant +
      '" alt="" width="112" height="112"'), page);
  }
});

test("Mini is the only active brand and site copies match canonical artwork", () => {
  const canonical = path.resolve(site, "../mcp-adapter/internal/brand/assets");
  const variants = fs.readdirSync(canonical).sort();
  assert.equal(variants.length, 5);
  for (const name of variants) {
    const original = fs.readFileSync(path.join(canonical, name));
    assert.deepEqual(fs.readFileSync(path.join(site, "assets/brand", name)), original);
    assert.doesNotMatch(original.toString(), /<(?:script|foreignObject|image|iframe|use|style)\b|\bon[a-z]+\s*=|\b(?:href|src)\s*=|url\s*\(|<!DOCTYPE|<!ENTITY/i);
    assert.match(original.toString(), /MCP-Pi/);
  }
  for (const old of ["isotipo.svg", "favicon.svg"]) {
    assert.ok(!fs.existsSync(path.join(site, "assets/brand", old)));
    assert.ok(!publicFiles.includes("assets/brand/" + old));
  }
  for (const file of publicFiles.filter(f => f.endsWith(".html"))) {
    const html = fs.readFileSync(path.join(site, file), "utf8");
    assert.match(html, /rel="icon"[^>]*mini-web\.svg/);
    assert.doesNotMatch(html, /isotipo\.svg|favicon\.svg/);
  }
  const errorPage = fs.readFileSync(path.join(site, "404.html"), "utf8");
  assert.match(errorPage, /img-src 'self'/);
  assert.match(errorPage, /src="\/MCP-Pi\/assets\/brand\/mini-pensativo-web\.svg"/);
  const social = fs.readFileSync(path.join(site, "assets/brand/social.svg"), "utf8");
  const primary = fs.readFileSync(path.join(canonical, "mini-web.svg"), "utf8").trim();
  assert.ok(social.includes(primary.slice(primary.indexOf(">") + 1)));
  const png = fs.readFileSync(path.join(site, "assets/brand/social.png"));
  assert.equal(png.subarray(0,8).toString("hex"), "89504e470d0a1a0a");
  assert.equal(png.readUInt32BE(16),1200);
  assert.equal(png.readUInt32BE(20),630);
});
