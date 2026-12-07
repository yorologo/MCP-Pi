import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = fileURLToPath(new URL("..", import.meta.url));
const toolDir = path.join(siteDir, "..", "tailwind");
const moduleDir = path.join(toolDir, "node_modules", "tailwindcss");
const cli = path.join(moduleDir, "lib", "cli.js");

// The Admin and public site share the same audited, locked development tools.
// Never fall back to an unpinned install or to a user's npm cache.
try {
  const lock = JSON.parse(fs.readFileSync(path.join(toolDir, "package-lock.json"), "utf8"));
  const version = lock.packages?.["node_modules/tailwindcss"]?.version;
  const installed = JSON.parse(fs.readFileSync(path.join(moduleDir, "package.json"), "utf8"));
  if (typeof version !== "string" || installed?.version !== version || !fs.statSync(cli).isFile()) {
    throw new Error("Tailwind installation does not match the lockfile");
  }
} catch (error) {
  console.error("Run npm ci in tailwind before building site CSS:", error.message);
  process.exit(1);
}

const result = spawnSync(process.execPath, [
  cli,
  "-c", "tailwind.config.js",
  "-i", "assets/css/tailwind-input.css",
  "-o", "assets/css/site.css",
  "--minify",
], { cwd: siteDir, stdio: "inherit" });
if (result.error) console.error(result.error.message);
process.exit(result.status ?? 1);
