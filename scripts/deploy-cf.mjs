// Publish oci.js as a Cloudflare Worker.
//
// The KV namespace id is account-specific, so it is not checked in. This
// generates a temporary wrangler.toml with TOKENS_KV materialized, deploys
// from it, and removes the temporary directory — identical to beamline and
// iso13/rules.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tokens = (process.env.TOKENS || "").trim();
const wrangler = (process.env.WRANGLER || "wrangler@4.124.0").trim();

if (!/^[0-9a-f]{32}$/i.test(tokens)) {
  console.error("TOKENS must be a 32-character Cloudflare KV namespace ID: dash's tokens namespace (see dash's `make kv-create`).");
  process.exit(2);
}

const source = readFileSync(path.join(root, "wrangler.toml"), "utf8");
if (/^\[\[kv_namespaces\]\]/m.test(source)) {
  console.error("wrangler.toml already has a KV binding; keep one source of truth.");
  process.exit(2);
}

const tempDir = mkdtempSync(path.join(root, ".wrangler-deploy-"));
try {
  const configPath = path.join(tempDir, "wrangler.toml");
  const main = path.relative(tempDir, path.join(root, "oci.js")).replaceAll("\\", "/");
  const generated = `${source.trimEnd()}\n\n[[kv_namespaces]]\nbinding = "TOKENS_KV"\nid = ${JSON.stringify(tokens)}\n`;
  writeFileSync(configPath, generated.replace('main = "oci.js"', `main = ${JSON.stringify(main)}`));

  const args = ["--yes", wrangler, "deploy", "--config", configPath];
  if (process.env.DRY_RUN === "1") args.push("--dry-run");
  process.exitCode = spawnSync("npx", args, { cwd: root, stdio: "inherit" }).status ?? 1;
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
