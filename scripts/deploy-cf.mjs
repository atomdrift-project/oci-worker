// Publish the OCI registry as a Cloudflare Worker.
//
// The KV namespace id is account-specific, so it is not checked in. This
// generates a temporary wrangler.toml with TOKENS_KV materialized, deploys
// from it, and removes the temporary directory — identical to beamline and
// iso13/rules.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const tokens = (process.env.TOKENS || '').trim();
const wrangler = (process.env.WRANGLER || 'wrangler@4.124.0').trim();

if (!/^[0-9a-f]{32}$/i.test(tokens)) {
  console.error('TOKENS must be a 32-character Cloudflare KV namespace ID: dash\'s tokens namespace (see dash\'s `make kv-create`).');
  process.exit(2);
}

const source = readFileSync(join(root, 'wrangler.toml'), 'utf8');
if (/^\[\[kv_namespaces\]\]/m.test(source)) {
  console.error('wrangler.toml already has a KV binding; keep one source of truth.');
  process.exit(2);
}
const entryPoint = /^main\s*=\s*"([^"]+)"[ \t]*$/m.exec(source);
if (!entryPoint) {
  console.error('wrangler.toml must specify a double-quoted main entry point.');
  process.exit(2);
}

const tempDirectory = mkdtempSync(join(root, '.wrangler-deploy-'));
try {
  const configPath = join(tempDirectory, 'wrangler.toml');
  const main = relative(tempDirectory, resolve(root, entryPoint[1])).replaceAll('\\', '/');
  const generated = `${source.trimEnd()}\n\n[[kv_namespaces]]\nbinding = "TOKENS_KV"\nid = ${JSON.stringify(tokens)}\n`;
  writeFileSync(configPath, generated.replace(entryPoint[0], () => `main = ${JSON.stringify(main)}`));

  const dryRunArgs = process.env.DRY_RUN === '1' ? ['--dry-run'] : [];
  const args = ['--yes', wrangler, 'deploy', '--config', configPath, ...dryRunArgs];
  const result = spawnSync('npx', args, { cwd: root, stdio: 'inherit' });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(tempDirectory, { recursive: true, force: true });
}
