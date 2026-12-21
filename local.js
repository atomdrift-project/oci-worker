#!/usr/bin/env node
// Local HTTP front for oci.js — the same handler the Cloudflare Worker runs.
//
// Shims R2 buckets over local directories (with streaming + byte-range reads
// so multi-hundred-MiB image layers never buffer in memory) and TOKENS_KV over
// an env JSON map, keeping oci.js free of local-only branches.

import { createServer } from "node:http";
import { readdirSync } from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { dirBucket } from "./local-bucket.js";
import { handle } from "./oci.js";

const PORT = Number(process.env.PORT) || 8789;
const FRESH_DIR = process.env.OCI_FRESH_DIR || "";
const PUBLIC_DIR = process.env.OCI_PUBLIC_DIR || "";
// `tok:<token>` rows as JSON: {"i13_krypton85_…": {"oid":"…","tier":"oem"}}
const TOKENS = process.env.OCI_TOKENS || "";

/**
 * Read-only KV shim over tokens provided in the environment.
 *
 * @param {string} json
 * @returns {{get: Function}|null}
 */
function tokenKV(json) {
  if (!json) return null;
  const rows = JSON.parse(json);
  return {
    async get(key) {
      const token = key.startsWith("tok:") ? key.slice("tok:".length) : key;
      return Object.hasOwn(rows, token) ? JSON.stringify(rows[token]) : null;
    },
  };
}

const env = {
  OCI_FRESH: dirBucket(FRESH_DIR),
  OCI_PUBLIC: dirBucket(PUBLIC_DIR),
  TOKENS_KV: tokenKV(TOKENS),
};

const server = createServer(async (req, res) => {
  try {
    const host = req.headers.host;
    if ((host !== `127.0.0.1:${PORT}` && host !== `localhost:${PORT}`) ||
        !req.url.startsWith("/") || req.headersDistinct.authorization?.length > 1 ||
        req.headersDistinct.host?.length !== 1) {
      res.writeHead(400, { "cache-control": "no-store" });
      res.end();
      return;
    }
    const origin = `http://${host}`;
    const request = new Request(origin + req.url, {
      method: req.method,
      headers: req.headers,
    });
    const response = await handle(request, env, origin);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    if (!response.body) {
      res.end();
      return;
    }
    await pipeline(Readable.fromWeb(response.body), res);
  } catch {
    console.error(JSON.stringify({ event: "local_error" }));
    if (res.headersSent) {
      res.destroy();
      return;
    }
    res.writeHead(400, { "content-type": "text/plain", "cache-control": "no-store" });
    res.end("bad request\n");
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`oci on http://127.0.0.1:${PORT}`);
  for (const [name, dir] of [
    ["fresh", FRESH_DIR],
    ["public", PUBLIC_DIR],
  ]) {
    if (!dir) console.log(`  ${name}: not configured (set OCI_${name.toUpperCase()}_DIR)`);
    else console.log(`  ${name}: ${dir} (${readdirSync(dir).join(", ")})`);
  }
});
