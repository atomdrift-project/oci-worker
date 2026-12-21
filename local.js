#!/usr/bin/env node
// Local HTTP front for oci.js — the same handler the Cloudflare Worker runs.
//
// Shims R2 buckets over local directories (with streaming + byte-range reads
// so multi-hundred-MiB image layers never buffer in memory) and TOKENS_KV over
// an env JSON map, keeping oci.js free of local-only branches.

import { createServer } from "node:http";
import { createReadStream, readFileSync, readdirSync, statSync } from "node:fs";
import { Readable } from "node:stream";
import path from "node:path";
import { handle } from "./oci.js";

const PORT = Number(process.env.PORT) || 8789;
const FRESH_DIR = process.env.OCI_FRESH_DIR || "";
const PUBLIC_DIR = process.env.OCI_PUBLIC_DIR || "";
// `tok:<token>` rows as JSON: {"i13_krypton85_…": {"oid":"…","tier":"oem"}}
const TOKENS = process.env.OCI_TOKENS || "";

/**
 * Resolve a flat R2 key inside `dir`, refusing any path traversal.
 *
 * @param {string} dir
 * @param {string} key
 * @returns {string|null}
 */
function safePath(dir, key) {
  const file = path.join(dir, key);
  return path.resolve(file).startsWith(path.resolve(dir) + path.sep) ? file : null;
}

/**
 * An R2 bucket backed by a local directory, supporting `head`, `get`, and
 * `{ range: { offset, length } }` streaming reads.
 *
 * @param {string} dir
 * @returns {{head: Function, get: Function}|null}
 */
function dirBucket(dir) {
  if (!dir) return null;
  return {
    async head(key) {
      const file = safePath(dir, key);
      if (!file) return null;
      try {
        const st = statSync(file);
        if (!st.isFile()) return null;
        return { size: st.size };
      } catch {
        return null;
      }
    },
    async get(key, options) {
      const file = safePath(dir, key);
      if (!file) return null;
      let st;
      try {
        st = statSync(file);
        if (!st.isFile()) return null;
      } catch {
        return null;
      }
      const range = options?.range;
      const start = range?.offset ?? 0;
      const end = range?.length !== undefined ? start + range.length - 1 : st.size - 1;
      const streamOpts = st.size === 0 ? {} : { start, end };
      return {
        size: st.size,
        get body() {
          if (st.size === 0) return new ReadableStream({ start: (c) => c.close() });
          return Readable.toWeb(createReadStream(file, streamOpts));
        },
        async text() {
          return readFileSync(file, "utf8");
        },
        async arrayBuffer() {
          const buf = readFileSync(file);
          return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
        },
      };
    },
  };
}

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
      return rows[token] ? JSON.stringify(rows[token]) : null;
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
    const request = new Request(`http://127.0.0.1:${PORT}${req.url}`, {
      method: req.method,
      headers: req.headers,
    });
    const response = await handle(request, env);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    if (!response.body) {
      res.end();
      return;
    }
    Readable.fromWeb(response.body).pipe(res);
  } catch (err) {
    console.error(JSON.stringify({ event: "local_error", err: String(err?.message || err) }));
    if (!res.headersSent) res.writeHead(400, { "content-type": "text/plain", "cache-control": "no-store" });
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
