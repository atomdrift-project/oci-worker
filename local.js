#!/usr/bin/env node
// Local HTTP front for oci.js — the same handler the Cloudflare Worker runs.
//
// Shims R2 buckets over local directories (with streaming + byte-range reads
// so multi-hundred-MiB image layers never buffer in memory) and TOKENS_KV over
// an env JSON map, keeping oci.js free of local-only branches.

import { createServer } from 'node:http';
import { readdirSync } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { dirBucket } from './local-bucket.js';
import { handle } from './oci.js';

/** @import { RegistryBindings } from './oci.js' */

const port = Number(process.env.PORT) || 8789;
const freshDirectory = process.env.OCI_FRESH_DIR || '';
const publicDirectory = process.env.OCI_PUBLIC_DIR || '';
// `tok:<token>` rows as JSON: {"i13_krypton85_…": {"oid":"…","tier":"oem"}}
const tokens = process.env.OCI_TOKENS;
const tokenRows = tokens ? JSON.parse(tokens) : undefined;

/** @type {RegistryBindings} */
const bindings = {
  OCI_FRESH: dirBucket(freshDirectory),
  OCI_PUBLIC: dirBucket(publicDirectory),
  TOKENS_KV: tokenRows === undefined ? null : {
    /**
     * @param {string} key KV key to look up.
     * @returns {Promise<string|null>} Serialized Dash token record, if present.
     */
    async get(key) {
      const token = key.replace(/^tok:/, '');
      return Object.hasOwn(tokenRows, token) ? JSON.stringify(tokenRows[token]) : null;
    },
  },
};

const server = createServer(async (incoming, outgoing) => {
  try {
    const { host } = incoming.headers;
    const allowedHost = host === `127.0.0.1:${port}` || host === `localhost:${port}`;
    const authorizationCount = incoming.headersDistinct.authorization?.length ?? 0;
    if (!allowedHost || !incoming.url?.startsWith('/') || authorizationCount > 1
      || incoming.headersDistinct.host?.length !== 1) {
      outgoing.writeHead(400, { 'cache-control': 'no-store' });
      outgoing.end();
      return;
    }
    const origin = `http://${host}`;
    const headers = Object.fromEntries(
      Object.entries(incoming.headers).map(([name, value]) => [name, String(value)]),
    );
    const request = new Request(`${origin}${incoming.url}`, {
      method: incoming.method,
      headers,
    });
    const response = await handle(request, bindings, origin);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    if (!response.body) {
      outgoing.end();
      return;
    }
    await pipeline(Readable.fromWeb(response.body), outgoing);
  } catch {
    console.error(JSON.stringify({ event: 'local_error' }));
    if (outgoing.headersSent) {
      outgoing.destroy();
      return;
    }
    outgoing.writeHead(400, { 'content-type': 'text/plain', 'cache-control': 'no-store' });
    outgoing.end('bad request\n');
  }
});

server.listen(port, '127.0.0.1', () => {
  console.log(`oci on http://127.0.0.1:${port}`);
  Object.entries({ fresh: freshDirectory, public: publicDirectory }).forEach(([name, directory]) => {
    if (!directory) {
      console.log(`  ${name}: not configured (set OCI_${name.toUpperCase()}_DIR)`);
      return;
    }
    console.log(`  ${name}: ${directory} (${readdirSync(directory).join(', ')})`);
  });
});
