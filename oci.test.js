import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { afterEach, beforeEach, test } from "node:test";
import { handle, testHooks } from "./oci.js";

const HOST = "https://oci.atomdrift.org";
const CUSTOMER = "i13_krypton85_h7q3mx2p9wkd4rz8bn5tvcyfd0";
const UNMINTED = "i13_cobalt60_00000000000000000000000000";
const OID = "7k3mq9x2wd4prz8bn5tvcyfd0e";

const OCI_INDEX_TYPE = "application/vnd.oci.image.index.v1+json";
const OCI_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json";

beforeEach(() => testHooks.muteLogs(true));
afterEach(() => testHooks.muteLogs(false));

/**
 * @param {string|Uint8Array} data
 * @returns {{hex: string, digest: string, bytes: Uint8Array}}
 */
function fixture(data) {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  const hex = createHash("sha256").update(bytes).digest("hex");
  return { hex, digest: `sha256:${hex}`, bytes };
}

const LAYER_BYTES = fixture("0123456789abcdef-layer-payload");
const CONFIG_BYTES = fixture(JSON.stringify({ architecture: "amd64", os: "linux" }));
const CHILD_MANIFEST = fixture(
  JSON.stringify({
    schemaVersion: 2,
    mediaType: OCI_MANIFEST_TYPE,
    config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: CONFIG_BYTES.digest, size: CONFIG_BYTES.bytes.byteLength },
    layers: [{ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", digest: LAYER_BYTES.digest, size: LAYER_BYTES.bytes.byteLength }],
  }),
);
const INDEX_MANIFEST = fixture(
  JSON.stringify({
    schemaVersion: 2,
    mediaType: OCI_INDEX_TYPE,
    manifests: [{ mediaType: OCI_MANIFEST_TYPE, digest: CHILD_MANIFEST.digest, size: CHILD_MANIFEST.bytes.byteLength }],
  }),
);
const ZERODAY_LAYER = fixture("zero-day-secret-traits-layer");
const ZERODAY_MANIFEST = fixture(
  JSON.stringify({
    schemaVersion: 2,
    config: { mediaType: "application/vnd.oci.image.config.v1+json", digest: CONFIG_BYTES.digest, size: CONFIG_BYTES.bytes.byteLength },
    layers: [{ mediaType: "application/vnd.oci.image.layer.v1.tar+gzip", digest: ZERODAY_LAYER.digest, size: ZERODAY_LAYER.bytes.byteLength }],
  }),
);

/**
 * In-memory R2 bucket shim matching Workers' `head` and `get({ range })`.
 *
 * @param {Object<string, Uint8Array|string>} objects
 * @returns {{asked: string[], head: Function, get: Function}}
 */
function bucket(objects = {}) {
  const store = new Map(
    Object.entries(objects).map(([key, value]) => [
      key,
      typeof value === "string" ? new TextEncoder().encode(value) : value,
    ]),
  );
  return {
    asked: [],
    async head(key) {
      this.asked.push(`HEAD:${key}`);
      const bytes = store.get(key);
      return bytes ? { size: bytes.byteLength } : null;
    },
    async get(key, options) {
      this.asked.push(`GET:${key}`);
      const bytes = store.get(key);
      if (!bytes) return null;
      const range = options?.range;
      const slice =
        range && typeof range.offset === "number"
          ? bytes.subarray(range.offset, range.length !== undefined ? range.offset + range.length : bytes.byteLength)
          : bytes;
      return {
        size: bytes.byteLength,
        body: slice,
        async text() {
          return new TextDecoder().decode(slice);
        },
        async arrayBuffer() {
          return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
        },
      };
    },
  };
}

/**
 * @param {Object<string, object>} rows
 * @returns {{reads: number, get: Function}}
 */
function dashKV(rows = {}) {
  return {
    reads: 0,
    async get(key) {
      this.reads += 1;
      const row = rows[key.replace(/^tok:/, "")];
      return row ? JSON.stringify(row) : null;
    },
  };
}

/**
 * @param {object} [extra]
 * @returns {object}
 */
function testEnv(extra = {}) {
  return {
    TOKENS_KV: dashKV({ [CUSTOMER]: { oid: OID, tier: "business" } }),
    OCI_PUBLIC: bucket({
      [`oci/blobs/sha256/${INDEX_MANIFEST.hex}`]: INDEX_MANIFEST.bytes,
      [`oci/blobs/sha256/${CHILD_MANIFEST.hex}`]: CHILD_MANIFEST.bytes,
      [`oci/blobs/sha256/${CONFIG_BYTES.hex}`]: CONFIG_BYTES.bytes,
      [`oci/blobs/sha256/${LAYER_BYTES.hex}`]: LAYER_BYTES.bytes,
      "oci/tags/scan/latest": `${INDEX_MANIFEST.digest}\n`,
      "oci/tags/scan/3.1.0": `${INDEX_MANIFEST.digest}\n`,
    }),
    OCI_FRESH: bucket({
      [`oci/blobs/sha256/${ZERODAY_MANIFEST.hex}`]: ZERODAY_MANIFEST.bytes,
      [`oci/blobs/sha256/${CONFIG_BYTES.hex}`]: CONFIG_BYTES.bytes,
      [`oci/blobs/sha256/${ZERODAY_LAYER.hex}`]: ZERODAY_LAYER.bytes,
      "oci/tags/scanz/latest": `${ZERODAY_MANIFEST.digest}\n`,
    }),
    ...extra,
  };
}

function basicHeader(user, pass) {
  return `Basic ${btoa(`${user}:${pass}`)}`;
}

function req(path, { method = "GET", auth = "", headers = {} } = {}) {
  return new Request(`${HOST}${path}`, {
    method,
    headers: { ...(auth ? { authorization: auth } : {}), ...headers },
  });
}

// ─── Health & landing page ───────────────────────────────────────────────

test("healthz and landing page answer cleanly with security headers", async () => {
  const env = testEnv();
  const health = await handle(req("/healthz"), env);
  assert.equal(health.status, 200);
  assert.equal(await health.text(), "ok\n");
  assert.equal(health.headers.get("x-content-type-options"), "nosniff");

  const home = await handle(req("/"), env);
  assert.equal(home.status, 200);
  const text = await home.text();
  assert.match(text, /oci\.atomdrift\.org\/scan:latest/);
  assert.match(text, /oci\.atomdrift\.org\/scanz:latest/);
});

// ─── Auth challenge & /v2/token ──────────────────────────────────────────

test("/v2/ challenges anonymous callers so docker login validates credentials", async () => {
  const env = testEnv();
  const res = await handle(req("/v2/"), env);
  assert.equal(res.status, 401);
  assert.equal(res.headers.get("docker-distribution-api-version"), "registry/2.0");
  assert.equal(
    res.headers.get("www-authenticate"),
    'Bearer realm="https://oci.atomdrift.org/v2/token",service="oci.atomdrift.org"',
  );
  const body = await res.json();
  assert.equal(body.errors[0].code, "UNAUTHORIZED");
});

test("docker login flow succeeds for every zero-day tier and accepts token as password or username", async () => {
  for (const tier of ["business", "enhanced", "poc", "oem", "internal"]) {
    const env = testEnv({ TOKENS_KV: dashKV({ [CUSTOMER]: { oid: OID, tier } }) });
    for (const header of [basicHeader("atomdrift", CUSTOMER), basicHeader(CUSTOMER, "")]) {
      const tokRes = await handle(req("/v2/token?service=oci.atomdrift.org", { auth: header }), env);
      assert.equal(tokRes.status, 200, `${tier}: token exchange`);
      const payload = await tokRes.json();
      assert.equal(payload.token, CUSTOMER);
      assert.equal(payload.access_token, CUSTOMER);
      assert.ok(payload.expires_in > 0);

      const ping = await handle(req("/v2/", { auth: `Bearer ${payload.token}` }), env);
      assert.equal(ping.status, 200, `${tier}: /v2/ ping`);
      assert.equal(ping.headers.get("docker-distribution-api-version"), "registry/2.0");
    }
  }
});

test("docker login fails immediately for non-zero-day tiers, unknown keys, and garbage", async () => {
  for (const tier of ["free", "supporter", "superfan", "unknown-plan"]) {
    const env = testEnv({ TOKENS_KV: dashKV({ [CUSTOMER]: { oid: OID, tier } }) });
    const res = await handle(
      req("/v2/token?service=oci.atomdrift.org", { auth: basicHeader("atomdrift", CUSTOMER) }),
      env,
    );
    assert.equal(res.status, 401, tier);
    const body = await res.json();
    assert.equal(body.errors[0].code, "DENIED", tier);
  }

  const env = testEnv();
  const unknown = await handle(
    req("/v2/token?service=oci.atomdrift.org", { auth: basicHeader("atomdrift", UNMINTED) }),
    env,
  );
  assert.equal(unknown.status, 401);
  assert.equal((await unknown.json()).errors[0].code, "UNAUTHORIZED");

  const junk = await handle(
    req("/v2/token?service=oci.atomdrift.org", { auth: basicHeader("atomdrift", "not-a-token") }),
    env,
  );
  assert.equal(junk.status, 401);
  assert.equal(env.TOKENS_KV.reads, 1, "malformed token did not trigger a KV read");
});

test("/v2/token issues anonymous token for public scan pulls and refuses anonymous scanz pulls", async () => {
  const env = testEnv();
  const pubTok = await handle(req("/v2/token?service=oci.atomdrift.org&scope=repository:scan:pull"), env);
  assert.equal(pubTok.status, 200);
  const { token } = await pubTok.json();
  assert.equal(token, "anonymous");

  const ping = await handle(req("/v2/", { auth: `Bearer ${token}` }), env);
  assert.equal(ping.status, 200);

  const privTok = await handle(req("/v2/token?service=oci.atomdrift.org&scope=repository:scanz:pull"), env);
  assert.equal(privTok.status, 401);

  // Anonymous token still cannot open scanz directly.
  const denied = await handle(req("/v2/scanz/manifests/latest", { auth: `Bearer ${token}` }), env);
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get("www-authenticate"), /scope="repository:scanz:pull"/);
});

test("Community/Supporter token still pulls public scan via /v2/token without error", async () => {
  const env = testEnv({ TOKENS_KV: dashKV({ [CUSTOMER]: { oid: OID, tier: "supporter" } }) });
  const res = await handle(
    req("/v2/token?service=oci.atomdrift.org&scope=repository:scan:pull", {
      auth: basicHeader("atomdrift", CUSTOMER),
    }),
    env,
  );
  assert.equal(res.status, 200);
  assert.equal((await res.json()).token, "anonymous");
});

// ─── Public repository: oci.atomdrift.org/scan ───────────────────────────

test("public scan serves multi-arch index by tag, child manifest by digest, and HEAD without auth", async () => {
  const env = testEnv();

  const idx = await handle(req("/v2/scan/manifests/latest"), env);
  assert.equal(idx.status, 200);
  assert.equal(idx.headers.get("docker-distribution-api-version"), "registry/2.0");
  assert.equal(idx.headers.get("content-type"), OCI_INDEX_TYPE);
  assert.equal(idx.headers.get("docker-content-digest"), INDEX_MANIFEST.digest);
  assert.equal(idx.headers.get("etag"), `"${INDEX_MANIFEST.digest}"`);
  assert.equal(idx.headers.get("cache-control"), "public, max-age=60");
  assert.equal(idx.headers.get("vary"), null);
  assert.deepEqual(new Uint8Array(await idx.arrayBuffer()), INDEX_MANIFEST.bytes);

  const head = await handle(req("/v2/scan/manifests/latest", { method: "HEAD" }), env);
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("docker-content-digest"), INDEX_MANIFEST.digest);
  assert.equal(await head.text(), "");

  const child = await handle(req(`/v2/scan/manifests/${CHILD_MANIFEST.digest}`), env);
  assert.equal(child.status, 200);
  assert.equal(child.headers.get("content-type"), OCI_MANIFEST_TYPE);
  assert.equal(child.headers.get("cache-control"), "public, max-age=31536000, immutable");

  const notMod = await handle(
    req("/v2/scan/manifests/latest", { headers: { "if-none-match": `"${INDEX_MANIFEST.digest}"` } }),
    env,
  );
  assert.equal(notMod.status, 304);
  assert.equal(await notMod.text(), "");
  assert.deepEqual(env.OCI_FRESH.asked, [], "public scan never touches the private bucket");
});

// ─── Private repository: oci.atomdrift.org/scanz ─────────────────────────

test("private scanz requires zero-day auth, marks responses private, and works with Bearer or Basic", async () => {
  const env = testEnv();

  const anon = await handle(req("/v2/scanz/manifests/latest"), env);
  assert.equal(anon.status, 401);
  assert.equal(
    anon.headers.get("www-authenticate"),
    'Bearer realm="https://oci.atomdrift.org/v2/token",service="oci.atomdrift.org",scope="repository:scanz:pull"',
  );

  for (const auth of [`Bearer ${CUSTOMER}`, basicHeader("atomdrift", CUSTOMER)]) {
    const res = await handle(req("/v2/scanz/manifests/latest", { auth }), env);
    assert.equal(res.status, 200);
    // ZERODAY_MANIFEST omitted mediaType; fallback detection infers OCI manifest type.
    assert.equal(res.headers.get("content-type"), OCI_MANIFEST_TYPE);
    assert.equal(res.headers.get("docker-content-digest"), ZERODAY_MANIFEST.digest);
    assert.equal(res.headers.get("cache-control"), "private, max-age=60");
    assert.equal(res.headers.get("vary"), "Authorization");
  }

  // Non-zero-day tier gets 403 DENIED (not a silent fallback to OSS).
  const supEnv = testEnv({ TOKENS_KV: dashKV({ [CUSTOMER]: { oid: OID, tier: "supporter" } }) });
  const denied = await handle(req("/v2/scanz/manifests/latest", { auth: `Bearer ${CUSTOMER}` }), supEnv);
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).errors[0].code, "DENIED");
  assert.deepEqual(supEnv.OCI_FRESH.asked, []);
  assert.deepEqual(supEnv.OCI_PUBLIC.asked, []);

  // Private blobs are gated identically.
  const anonBlob = await handle(req(`/v2/scanz/blobs/${ZERODAY_LAYER.digest}`), env);
  assert.equal(anonBlob.status, 401);
  const okBlob = await handle(req(`/v2/scanz/blobs/${ZERODAY_LAYER.digest}`, { auth: `Bearer ${CUSTOMER}` }), env);
  assert.equal(okBlob.status, 200);
  assert.equal(okBlob.headers.get("cache-control"), "private, max-age=31536000, immutable");
  assert.equal(okBlob.headers.get("vary"), "Authorization");
  assert.deepEqual(new Uint8Array(await okBlob.arrayBuffer()), ZERODAY_LAYER.bytes);
});

test("KV failure fails closed on private scanz while leaving public scan up", async () => {
  const env = testEnv({
    TOKENS_KV: {
      async get() {
        throw new Error("KV outage");
      },
    },
  });
  const priv = await handle(req("/v2/scanz/manifests/latest", { auth: `Bearer ${CUSTOMER}` }), env);
  assert.equal(priv.status, 401);

  const pub = await handle(req("/v2/scan/manifests/latest"), env);
  assert.equal(pub.status, 200);
});

// ─── Blobs, Range, HEAD, 304, 416 ────────────────────────────────────────

test("blobs stream full bytes, support HEAD, If-None-Match 304, and HTTP Range 206/416", async () => {
  const env = testEnv();
  const path = `/v2/scan/blobs/${LAYER_BYTES.digest}`;

  const full = await handle(req(path), env);
  assert.equal(full.status, 200);
  assert.equal(full.headers.get("content-type"), "application/octet-stream");
  assert.equal(full.headers.get("content-length"), String(LAYER_BYTES.bytes.byteLength));
  assert.equal(full.headers.get("accept-ranges"), "bytes");
  assert.equal(full.headers.get("docker-content-digest"), LAYER_BYTES.digest);
  assert.equal(full.headers.get("cache-control"), "public, max-age=31536000, immutable");
  assert.equal(await full.text(), "0123456789abcdef-layer-payload");

  const head = await handle(req(path, { method: "HEAD" }), env);
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("content-length"), String(LAYER_BYTES.bytes.byteLength));
  assert.equal(await head.text(), "");

  const notMod = await handle(req(path, { headers: { "if-none-match": `"${LAYER_BYTES.digest}"` } }), env);
  assert.equal(notMod.status, 304);
  assert.equal(await notMod.text(), "");

  const slice = await handle(req(path, { headers: { range: "bytes=0-9" } }), env);
  assert.equal(slice.status, 206);
  assert.equal(slice.headers.get("content-range"), `bytes 0-9/${LAYER_BYTES.bytes.byteLength}`);
  assert.equal(slice.headers.get("content-length"), "10");
  assert.equal(await slice.text(), "0123456789");

  const suffix = await handle(req(path, { headers: { range: "bytes=-7" } }), env);
  assert.equal(suffix.status, 206);
  assert.equal(suffix.headers.get("content-range"), `bytes 23-29/${LAYER_BYTES.bytes.byteLength}`);
  assert.equal(await suffix.text(), "payload");

  const openEnd = await handle(req(path, { headers: { range: "bytes=23-" } }), env);
  assert.equal(openEnd.status, 206);
  assert.equal(await openEnd.text(), "payload");

  const badRange = await handle(req(path, { headers: { range: "bytes=999-1000" } }), env);
  assert.equal(badRange.status, 416);
  assert.equal(badRange.headers.get("content-range"), `bytes */${LAYER_BYTES.bytes.byteLength}`);
});

// ─── Safety, read-only enforcement, and error handling ───────────────────

test("rejects layer blobs on /manifests/, unknown repos, bad digests, and write methods", async () => {
  const env = testEnv();

  // Requesting a raw layer blob through /manifests/ must not serve arbitrary bytes.
  const layerAsManifest = await handle(req(`/v2/scan/manifests/${LAYER_BYTES.digest}`), env);
  assert.equal(layerAsManifest.status, 404);
  assert.equal((await layerAsManifest.json()).errors[0].code, "MANIFEST_UNKNOWN");

  // Oversized blob (> 4 MiB) is rejected at HEAD before buffering into memory.
  const hugeHex = "f".repeat(64);
  const hugeEnv = testEnv({
    OCI_PUBLIC: {
      async head(key) {
        return key === `oci/blobs/sha256/${hugeHex}` ? { size: 500 * 1024 * 1024 } : null;
      },
      async get() {
        throw new Error("must not call get() on an oversized manifest");
      },
    },
  });
  const huge = await handle(req(`/v2/scan/manifests/sha256:${hugeHex}`), hugeEnv);
  assert.equal(huge.status, 404);

  const unknownRepo = await handle(req("/v2/other/manifests/latest"), env);
  assert.equal(unknownRepo.status, 404);
  assert.equal((await unknownRepo.json()).errors[0].code, "NAME_UNKNOWN");

  const badDigest = await handle(req("/v2/scan/blobs/sha256:not-hex"), env);
  assert.equal(badDigest.status, 400);
  assert.equal((await badDigest.json()).errors[0].code, "DIGEST_INVALID");

  const missingTag = await handle(req("/v2/scan/manifests/nonexistent"), env);
  assert.equal(missingTag.status, 404);
  assert.equal((await missingTag.json()).errors[0].code, "MANIFEST_UNKNOWN");

  for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
    const res = await handle(req("/v2/scan/blobs/uploads/", { method }), env);
    assert.equal(res.status, 405, method);
    assert.equal(res.headers.get("allow"), "GET, HEAD");
    assert.equal((await res.json()).errors[0].code, "UNSUPPORTED");
  }
});

// ─── Telemetry ───────────────────────────────────────────────────────────

test("writes beamline_requests Analytics Engine datapoints with org index and token fingerprint", async () => {
  const points = [];
  const env = testEnv({
    OCI_AE: {
      writeDataPoint(point) {
        points.push(point);
      },
    },
  });

  await handle(req("/v2/scanz/manifests/latest", { auth: `Bearer ${CUSTOMER}` }), env);
  await handle(req("/v2/scan/manifests/latest"), env);

  assert.equal(points.length, 2);
  assert.equal(points[0].blobs[0], "oci");
  assert.equal(points[0].blobs[1], "scanz");
  assert.equal(points[0].blobs[5], "200");
  assert.match(points[0].blobs[6], /^[0-9a-f]{16}$/);
  assert.deepEqual(points[0].indexes, [OID]);
  assert.ok(!JSON.stringify(points[0]).includes(CUSTOMER), "raw token never enters telemetry");

  assert.equal(points[1].blobs[0], "oci");
  assert.equal(points[1].blobs[1], "scan");
  assert.equal(points[1].blobs.length, 6);
  assert.equal(points[1].indexes, undefined);
});
