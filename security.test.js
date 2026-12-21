import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { dirBucket } from "./local-bucket.js";
import { handle, testHooks } from "./oci.js";
import worker from "./worker.js";

const origin = "https://oci.atomdrift.org";
const token = `i13_carbon14_${"0".repeat(26)}`;
const oid = "a".repeat(26);
const authorization = `Bearer ${token}`;
const digest = `sha256:${"b".repeat(64)}`;
const encoder = new TextEncoder();

beforeEach(() => testHooks.muteLogs(true));
afterEach(() => testHooks.muteLogs(false));

function request(route, headers = {}, method = "GET") {
  return new Request(origin + route, { headers, method });
}

test("only the configured HTTPS origin can advertise login or exchange credentials", async () => {
  let reads = 0;
  const env = { TOKENS_KV: { get() { reads++; } } };
  for (const host of ["http://oci.atomdrift.org", "https://other.invalid", "http://127.0.0.1:8789"]) {
    for (const route of ["/", "/v2/", "/v2/token", "/v2/scanz/manifests/latest"]) {
      const response = await worker.fetch(new Request(host + route, { headers: { authorization } }), env);
      assert.equal(response.status, 421);
      assert.equal(response.headers.get("www-authenticate"), null);
      assert.equal(response.headers.get("cache-control"), "no-store");
    }
  }
  for (const route of ["/", "/healthz", "/v2/token", "/v2/scanz/manifests/latest"]) {
    assert.equal((await handle(request(route, { authorization }, "POST"), env)).status, 405);
  }
  assert.equal(reads, 0);
});

test("invalid or ambiguous credentials never reach KV", async () => {
  let reads = 0;
  const env = { TOKENS_KV: { get() { reads++; } } };
  for (const header of [
    "", `${authorization}, Bearer anonymous`, `Bearer i13_${"a".repeat(600)}_${"0".repeat(26)}`,
    `Basic ${btoa("user:" + token + "\n")}`, `Basic ${btoa("x".repeat(4096) + ":" + token)}`,
  ]) {
    const response = await handle(request("/v2/token", { authorization: header }), env);
    assert.equal(response.status, 401);
  }
  assert.equal(reads, 0);
});

test("malformed org and tier values cannot authorize private HEAD, conditional or range reads", async () => {
  let reads = 0;
  const bucket = { head() { reads++; }, get() { reads++; } };
  for (const row of [{ oid, tier: ["business"] }, { oid: [oid], tier: "internal" }, { oid: " ", tier: "oem" }]) {
    const env = { TOKENS_KV: { get: () => JSON.stringify(row) }, OCI_FRESH: bucket };
    for (const method of ["HEAD", "GET"]) {
      const response = await handle(request(`/v2/scanz/blobs/${digest}`, {
        authorization, range: "bytes=0-1", "if-none-match": "*",
      }, method), env);
      assert.equal(response.status, 401);
    }
  }
  assert.equal(reads, 0);
});

test("token service and every requested repository scope are checked", async () => {
  const env = { TOKENS_KV: { get: () => JSON.stringify({ oid, tier: "business" }) } };
  const exchange = (query, headers) => handle(request("/v2/token?" + query, headers), env);
  for (const query of ["service=other.invalid", "service=oci.atomdrift.org&service=other.invalid"]) {
    assert.equal((await exchange(query, { authorization })).status, 400);
  }
  for (const query of ["scope=repository:scan:pull+repository:scanz:pull",
    "scope=repository:scan:pull&scope=repository:scanz:pull", "scope=repository:scan:pull:extra"]) {
    assert.equal((await exchange(query)).status, 401);
  }
  assert.equal((await exchange("scope=repository:scan:push", { authorization })).status, 401);
  const both = await exchange("scope=repository:scan:pull+repository:scanz:pull", { authorization });
  assert.equal(both.status, 200);
  assert.equal(both.headers.get("cache-control"), "no-store");
});

test("request paths, tag names, ray headers and binding errors cannot disclose a token in logs", async (t) => {
  const logs = t.mock.method(console, "log", () => {});
  testHooks.muteLogs(false);
  const fail = () => { throw new Error("binding failed for tok:" + token); };
  const env = { TOKENS_KV: { get: fail }, OCI_PUBLIC: { get: fail }, OCI_AE: { writeDataPoint: fail } };
  for (const route of ["/" + token, "/v2/scan/manifests/" + token, "/v2/scan/blobs/" + token]) {
    const response = await handle(request(route, { authorization, "cf-ray": token }), env);
    assert.ok(!(await response.text()).includes(token));
  }
  const output = JSON.stringify(logs.mock.calls.map((call) => call.arguments));
  assert.match(output, /token_lookup_failed/);
  assert.match(output, /usage_write_failed/);
  assert.ok(!output.includes(token));
});

test("oversized pointers and changed manifests are discarded before buffering", async () => {
  let buffered = false;
  let cancelled = 0;
  const bucket = {
    head: () => ({ size: 32 }),
    get: () => ({
      size: 512 * 1024 * 1024,
      body: { cancel() { cancelled++; } },
      text() { buffered = true; },
      arrayBuffer() { buffered = true; },
    }),
  };
  for (const ref of ["latest", digest]) {
    const response = await handle(request("/v2/scan/manifests/" + ref), { OCI_PUBLIC: bucket });
    assert.ok(response.status >= 400);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
  assert.equal(buffered, false);
  assert.equal(cancelled, 2);
});

test("a digest mismatch cannot produce a cacheable manifest or 304", async () => {
  const bytes = encoder.encode('{"schemaVersion":2,"manifests":[]}');
  const bucket = {
    head: () => ({ size: bytes.length }),
    get: () => ({ size: bytes.length, arrayBuffer: () => bytes.buffer }),
  };
  const response = await handle(request("/v2/scan/manifests/" + digest, { "if-none-match": "*" }), { OCI_PUBLIC: bucket });
  assert.equal(response.status, 500);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("docker-content-digest"), null);
});

test("manifest type requires a matching v2 document and supports Docker image lists", () => {
  const detect = (value) => testHooks.detectManifestMediaType(encoder.encode(JSON.stringify(value)));
  const mediaType = "application/vnd.docker.distribution.manifest.list.v2+json";
  assert.equal(detect({ mediaType }), null);
  assert.equal(detect({ mediaType, schemaVersion: 2, config: {}, layers: [] }), null);
  assert.equal(detect({ mediaType, schemaVersion: 2, manifests: [] }), mediaType);
  const vendor = "application/vnd.example.image.index.v1+json";
  assert.equal(detect({ mediaType: vendor, schemaVersion: 2, manifests: [] }), vendor);
});

test("out-of-bounds ranges do not stream the full layer or cache a 416", async () => {
  let reads = 0;
  const env = { OCI_PUBLIC: { head: () => ({ size: 50 }), get() { reads++; } } };
  const response = await handle(request("/v2/scan/blobs/" + digest, { range: `bytes=${"9".repeat(400)}-` }), env);
  assert.equal(response.status, 416);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(reads, 0);
});

test("a range read cannot combine metadata and bytes from different uploads", async () => {
  let cancelled = false;
  const bucket = {
    head: () => ({ size: 50, version: "first" }),
    get: () => ({ size: 50, version: "second", body: { cancel() { cancelled = true; } } }),
  };
  const response = await handle(request("/v2/scan/blobs/" + digest, { range: "bytes=1-4" }), { OCI_PUBLIC: bucket });
  assert.equal(response.status, 500);
  assert.equal(response.headers.get("content-range"), null);
  assert.equal(cancelled, true);
});

test("local bucket confines reads and streams the selected representation for If-Range", async (t) => {
  const dir = await mkdtemp(path.join(tmpdir(), "oci-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const root = path.join(dir, "public");
  const blobs = path.join(root, "oci/blobs/sha256");
  await mkdir(blobs, { recursive: true });
  await writeFile(path.join(dir, "outside"), "outside");
  await symlink(path.join(dir, "outside"), path.join(root, "link"));
  await symlink(dir, path.join(root, "parent"));
  const bucket = dirBucket(root);
  for (const key of ["../outside", "link", "parent/outside"]) {
    assert.equal(await bucket.head(key), null);
    assert.equal(await bucket.get(key), null);
  }

  const payload = "layer bytes";
  const hex = createHash("sha256").update(payload).digest("hex");
  await writeFile(path.join(blobs, hex), payload);
  const read = (etag) => handle(request("/v2/scan/blobs/sha256:" + hex,
    { range: "bytes=0-4", "if-range": etag }), { OCI_PUBLIC: bucket });
  const partial = await read(`"sha256:${hex}"`);
  assert.equal(partial.status, 206);
  assert.equal(await partial.text(), "layer");
  const full = await read('"old"');
  assert.equal(full.status, 200);
  assert.equal(await full.text(), payload);

  const index = '{"schemaVersion":2,"manifests":[]}';
  const indexHex = createHash("sha256").update(index).digest("hex");
  const tags = path.join(root, "oci/tags/scan");
  await mkdir(tags, { recursive: true });
  await writeFile(path.join(blobs, indexHex), index);
  await writeFile(path.join(tags, "latest"), `sha256:${indexHex}\n`);
  const manifest = await handle(request("/v2/scan/manifests/latest"), { OCI_PUBLIC: bucket });
  assert.equal(manifest.status, 200);
  assert.equal(await manifest.text(), index);
});
