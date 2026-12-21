// OCI: read-only OCI Distribution Spec v2 registry on Cloudflare Workers + R2.
// Zero dependencies. Cloudflare Worker and `node local.js` share this handler.
//
// Two repositories, mirroring the two rules buckets:
//   oci.atomdrift.org/scan   — public OSS image, from atomdrift-updates (anonymous)
//   oci.atomdrift.org/scanz  — private zero-day image, from isotope13-updates
//                              (requires an i13_… subscription key with zero-day)
//
// Separate from iso13/rules on purpose. Rules delivery is the update lifeline
// for every running CLI and server; container pulls speak a different protocol
// (OCI v2 auth challenges, manifest media types, multi-hundred-MiB Range
// streams). Two Workers share the same TOKENS_KV, R2 buckets, and Analytics
// Engine dataset, and fail apart cleanly.
//
// Publishing is out of band: pulsar uploads content-addressed blobs and atomic
// tag pointers to R2 with rclone. This Worker only ever serves GET and HEAD.

const REGISTRY_ORIGIN = "https://oci.atomdrift.org";
/** Dash mints short nuclide names and 26-character organization IDs. */
const TOKEN_RE = /^i13_[a-z]{1,24}[0-9]{0,4}_[0-9a-z]{26}$/;
const OID_RE = /^[0-9a-z]{26}$/;
/** KV is eventually consistent, even after the requested cache lifetime. */
const TOKEN_CACHE_TTL_S = 60;
/** OCI Distribution Spec tag grammar. */
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
/** Content-addressed digest grammar (SHA-256 only). */
const DIGEST_RE = /^sha256:([0-9a-f]{64})$/;
/** OCI v2 manifest/blob route under `/v2/`. */
const V2_OBJ_RE = /^\/v2\/([a-z0-9._-]+)\/(manifests|blobs)\/([^/]+)$/;
/** Upper bound on a manifest JSON read into memory (guards against layer digests). */
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
const MAX_TAG_BYTES = 73; // sha256:<hex> with an optional LF or CRLF
/** Client refresh interval. The underlying Dash key remains valid until revoked. */
const TOKEN_LIFETIME_S = 300;
/** Sentinel bearer token issued for anonymous pulls of public repositories. */
const ANONYMOUS_TOKEN = "anonymous";

/**
 * The repositories this registry serves, and nothing else in either bucket.
 * `private: true` requires a recognised subscription key whose tier opens the
 * zero-day feed; `private: false` is open to everyone.
 */
const REPOS = new Map([
  ["scan", { bucket: "OCI_PUBLIC", private: false }],
  ["scanz", { bucket: "OCI_FRESH", private: true }],
]);

/**
 * Tiers that open the zero-day image feed — identical to iso13/rules's
 * zero-day entitlement list so one token opens both rules and containers.
 */
const ZERO_DAY_TIERS = new Set(["business", "enhanced", "poc", "oem", "internal"]);

/**
 * Default OCI media types when a manifest omits its `mediaType` field.
 */
const OCI_INDEX_TYPE = "application/vnd.oci.image.index.v1+json";
const OCI_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json";

/**
 * @param {Uint8Array} bytes
 * @returns {Promise<string>}
 */
async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Cloudflare Workers entry point.
 *
 * @type {{fetch: (request: Request, env: object) => Promise<Response>}}
 */
export default {
  fetch(request, env) {
    return handle(request, env);
  },
};

/**
 * Handle one HTTP request and record telemetry.
 *
 * @param {Request} request
 * @param {object} env Worker bindings.
 * @param {string} [origin] Trusted origin, overridden only by the loopback adapter.
 * @returns {Promise<Response>}
 */
export async function handle(request, env, origin = REGISTRY_ORIGIN) {
  const ray = request.headers.get("cf-ray");
  const rid = /^[a-f0-9]{16,32}(?:-[A-Z]{3})?$/.test(ray) ? ray : crypto.randomUUID();
  const started = Date.now();
  const url = new URL(request.url);

  let response;
  let auth = { present: false, anonymous: false, token: "", org: null };
  let repo = "";
  try {
    // Both the login instructions and Bearer realm must point to this registry.
    if (url.origin !== origin) {
      response = ociError(421, "DENIED", "Wrong registry origin.");
    } else if (request.method !== "GET" && request.method !== "HEAD") {
      response = methodNotAllowed();
    } else {
      auth = await authenticate(request, env, rid);
      const result = await route(request, env, { rid, url, auth });
      response = result.response;
      repo = result.repo || "";
    }
  } catch {
    logLine("error", { rid });
    response = url.pathname.startsWith("/v2")
      ? ociError(500, "UNKNOWN", "The registry failed to answer. Try again.")
      : new Response("internal error\n", { status: 500, headers: { "cache-control": "no-store" } });
  }

  response.headers.set("x-content-type-options", "nosniff");
  response.headers.set("referrer-policy", "no-referrer");
  response.headers.set("cross-origin-resource-policy", "same-origin");
  response.headers.set("strict-transport-security", "max-age=63072000; includeSubDomains");
  response.headers.set("content-security-policy", "default-src 'none'; frame-ancestors 'none'; sandbox");

  const ms = Date.now() - started;
  try {
    writePoint(env, response, repo, auth.org, ms);
  } catch {
    logLine("usage_write_failed", { rid });
  }
  logLine("request", {
    rid,
    method: ["GET", "HEAD"].includes(request.method) ? request.method : "unsupported",
    path: logPath(url.pathname),
    repo: repo || undefined,
    status: response.status,
    oid: auth.org?.oid,
    ms,
  });
  return response;
}

// Raw paths, tag names and binding exception messages can contain credentials.
function logPath(path) {
  if (["/", "/healthz", "/_/health", "/v2", "/v2/", "/v2/token"].includes(path)) return path;
  const match = V2_OBJ_RE.exec(path);
  return match && REPOS.has(match[1]) ? `/v2/${match[1]}/${match[2]}/:ref` : "other";
}

/**
 * Route one request.
 *
 * @param {Request} request
 * @param {object} env
 * @param {{rid: string, url: URL, auth: AuthState}} ctx
 * @returns {Promise<{response: Response, repo?: string}>}
 */
async function route(request, env, ctx) {
  const { url } = ctx;
  if (url.pathname === "/healthz" || url.pathname === "/_/health") {
    return { response: new Response("ok\n", { headers: { "cache-control": "no-store" } }) };
  }
  if (url.pathname === "/") {
    return { response: docs(url.origin) };
  }
  if (url.pathname === "/v2/token") {
    return { response: serveToken(request, ctx) };
  }
  if (url.pathname === "/v2" || url.pathname === "/v2/") {
    return { response: serveVersionCheck(request, ctx) };
  }
  if (!url.pathname.startsWith("/v2/")) {
    return {
      response: new Response("not found\n", { status: 404, headers: { "cache-control": "no-store" } }),
    };
  }

  const match = V2_OBJ_RE.exec(url.pathname);
  if (!match) {
    return { response: ociError(404, "UNSUPPORTED", "Unsupported registry route.") };
  }
  const [, repoName, kind, rawRef] = match;
  const spec = REPOS.get(repoName);
  if (!spec) {
    return { response: ociError(404, "NAME_UNKNOWN", "Unknown repository.") };
  }

  if (spec.private) {
    const refused = requireZeroDay(ctx, repoName);
    if (refused) return { repo: repoName, response: refused };
  }

  let ref;
  try {
    ref = decodeURIComponent(rawRef);
  } catch {
    return {
      repo: repoName,
      response: ociError(400, kind === "blobs" ? "DIGEST_INVALID" : "NAME_INVALID", "Malformed reference."),
    };
  }

  const bucket = env?.[spec.bucket];
  if (!bucket) {
    logLine("unconfigured", { rid: ctx.rid, repo: repoName, bucket: spec.bucket });
    return {
      repo: repoName,
      response: ociError(503, "UNAVAILABLE", "This deployment has no bucket configured for that repository."),
    };
  }

  if (kind === "manifests") {
    return { repo: repoName, response: await serveManifest(request, bucket, spec, repoName, ref, ctx) };
  }
  return { repo: repoName, response: await serveBlob(request, bucket, spec, repoName, ref, ctx) };
}

/**
 * `GET / HEAD /v2/` — OCI version check and login auth challenge.
 *
 * Returns `401` with a Bearer realm challenge when unauthenticated so
 * `docker login` validates credentials against `/v2/token` before saving them.
 * Accepts both a verified zero-day key and the `anonymous` token issued by
 * `/v2/token` for public pulls.
 *
 * @param {Request} request
 * @param {{url: URL, auth: AuthState}} ctx
 * @returns {Response}
 */
function serveVersionCheck(request, ctx) {
  if (ctx.auth.anonymous || hasZeroDay(ctx.auth.org)) {
    return new Response(request.method === "HEAD" ? null : "{}\n", {
      status: 200,
      headers: {
        "content-type": "application/json",
        "docker-distribution-api-version": "registry/2.0",
        "cache-control": "no-store",
      },
    });
  }
  return bearerChallenge(ctx.url, "", ctx.auth.org ? "The zero-day image feed requires a Zero-Day subscription." : "Authentication required.");
}

/**
 * `GET / HEAD /v2/token` — stateless Docker/OCI Bearer token exchange.
 *
 * Clients send `Authorization: Basic base64(user:i13_…)` (from `docker login`
 * or Kubernetes `imagePullSecrets`). A valid zero-day key is echoed back as
 * the opaque Bearer token so `/v2/*` validates every pull directly against
 * `TOKENS_KV` with the same cache TTL as `iso13/rules`.
 *
 * For unauthenticated callers asking only for a public repository (e.g.
 * `scope=repository:scan:pull`), issues the `"anonymous"` sentinel token so
 * clients that always negotiate `/v2/` before pulling public images succeed.
 *
 * @param {Request} request
 * @param {{rid: string, url: URL, auth: AuthState}} ctx
 * @returns {Response}
 */
function serveToken(request, ctx) {
  const services = ctx.url.searchParams.getAll("service");
  if (services.length > 1 || (services.length === 1 && services[0] !== ctx.url.host)) {
    return ociError(400, "DENIED", "Invalid token service.");
  }
  // Clients may repeat scope or combine entries with spaces. Check every entry.
  const scopes = ctx.url.searchParams.getAll("scope").flatMap((value) => value.split(/ +/)).filter(Boolean);
  let asksPrivate = false;
  for (const scope of scopes) {
    const [type, name, action, extra] = scope.split(":");
    const repo = REPOS.get(name);
    if (type !== "repository" || !repo || action !== "pull" || extra !== undefined) {
      return ociError(401, "DENIED", "Unsupported registry scope.");
    }
    if (repo.private) asksPrivate = true;
  }

  if (ctx.auth.present) {
    if (!ctx.auth.org) {
      logLine("token_denied", { rid: ctx.rid, reason: "unknown" });
      return ociError(401, "UNAUTHORIZED", "Invalid Atomdrift token.");
    }
    if (!hasZeroDay(ctx.auth.org)) {
      logLine("token_denied", { rid: ctx.rid, reason: "tier", tier: ctx.auth.org.tier, oid: ctx.auth.org.oid });
      // When a Community/Supporter key is explicitly pulling the public repo,
      // allow anonymous pull instead of blocking them; refuse login or scanz.
      if (scopes.length > 0 && !asksPrivate) {
        return tokenResponse(request, ANONYMOUS_TOKEN);
      }
      return ociError(
        401,
        "DENIED",
        `The zero-day image feed is not included in the ${ctx.auth.org.tier} plan.`,
      );
    }
    return tokenResponse(request, ctx.auth.token);
  }

  // No credentials supplied: refuse private scopes, allow public/ping scopes.
  if (asksPrivate) {
    return ociError(401, "UNAUTHORIZED", "The zero-day image feed requires an Atomdrift Zero-Day token.");
  }
  return tokenResponse(request, ANONYMOUS_TOKEN);
}

/**
 * Format a standard OCI/Docker token-endpoint JSON response.
 *
 * @param {Request} request
 * @param {string} token
 * @returns {Response}
 */
function tokenResponse(request, token) {
  const body = JSON.stringify({
    token,
    access_token: token,
    expires_in: TOKEN_LIFETIME_S,
    issued_at: new Date().toISOString(),
  });
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}

/**
 * `GET / HEAD /v2/<repo>/manifests/<tag-or-digest>`.
 *
 * Tag pointers live at `oci/tags/<repo>/<tag>` containing `sha256:<64 hex>\n`.
 * Manifest JSON bytes live content-addressed at `oci/blobs/sha256/<hex>`.
 *
 * @param {Request} request
 * @param {object} bucket R2 bucket binding.
 * @param {{private: boolean}} spec
 * @param {string} repoName
 * @param {string} ref Tag or `sha256:<hex>`.
 * @param {{rid: string, auth: AuthState}} ctx
 * @returns {Promise<Response>}
 */
async function serveManifest(request, bucket, spec, repoName, ref, ctx) {
  let hex;
  let isTag = false;
  const digestMatch = DIGEST_RE.exec(ref);
  if (digestMatch) {
    hex = digestMatch[1];
  } else if (TAG_RE.test(ref)) {
    isTag = true;
    const tagObj = await bucket.get(`oci/tags/${repoName}/${ref}`);
    if (!tagObj) {
      return ociError(404, "MANIFEST_UNKNOWN", "Tag was not found.");
    }
    let ptrMatch;
    if (Number.isSafeInteger(tagObj.size) && tagObj.size >= 71 && tagObj.size <= MAX_TAG_BYTES) {
      ptrMatch = DIGEST_RE.exec((await tagObj.text()).replace(/\r?\n$/, ""));
    } else {
      await tagObj.body?.cancel?.();
    }
    if (!ptrMatch) {
      logLine("tag_corrupt", { rid: ctx.rid, repo: repoName });
      return ociError(500, "UNKNOWN", "Tag pointer is malformed.");
    }
    hex = ptrMatch[1];
  } else {
    return ociError(400, "TAG_INVALID", "Invalid manifest reference.");
  }

  const digest = `sha256:${hex}`;
  const etag = `"${digest}"`;
  const blobKey = `oci/blobs/sha256/${hex}`;
  const head = await bucket.head(blobKey);
  if (!head) {
    return ociError(404, "MANIFEST_UNKNOWN", `Manifest ${digest} was not found.`);
  }
  if (!Number.isSafeInteger(head.size) || head.size <= 0 || head.size > MAX_MANIFEST_BYTES) {
    return ociError(404, "MANIFEST_UNKNOWN", `Object ${digest} is not a manifest.`);
  }

  const object = await bucket.get(blobKey);
  if (!object) {
    return ociError(404, "MANIFEST_UNKNOWN", `Manifest ${digest} was not found.`);
  }
  // HEAD and GET are separate reads. Never buffer a replacement object.
  if (object.size !== head.size || object.version !== head.version) {
    await object.body?.cancel?.();
    return ociError(404, "MANIFEST_UNKNOWN", "Manifest changed during read.");
  }
  const bytes = new Uint8Array(await object.arrayBuffer());
  if (bytes.byteLength !== object.size || (await sha256Hex(bytes)) !== hex) {
    logLine("manifest_corrupt", { rid: ctx.rid, repo: repoName, digest });
    return ociError(500, "UNKNOWN", "Manifest digest mismatch.");
  }
  const mediaType = detectManifestMediaType(bytes);
  if (!mediaType) {
    return ociError(404, "MANIFEST_UNKNOWN", `Object ${digest} is not a valid OCI manifest.`);
  }

  const headers = new Headers({
    "docker-distribution-api-version": "registry/2.0",
    "docker-content-digest": digest,
    etag,
    "content-type": mediaType,
    "content-length": String(bytes.byteLength),
    "cache-control": cacheControl(spec.private, !isTag),
  });
  if (spec.private) headers.set("vary", "Authorization");

  if (etagMatches(request.headers.get("if-none-match"), etag)) {
    headers.delete("content-length");
    return new Response(null, { status: 304, headers });
  }
  return new Response(request.method === "HEAD" ? null : bytes, { status: 200, headers });
}

/**
 * `GET / HEAD /v2/<repo>/blobs/sha256:<hex>`.
 *
 * Streams directly from the R2 binding with zero buffering in Worker memory,
 * supporting HTTP `Range` (`206 Partial Content` / `416`) and `If-None-Match`
 * (`304 Not Modified`).
 *
 * @param {Request} request
 * @param {object} bucket R2 bucket binding.
 * @param {{private: boolean}} spec
 * @param {string} repoName
 * @param {string} ref `sha256:<hex>`
 * @param {{rid: string, auth: AuthState}} ctx
 * @returns {Promise<Response>}
 */
async function serveBlob(request, bucket, spec, repoName, ref, ctx) {
  const digestMatch = DIGEST_RE.exec(ref);
  if (!digestMatch) {
    return ociError(400, "DIGEST_INVALID", "Invalid blob digest.");
  }
  const hex = digestMatch[1];
  const digest = `sha256:${hex}`;
  const etag = `"${digest}"`;
  const key = `oci/blobs/sha256/${hex}`;

  const baseHeaders = () => {
    const h = new Headers({
      "docker-distribution-api-version": "registry/2.0",
      "docker-content-digest": digest,
      etag,
      "content-type": "application/octet-stream",
      "accept-ranges": "bytes",
      "cache-control": cacheControl(spec.private, true),
    });
    if (spec.private) h.set("vary", "Authorization");
    return h;
  };

  if (request.method === "HEAD") {
    const head = await bucket.head(key);
    if (!head) return ociError(404, "BLOB_UNKNOWN", `Blob ${digest} was not found.`);
    const headers = baseHeaders();
    if (etagMatches(request.headers.get("if-none-match"), etag)) {
      return new Response(null, { status: 304, headers });
    }
    headers.set("content-length", String(head.size));
    return new Response(null, { status: 200, headers });
  }

  if (etagMatches(request.headers.get("if-none-match"), etag)) {
    const head = await bucket.head(key);
    if (!head) return ociError(404, "BLOB_UNKNOWN", `Blob ${digest} was not found.`);
    return new Response(null, { status: 304, headers: baseHeaders() });
  }

  const rangeHeader = request.headers.get("range");
  const ifRange = request.headers.get("if-range");
  if (rangeHeader && (ifRange === null || ifRange === etag)) {
    const parsed = parseRange(rangeHeader);
    if (parsed) {
      const head = await bucket.head(key);
      if (!head) return ociError(404, "BLOB_UNKNOWN", `Blob ${digest} was not found.`);
      const resolved = resolveRange(parsed, head.size);
      if (!resolved) {
        const headers = baseHeaders();
        headers.set("cache-control", "no-store");
        headers.set("content-range", `bytes */${head.size}`);
        return new Response(null, { status: 416, headers });
      }
      const { start, end } = resolved;
      const length = end - start + 1;
      const object = await bucket.get(key, { range: { offset: start, length } });
      if (!object) return ociError(404, "BLOB_UNKNOWN", `Blob ${digest} was not found.`);
      if (
        object.size !== head.size || object.version !== head.version ||
        (object.range && (object.range.offset !== start || object.range.length !== length))
      ) {
        await object.body?.cancel?.();
        return ociError(500, "UNKNOWN", "Inconsistent blob range.");
      }
      const headers = baseHeaders();
      headers.set("content-range", `bytes ${start}-${end}/${head.size}`);
      headers.set("content-length", String(length));
      logLine("blob", { rid: ctx.rid, repo: repoName, digest, bytes: length, partial: true, oid: ctx.auth.org?.oid });
      return new Response(object.body, { status: 206, headers });
    }
  }

  const object = await bucket.get(key);
  if (!object) return ociError(404, "BLOB_UNKNOWN", `Blob ${digest} was not found.`);
  const headers = baseHeaders();
  headers.set("content-length", String(object.size));
  logLine("blob", { rid: ctx.rid, repo: repoName, digest, bytes: object.size, oid: ctx.auth.org?.oid });
  return new Response(object.body, { status: 200, headers });
}

/**
 * Check zero-day entitlement for a private repository request.
 *
 * @param {{rid: string, url: URL, auth: AuthState}} ctx
 * @param {string} repoName
 * @returns {Response|null} Error response if denied, or null if permitted.
 */
function requireZeroDay(ctx, repoName) {
  if (hasZeroDay(ctx.auth.org)) return null;
  if (ctx.auth.org) {
    logLine("repo_denied", { rid: ctx.rid, repo: repoName, tier: ctx.auth.org.tier, oid: ctx.auth.org.oid });
    return ociError(
      403,
      "DENIED",
      `The ${repoName} zero-day image feed is not included in the ${ctx.auth.org.tier} plan.`,
    );
  }
  return bearerChallenge(ctx.url, `repository:${repoName}:pull`, "Authentication required.");
}

/**
 * Parse `Authorization` (`Bearer` or `Basic`) and resolve any `i13_…` key
 * against `TOKENS_KV`.
 *
 * @typedef {object} AuthState
 * @property {boolean} present Whether an Authorization header (other than anonymous Bearer) was sent.
 * @property {boolean} anonymous Whether `Authorization: Bearer anonymous` was sent.
 * @property {string} token The raw `i13_…` token when well-formed.
 * @property {{oid: string, tier: string, tid: string}|null} org Resolved Dash org and tier.
 *
 * @param {Request} request
 * @param {object} env
 * @param {string} rid
 * @returns {Promise<AuthState>}
 */
async function authenticate(request, env, rid) {
  const raw = request.headers.get("authorization");
  if (raw === null) return { present: false, anonymous: false, token: "", org: null };
  const denied = { present: true, anonymous: false, token: "", org: null };
  if (raw.length > 4096) return denied;

  let candidate = "";
  const bearer = /^Bearer +([a-z0-9_]+)$/i.exec(raw);
  if (bearer) {
    if (bearer[1] === ANONYMOUS_TOKEN) {
      return { present: false, anonymous: true, token: "", org: null };
    }
    candidate = bearer[1];
  } else {
    const basic = /^Basic +([a-z0-9+/]+={0,2})$/i.exec(raw);
    if (!basic) return denied;
    candidate = extractBasicToken(basic[1]);
  }

  if (!TOKEN_RE.test(candidate) || !env?.TOKENS_KV) return denied;
  try {
    const stored = await env.TOKENS_KV.get(`tok:${candidate}`, { cacheTtl: TOKEN_CACHE_TTL_S });
    const row = stored && stored.length <= 1024 ? JSON.parse(stored) : null;
    // Dash uses the first 64 bits of SHA-256(token) for usage reporting.
    const tid = (await sha256Hex(new TextEncoder().encode(candidate))).slice(0, 16);
    if (
      typeof row?.oid === "string" && OID_RE.test(row.oid) &&
      typeof row.tier === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(row.tier)
    ) {
      return {
        present: true,
        anonymous: false,
        token: candidate,
        org: { oid: row.oid, tier: row.tier, tid },
      };
    }
    logLine("token_unknown", { rid, tid });
  } catch {
    // Fail closed on KV errors: private images are never served when the token
    // namespace cannot be read. Public `scan` pulls never consult `auth.org`.
    logLine("token_lookup_failed", { rid });
  }
  return denied;
}

/**
 * Extract an `i13_…` token from Base64-encoded `user:pass` Basic credentials.
 * Accepts the token in either the password (`-u atomdrift -p $SCAN_TOKEN`) or
 * the username (`-u $SCAN_TOKEN -p ""`).
 *
 * @param {string} encoded
 * @returns {string}
 */
function extractBasicToken(encoded) {
  let decoded;
  try {
    decoded = atob(encoded);
  } catch {
    return "";
  }
  if (/\p{Cc}/u.test(decoded)) return "";
  const colon = decoded.indexOf(":");
  if (colon === -1) return decoded.trim();
  const user = decoded.slice(0, colon).trim();
  const pass = decoded.slice(colon + 1).trim();
  if (TOKEN_RE.test(pass)) return pass;
  if (TOKEN_RE.test(user)) return user;
  return pass || user;
}

/**
 * @param {{tier?: string}|null} org
 * @returns {boolean}
 */
function hasZeroDay(org) {
  return Boolean(org && ZERO_DAY_TIERS.has(org.tier));
}

/**
 * Determine the OCI/Docker `Content-Type` from a manifest JSON buffer.
 * Returns null if the buffer is not a valid v2 manifest or index JSON.
 *
 * @param {Uint8Array} bytes
 * @returns {string|null}
 */
function detectManifestMediaType(bytes) {
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (parsed?.schemaVersion !== 2) return null;
  const index = Array.isArray(parsed.manifests);
  const image = parsed.config !== null && typeof parsed.config === "object" &&
    !Array.isArray(parsed.config) && Array.isArray(parsed.layers);
  if (index === image) return null;
  const type = parsed.mediaType;
  if (type === undefined) return index ? OCI_INDEX_TYPE : OCI_MANIFEST_TYPE;
  if (typeof type !== "string" || !/^application\/vnd\.[a-z0-9.+-]{1,127}$/i.test(type)) return null;
  // Preserve vendor extensions, but known types must agree with the document.
  const normalized = type.toLowerCase();
  if (normalized === OCI_INDEX_TYPE || normalized === "application/vnd.docker.distribution.manifest.list.v2+json") {
    return index ? type : null;
  }
  if (normalized === OCI_MANIFEST_TYPE || normalized === "application/vnd.docker.distribution.manifest.v2+json") {
    return image ? type : null;
  }
  return type;
}

/**
 * Parse a single HTTP `Range: bytes=…` specifier. Multi-range or non-byte
 * headers return null (caller serves the full representation per RFC 9110).
 *
 * @param {string} header
 * @returns {{start?: number, end?: number, suffix?: number}|null}
 */
function parseRange(header) {
  const trimmed = String(header || "").trim();
  const match = /^bytes=([^,]+)$/i.exec(trimmed);
  if (!match) return null;
  const spec = match[1].trim();
  const suffix = /^-(\d+)$/.exec(spec);
  // Values larger than any supported object still have well-defined bounds.
  const position = (digits) => Math.min(Number(digits), Number.MAX_SAFE_INTEGER);
  if (suffix) return { suffix: position(suffix[1]) };
  const range = /^(\d+)-(\d*)$/.exec(spec);
  if (!range) return null;
  const start = position(range[1]);
  const end = range[2] === "" ? undefined : position(range[2]);
  if (end !== undefined && end < start) return null;
  return { start, end };
}

/**
 * Resolve a parsed byte range against a known object length.
 *
 * @param {{start?: number, end?: number, suffix?: number}} parsed
 * @param {number} size
 * @returns {{start: number, end: number}|null} Null when unsatisfiable (416).
 */
function resolveRange(parsed, size) {
  if (size <= 0) return null;
  if (parsed.suffix !== undefined) {
    if (parsed.suffix <= 0) return null;
    const len = Math.min(parsed.suffix, size);
    return { start: size - len, end: size - 1 };
  }
  const start = parsed.start;
  if (start >= size) return null;
  const end = parsed.end === undefined ? size - 1 : Math.min(parsed.end, size - 1);
  return end >= start ? { start, end } : null;
}

/**
 * Whether an `If-None-Match` header matches the given strong ETag.
 *
 * @param {string|null} header
 * @param {string} etag
 * @returns {boolean}
 */
function etagMatches(header, etag) {
  if (!header) return false;
  return header
    .split(",")
    .map((part) => part.trim())
    .some((tag) => tag === "*" || tag === etag || tag === `W/${etag}`);
}

/**
 * @param {boolean} isPrivate
 * @param {boolean} immutable
 * @returns {string}
 */
function cacheControl(isPrivate, immutable) {
  const scope = isPrivate ? "private" : "public";
  return immutable ? `${scope}, max-age=31536000, immutable` : `${scope}, max-age=60`;
}

/**
 * Standard OCI `401` with `WWW-Authenticate: Bearer realm=…`.
 *
 * @param {URL} url
 * @param {string} scope Optional OCI scope string.
 * @param {string} message
 * @returns {Response}
 */
function bearerChallenge(url, scope, message) {
  const parts = [`realm="${url.origin}/v2/token"`, `service="${url.host}"`];
  if (scope) parts.push(`scope="${scope}"`);
  const res = ociError(401, "UNAUTHORIZED", message);
  res.headers.set("www-authenticate", `Bearer ${parts.join(",")}`);
  return res;
}

/**
 * Standard `405` for write methods against this read-only registry.
 *
 * @returns {Response}
 */
function methodNotAllowed() {
  const res = ociError(405, "UNSUPPORTED", "This registry is read-only.");
  res.headers.set("allow", "GET, HEAD");
  return res;
}

/**
 * Standard OCI Distribution Spec JSON error response.
 *
 * @param {number} status
 * @param {string} code
 * @param {string} message
 * @returns {Response}
 */
function ociError(status, code, message) {
  return new Response(JSON.stringify({ errors: [{ code, message }] }), {
    status,
    headers: {
      "content-type": "application/json",
      "docker-distribution-api-version": "registry/2.0",
      "cache-control": "no-store",
    },
  });
}

/**
 * One datapoint per request into `beamline_requests`, matching beamline and
 * iso13/rules's blob layout so Dash reads all three Workers in one query.
 *
 * @param {object} env
 * @param {Response} response
 * @param {string} repo
 * @param {{oid: string, tid: string}|null} org
 * @param {number} ms
 * @returns {void}
 */
function writePoint(env, response, repo, org, ms) {
  const dataset = env?.OCI_AE;
  if (typeof dataset?.writeDataPoint !== "function") return;
  const oid = org?.oid ? String(org.oid) : "";
  dataset.writeDataPoint({
    blobs: ["oci", repo, "", "", "", String(response.status), ...(oid ? [org.tid] : [])],
    doubles: [-1, ms],
    ...(oid ? { indexes: [oid] } : {}),
  });
}

/**
 * Plain-text landing page at `/`.
 *
 * @param {string} origin
 * @returns {Response}
 */
function docs(origin) {
  const host = new URL(origin).host;
  const body = [
    "Atomdrift OCI container registry",
    "",
    `  ${host}/scan:latest     open-source feed (daily, anonymous)`,
    `  ${host}/scanz:latest    zero-day feed (15-minute updates, Zero-Day plan)`,
    "",
    "Open-source image (no login required):",
    "",
    `  docker pull ${host}/scan:latest`,
    "",
    "Zero-day image (authenticate with your Atomdrift token):",
    "",
    `  echo "$SCAN_TOKEN" | docker login ${host} -u atomdrift --password-stdin`,
    `  docker pull ${host}/scanz:latest`,
    "",
    "Keys live at https://console.atomdrift.com",
    "",
  ].join("\n");
  return new Response(body, {
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=300" },
  });
}

const STRUCTURED_LOGS = typeof navigator !== "undefined" && /Cloudflare/i.test(navigator.userAgent || "");

/**
 * Emit one structured log line.
 *
 * @param {string} event
 * @param {Object<string, unknown>} [fields]
 * @returns {void}
 */
function logLine(event, fields) {
  if (logLine.mute) return;
  try {
    const row = { event };
    for (const [name, value] of Object.entries(fields || {})) {
      if (value !== undefined) row[name] = value;
    }
    console.log(STRUCTURED_LOGS ? row : JSON.stringify(row));
  } catch {
    // Logging must never fail a request.
  }
}

/** Internals for unit tests. Not part of this module's public contract. */
export const _test = {
  parseRange,
  resolveRange,
  extractBasicToken,
  detectManifestMediaType,
  muteLogs(on) {
    logLine.mute = on;
  },
};
