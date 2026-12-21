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

/**
 * @typedef {object} ObjectMetadata
 * @property {number} size Full object size in bytes.
 * @property {string} [version] Version returned by storage for this object.
 */

/**
 * @typedef {object} ByteRange
 * @property {number} offset Position of the first byte, starting at zero.
 * @property {number} length Number of bytes to read.
 */

/**
 * @typedef {ObjectMetadata & {
 *   body: ReadableStream<Uint8Array>,
 *   range?: ByteRange,
 *   text: () => Promise<string>,
 *   arrayBuffer: () => Promise<ArrayBuffer>,
 * }} StoredObject
 */

/**
 * @typedef {object} Bucket
 * @property {(key: string) => Promise<ObjectMetadata|null>} head Read object metadata.
 * @property {(key: string, options?: {range: ByteRange}) => Promise<StoredObject|null>} get
 *   Read all or part of an object.
 */

/**
 * @typedef {object} UsagePoint
 * @property {string[]} blobs Registry, repository, status and optional key fingerprint.
 * @property {number[]} doubles Numeric metrics in the shared dataset order.
 * @property {string[]} [indexes] Organization ID when authenticated.
 */

/**
 * @typedef {object} RegistryBindings
 * @property {Bucket|null} [OCI_PUBLIC] Public OCI bucket.
 * @property {Bucket|null} [OCI_FRESH] Private OCI bucket.
 * @property {{get: (key: string, options: {cacheTtl: number}) => Promise<string|null>}|null}
 *   [TOKENS_KV] Dash credential namespace.
 * @property {{writeDataPoint: (point: UsagePoint) => void}} [OCI_AE] Usage analytics.
 */

/** @typedef {{bucket: 'OCI_PUBLIC'|'OCI_FRESH', private: boolean}} Repository */
/** @typedef {{oid: string, tier: string, tid: string}} Organization */

/**
 * @typedef {object} AuthState
 * @property {boolean} present Whether a non-anonymous Authorization header was sent.
 * @property {boolean} anonymous Whether the anonymous Bearer sentinel was sent.
 * @property {string} token The verified Dash credential, or an empty string.
 * @property {Organization|null} org The resolved organization, if authenticated.
 */

/**
 * @typedef {object} RequestContext
 * @property {string} requestId Request identifier for logging.
 * @property {URL} url Validated registry URL.
 * @property {AuthState} auth Authentication result.
 */

/**
 * @typedef {RequestContext & {
 *   objectRoute: RegExpExecArray|null,
 *   repository?: Repository,
 * }} RouteContext
 */

const registryOrigin = 'https://oci.atomdrift.org';
/** Dash mints short nuclide names and 26-character organization IDs. */
const tokenPattern = /^i13_[a-z]{1,24}[0-9]{0,4}_[0-9a-z]{26}$/;
const organizationIdPattern = /^[0-9a-z]{26}$/;
/** KV is eventually consistent, even after the requested cache lifetime. */
const tokenCacheTtlSeconds = 60;
/** OCI Distribution Spec tag grammar. */
const tagPattern = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
/** Content-addressed digest grammar (SHA-256 only). */
const digestPattern = /^sha256:([0-9a-f]{64})$/;
/** OCI v2 manifest/blob route under `/v2/`. */
const objectRoutePattern = /^\/v2\/([a-z0-9._-]+)\/(manifests|blobs)\/([^/]+)$/;
/** Upper bound on a manifest JSON read into memory (guards against layer digests). */
const maxManifestBytes = 4 * 1024 * 1024;
const maxTagBytes = 73; // sha256:<hex> with an optional LF or CRLF
/** Client refresh interval. The underlying Dash key remains valid until revoked. */
const tokenRefreshSeconds = 300;
/** Sentinel bearer token issued for anonymous pulls of public repositories. */
const anonymousToken = 'anonymous';

/**
 * The repositories this registry serves, and nothing else in either bucket.
 * `private: true` requires a recognised subscription key whose tier opens the
 * zero-day feed; `private: false` is open to everyone.
 *
 * @type {Map<string, Repository>}
 */
const repositories = new Map([
  ['scan', { bucket: 'OCI_PUBLIC', private: false }],
  ['scanz', { bucket: 'OCI_FRESH', private: true }],
]);

/**
 * Tiers that open the zero-day image feed — identical to iso13/rules's
 * zero-day entitlement list so one token opens both rules and containers.
 */
const zeroDayTiers = new Set(['business', 'enhanced', 'poc', 'oem', 'internal']);

/**
 * Default OCI media types when a manifest omits its `mediaType` field.
 */
const ociIndexType = 'application/vnd.oci.image.index.v1+json';
const ociManifestType = 'application/vnd.oci.image.manifest.v1+json';

/**
 * @param {Uint8Array<ArrayBuffer>} bytes Bytes to hash.
 * @returns {Promise<string>} Lowercase hexadecimal SHA-256 digest.
 */
async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * Handle one HTTP request and record telemetry.
 *
 * @param {Request} request Incoming HTTP request.
 * @param {RegistryBindings} bindings Storage, authentication and analytics bindings.
 * @param {string} [origin] Trusted origin, overridden only by the loopback adapter.
 * @returns {Promise<Response>}
 */
export async function handle(request, bindings, origin = registryOrigin) {
  const ray = request.headers.get('cf-ray');
  const requestId = ray && /^[a-f0-9]{16,32}(?:-[A-Z]{3})?$/.test(ray) ? ray : crypto.randomUUID();
  const started = Date.now();
  const url = new URL(request.url);
  const objectRoute = objectRoutePattern.exec(url.pathname);
  const repository = objectRoute ? repositories.get(objectRoute[1]) : undefined;
  const methodAllowed = request.method === 'GET' || request.method === 'HEAD';

  let response;
  /** @type {AuthState} */
  let auth = { present: false, anonymous: false, token: '', org: null };
  let repositoryName = '';
  try {
    // Both the login instructions and Bearer realm must point to this registry.
    if (url.origin !== origin) {
      response = ociError(421, 'DENIED', 'Wrong registry origin.');
    } else if (!methodAllowed) {
      response = ociError(405, 'UNSUPPORTED', 'This registry is read-only.');
      response.headers.set('allow', 'GET, HEAD');
    } else {
      auth = await authenticate(request, bindings, requestId);
      response = await route(request, bindings, {
        requestId, url, auth, objectRoute, repository,
      });
      if (objectRoute && repository) repositoryName = objectRoute[1];
    }
  } catch {
    logLine('error', { rid: requestId });
    response = url.pathname.startsWith('/v2')
      ? ociError(500, 'UNKNOWN', 'The registry failed to answer. Try again.')
      : new Response('internal error\n', { status: 500, headers: { 'cache-control': 'no-store' } });
  }

  response.headers.set('x-content-type-options', 'nosniff');
  response.headers.set('referrer-policy', 'no-referrer');
  response.headers.set('cross-origin-resource-policy', 'same-origin');
  response.headers.set('strict-transport-security', 'max-age=63072000; includeSubDomains');
  response.headers.set('content-security-policy', 'default-src \'none\'; frame-ancestors \'none\'; sandbox');

  const durationMs = Date.now() - started;
  const oid = auth.org?.oid;
  try {
    const dataset = bindings?.OCI_AE;
    if (typeof dataset?.writeDataPoint === 'function') {
      // Match the shared beamline_requests dataset layout used by Dash.
      dataset.writeDataPoint({
        blobs: [
          'oci', repositoryName, '', '', '', String(response.status),
          ...(auth.org ? [auth.org.tid] : []),
        ],
        doubles: [-1, durationMs],
        ...(oid ? { indexes: [oid] } : {}),
      });
    }
  } catch {
    logLine('usage_write_failed', { rid: requestId });
  }

  // Raw request paths can contain credentials. Log only known routes.
  let loggedPath = 'other';
  if (objectRoute && repository) {
    loggedPath = `/v2/${objectRoute[1]}/${objectRoute[2]}/:ref`;
  } else if (['/', '/healthz', '/_/health', '/v2', '/v2/', '/v2/token'].includes(url.pathname)) {
    loggedPath = url.pathname;
  }
  logLine('request', {
    rid: requestId,
    method: methodAllowed ? request.method : 'unsupported',
    path: loggedPath,
    repo: repositoryName || undefined,
    status: response.status,
    oid,
    ms: durationMs,
  });
  return response;
}

/**
 * Route one request.
 *
 * @param {Request} request Incoming HTTP request.
 * @param {RegistryBindings} bindings Registry service bindings.
 * @param {RouteContext} context Parsed route and authentication result.
 * @returns {Promise<Response>} Response for the selected route.
 */
async function route(request, bindings, context) {
  const { url, objectRoute, repository } = context;
  switch (url.pathname) {
    case '/healthz':
    case '/_/health':
      return new Response('ok\n', { headers: { 'cache-control': 'no-store' } });
    case '/':
      return docs(url.host);
    case '/v2/token':
      return serveToken(request, context);
    case '/v2':
    case '/v2/':
      return serveVersionCheck(request, context);
    default:
      break;
  }

  if (!url.pathname.startsWith('/v2/')) {
    return new Response('not found\n', { status: 404, headers: { 'cache-control': 'no-store' } });
  }
  if (!objectRoute) {
    return ociError(404, 'UNSUPPORTED', 'Unsupported registry route.');
  }
  if (!repository) {
    return ociError(404, 'NAME_UNKNOWN', 'Unknown repository.');
  }

  const [, repositoryName, kind, rawRef] = objectRoute;
  if (repository.private) {
    const refused = requireZeroDay(context, repositoryName);
    if (refused) return refused;
  }

  let ref;
  try {
    ref = decodeURIComponent(rawRef);
  } catch {
    const errorCode = kind === 'blobs' ? 'DIGEST_INVALID' : 'NAME_INVALID';
    return ociError(400, errorCode, 'Malformed reference.');
  }

  const bucket = bindings?.[repository.bucket];
  if (!bucket) {
    logLine('unconfigured', {
      rid: context.requestId, repo: repositoryName, bucket: repository.bucket,
    });
    return ociError(503, 'UNAVAILABLE', 'This deployment has no bucket configured for that repository.');
  }

  if (kind === 'manifests') {
    return serveManifest(request, bucket, repository, repositoryName, ref, context);
  }
  return serveBlob(request, bucket, repository, repositoryName, ref, context);
}

/**
 * `GET / HEAD /v2/` — OCI version check and login auth challenge.
 *
 * Returns `401` with a Bearer realm challenge when unauthenticated so
 * `docker login` validates credentials against `/v2/token` before saving them.
 * Accepts both a verified zero-day key and the `anonymous` token issued by
 * `/v2/token` for public pulls.
 *
 * @param {Request} request Incoming registry request.
 * @param {RequestContext} context Registry URL and authentication result.
 * @returns {Response}
 */
function serveVersionCheck(request, context) {
  if (context.auth.anonymous || hasZeroDay(context.auth.org)) {
    return new Response(request.method === 'HEAD' ? null : '{}\n', {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'docker-distribution-api-version': 'registry/2.0',
        'cache-control': 'no-store',
      },
    });
  }
  const message = context.auth.org
    ? 'The zero-day image feed requires a Zero-Day subscription.'
    : 'Authentication required.';
  return bearerChallenge(context.url, '', message);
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
 * @param {Request} request Incoming registry request.
 * @param {RequestContext} context Registry URL, authentication and request identifier.
 * @returns {Response}
 */
function serveToken(request, context) {
  const { auth, requestId, url } = context;
  const services = url.searchParams.getAll('service');
  if (services.length > 1 || (services.length === 1 && services[0] !== url.host)) {
    return ociError(400, 'DENIED', 'Invalid token service.');
  }
  // Clients may repeat scope or combine entries with spaces. Check every entry.
  const scopes = url.searchParams.getAll('scope')
    .flatMap((value) => value.split(/ +/))
    .filter(Boolean);
  const requestedRepositories = scopes.map((scope) => {
    const [type, name, action, extra] = scope.split(':');
    if (type !== 'repository' || action !== 'pull' || extra !== undefined) return undefined;
    return repositories.get(name);
  });
  if (requestedRepositories.includes(undefined)) {
    return ociError(401, 'DENIED', 'Unsupported registry scope.');
  }
  const asksPrivate = requestedRepositories.some((repository) => repository?.private);

  if (!auth.present) {
    if (asksPrivate) {
      return ociError(401, 'UNAUTHORIZED', 'The zero-day image feed requires an Atomdrift Zero-Day token.');
    }
    return tokenResponse(request, anonymousToken);
  }

  const { org } = auth;
  if (!org) {
    logLine('token_denied', { rid: requestId, reason: 'unknown' });
    return ociError(401, 'UNAUTHORIZED', 'Invalid Atomdrift token.');
  }
  if (hasZeroDay(org)) return tokenResponse(request, auth.token);

  logLine('token_denied', { rid: requestId, reason: 'tier', tier: org.tier, oid: org.oid });
  // A lower-tier key can pull the public repository anonymously.
  if (scopes.length > 0 && !asksPrivate) return tokenResponse(request, anonymousToken);
  return ociError(401, 'DENIED', `The zero-day image feed is not included in the ${org.tier} plan.`);
}

/**
 * Format a standard OCI/Docker token-endpoint JSON response.
 *
 * @param {Request} request Incoming registry request.
 * @param {string} token Opaque credential to return to the client.
 * @returns {Response} Uncacheable OCI token response.
 */
function tokenResponse(request, token) {
  const body = JSON.stringify({
    token,
    access_token: token,
    expires_in: tokenRefreshSeconds,
    issued_at: new Date().toISOString(),
  });
  return new Response(request.method === 'HEAD' ? null : body, {
    status: 200,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
    },
  });
}

/**
 * `GET / HEAD /v2/<repo>/manifests/<tag-or-digest>`.
 *
 * Tag pointers live at `oci/tags/<repo>/<tag>` containing `sha256:<64 hex>\n`.
 * Manifest JSON bytes live content-addressed at `oci/blobs/sha256/<hex>`.
 *
 * @param {Request} request Incoming registry request.
 * @param {Bucket} bucket Storage binding for the selected repository.
 * @param {Repository} repository Cache visibility and bucket configuration.
 * @param {string} repositoryName Name used in storage keys, scope and telemetry.
 * @param {string} ref Tag or `sha256:<hex>`.
 * @param {RequestContext} context Authentication and request identifier for logging.
 * @returns {Promise<Response>}
 */
async function serveManifest(request, bucket, repository, repositoryName, ref, context) {
  let hex = digestPattern.exec(ref)?.[1];
  const isTag = hex === undefined;
  if (isTag) {
    if (!tagPattern.test(ref)) {
      return ociError(400, 'TAG_INVALID', 'Invalid manifest reference.');
    }
    const tagObj = await bucket.get(`oci/tags/${repositoryName}/${ref}`);
    if (!tagObj) {
      return ociError(404, 'MANIFEST_UNKNOWN', 'Tag was not found.');
    }
    let ptrMatch;
    if (Number.isSafeInteger(tagObj.size) && tagObj.size >= 71 && tagObj.size <= maxTagBytes) {
      ptrMatch = digestPattern.exec((await tagObj.text()).replace(/\r?\n$/, ''));
    } else {
      await tagObj.body?.cancel?.();
    }
    if (!ptrMatch) {
      logLine('tag_corrupt', { rid: context.requestId, repo: repositoryName });
      return ociError(500, 'UNKNOWN', 'Tag pointer is malformed.');
    }
    hex = ptrMatch[1];
  }

  const digest = `sha256:${hex}`;
  const etag = `"${digest}"`;
  const blobKey = `oci/blobs/sha256/${hex}`;
  const head = await bucket.head(blobKey);
  if (!head) {
    return ociError(404, 'MANIFEST_UNKNOWN', `Manifest ${digest} was not found.`);
  }
  if (!Number.isSafeInteger(head.size) || head.size <= 0 || head.size > maxManifestBytes) {
    return ociError(404, 'MANIFEST_UNKNOWN', `Object ${digest} is not a manifest.`);
  }

  const object = await bucket.get(blobKey);
  if (!object) {
    return ociError(404, 'MANIFEST_UNKNOWN', `Manifest ${digest} was not found.`);
  }
  // HEAD and GET are separate reads. Never buffer a replacement object.
  if (object.size !== head.size || object.version !== head.version) {
    await object.body?.cancel?.();
    return ociError(404, 'MANIFEST_UNKNOWN', 'Manifest changed during read.');
  }
  const bytes = new Uint8Array(await object.arrayBuffer());
  if (bytes.byteLength !== object.size || (await sha256Hex(bytes)) !== hex) {
    logLine('manifest_corrupt', { rid: context.requestId, repo: repositoryName, digest });
    return ociError(500, 'UNKNOWN', 'Manifest digest mismatch.');
  }
  const mediaType = detectManifestMediaType(bytes);
  if (!mediaType) {
    return ociError(404, 'MANIFEST_UNKNOWN', `Object ${digest} is not a valid OCI manifest.`);
  }

  const headers = new Headers({
    'docker-distribution-api-version': 'registry/2.0',
    'docker-content-digest': digest,
    etag,
    'content-type': mediaType,
    'content-length': String(bytes.byteLength),
    'cache-control': cacheControl(repository.private, !isTag),
  });
  if (repository.private) headers.set('vary', 'Authorization');

  if (etagMatches(request.headers.get('if-none-match'), etag)) {
    headers.delete('content-length');
    return new Response(null, { status: 304, headers });
  }
  return new Response(request.method === 'HEAD' ? null : bytes, { status: 200, headers });
}

/**
 * `GET / HEAD /v2/<repo>/blobs/sha256:<hex>`.
 *
 * Streams directly from the R2 binding with zero buffering in Worker memory,
 * supporting HTTP `Range` (`206 Partial Content` / `416`) and `If-None-Match`
 * (`304 Not Modified`).
 *
 * @param {Request} request Incoming registry request.
 * @param {Bucket} bucket Storage binding for the selected repository.
 * @param {Repository} repository Cache visibility and bucket configuration.
 * @param {string} repositoryName Name used in storage keys, scope and telemetry.
 * @param {string} ref `sha256:<hex>`
 * @param {RequestContext} context Authentication and request identifier for logging.
 * @returns {Promise<Response>}
 */
async function serveBlob(request, bucket, repository, repositoryName, ref, context) {
  const digestMatch = digestPattern.exec(ref);
  if (!digestMatch) {
    return ociError(400, 'DIGEST_INVALID', 'Invalid blob digest.');
  }
  const hex = digestMatch[1];
  const digest = `sha256:${hex}`;
  const etag = `"${digest}"`;
  const key = `oci/blobs/sha256/${hex}`;
  const missingMessage = `Blob ${digest} was not found.`;

  const headers = new Headers({
    'docker-distribution-api-version': 'registry/2.0',
    'docker-content-digest': digest,
    etag,
    'content-type': 'application/octet-stream',
    'accept-ranges': 'bytes',
    'cache-control': cacheControl(repository.private, true),
  });
  if (repository.private) headers.set('vary', 'Authorization');

  const notModified = etagMatches(request.headers.get('if-none-match'), etag);
  if (request.method === 'HEAD' || notModified) {
    const head = await bucket.head(key);
    if (!head) return ociError(404, 'BLOB_UNKNOWN', missingMessage);
    if (notModified) return new Response(null, { status: 304, headers });
    headers.set('content-length', String(head.size));
    return new Response(null, { status: 200, headers });
  }

  const rangeHeader = request.headers.get('range');
  const ifRange = request.headers.get('if-range');
  const range = ifRange === null || ifRange === etag ? parseRange(rangeHeader) : null;
  if (range) {
    const head = await bucket.head(key);
    if (!head) return ociError(404, 'BLOB_UNKNOWN', missingMessage);
    const resolved = resolveRange(range, head.size);
    if (!resolved) {
      headers.set('cache-control', 'no-store');
      headers.set('content-range', `bytes */${head.size}`);
      return new Response(null, { status: 416, headers });
    }
    const { start, end } = resolved;
    const length = end - start + 1;
    const object = await bucket.get(key, { range: { offset: start, length } });
    if (!object) return ociError(404, 'BLOB_UNKNOWN', missingMessage);
    if (
      object.size !== head.size || object.version !== head.version ||
      (object.range && (object.range.offset !== start || object.range.length !== length))
    ) {
      await object.body?.cancel?.();
      return ociError(500, 'UNKNOWN', 'Inconsistent blob range.');
    }
    headers.set('content-range', `bytes ${start}-${end}/${head.size}`);
    headers.set('content-length', String(length));
    logLine('blob', {
      rid: context.requestId,
      repo: repositoryName,
      digest,
      bytes: length,
      partial: true,
      oid: context.auth.org?.oid,
    });
    return new Response(object.body, { status: 206, headers });
  }

  const object = await bucket.get(key);
  if (!object) return ociError(404, 'BLOB_UNKNOWN', missingMessage);
  headers.set('content-length', String(object.size));
  logLine('blob', {
    rid: context.requestId,
    repo: repositoryName,
    digest,
    bytes: object.size,
    oid: context.auth.org?.oid,
  });
  return new Response(object.body, { status: 200, headers });
}

/**
 * Check zero-day entitlement for a private repository request.
 *
 * @param {RequestContext} context Registry URL, authentication and request identifier.
 * @param {string} repositoryName Name used in storage keys, scope and telemetry.
 * @returns {Response|null} Error response if denied, or null if permitted.
 */
function requireZeroDay(context, repositoryName) {
  const { org } = context.auth;
  if (hasZeroDay(org)) return null;
  if (org) {
    const { tier, oid } = org;
    logLine('repo_denied', {
      rid: context.requestId, repo: repositoryName, tier, oid,
    });
    return ociError(
      403,
      'DENIED',
      `The ${repositoryName} zero-day image feed is not included in the ${tier} plan.`,
    );
  }
  const scope = `repository:${repositoryName}:pull`;
  return bearerChallenge(context.url, scope, 'Authentication required.');
}

/**
 * Parse `Authorization` (`Bearer` or `Basic`) and resolve any `i13_…` key
 * against `TOKENS_KV`.
 *
 * @param {Request} request Incoming registry request.
 * @param {RegistryBindings} bindings Dash KV namespace binding.
 * @param {string} requestId Request identifier for logging.
 * @returns {Promise<AuthState>}
 */
async function authenticate(request, bindings, requestId) {
  const raw = request.headers.get('authorization');
  if (raw === null) return { present: false, anonymous: false, token: '', org: null };
  const denied = { present: true, anonymous: false, token: '', org: null };
  if (raw.length > 4096) return denied;

  const bearer = /^Bearer +([a-z0-9_]+)$/i.exec(raw);
  if (bearer?.[1] === anonymousToken) {
    return { present: false, anonymous: true, token: '', org: null };
  }
  const basic = bearer ? null : /^Basic +([a-z0-9+/]+={0,2})$/i.exec(raw);
  const candidate = bearer?.[1] ?? (basic ? extractBasicToken(basic[1]) : '');
  if (!tokenPattern.test(candidate) || !bindings?.TOKENS_KV) return denied;
  try {
    const stored = await bindings.TOKENS_KV.get(`tok:${candidate}`, {
      cacheTtl: tokenCacheTtlSeconds,
    });
    const row = stored && stored.length <= 1024 ? JSON.parse(stored) : null;
    // Dash uses the first 64 bits of SHA-256(token) for usage reporting.
    const tid = (await sha256Hex(new TextEncoder().encode(candidate))).slice(0, 16);
    if (
      typeof row?.oid === 'string' && organizationIdPattern.test(row.oid) &&
      typeof row.tier === 'string' && /^[a-z][a-z0-9_-]{0,31}$/.test(row.tier)
    ) {
      return {
        present: true,
        anonymous: false,
        token: candidate,
        org: { oid: row.oid, tier: row.tier, tid },
      };
    }
    logLine('token_unknown', { rid: requestId, tid });
  } catch {
    // Fail closed on KV errors: private images are never served when the token
    // namespace cannot be read. Public `scan` pulls never consult `auth.org`.
    logLine('token_lookup_failed', { rid: requestId });
  }
  return denied;
}

/**
 * Extract an `i13_…` token from Base64-encoded `user:pass` Basic credentials.
 * Accepts the token in either the password (`-u atomdrift -p $SCAN_TOKEN`) or
 * the username (`-u $SCAN_TOKEN -p ""`).
 *
 * @param {string} encoded Base64 credentials from the Authorization header.
 * @returns {string} Candidate for token validation, or an empty string if decoding fails.
 */
function extractBasicToken(encoded) {
  let decoded;
  try {
    decoded = atob(encoded);
  } catch {
    return '';
  }
  if (/\p{Cc}/u.test(decoded)) return '';
  const colon = decoded.indexOf(':');
  if (colon === -1) return decoded.trim();
  const user = decoded.slice(0, colon).trim();
  const password = decoded.slice(colon + 1).trim();
  if (tokenPattern.test(password)) return password;
  if (tokenPattern.test(user)) return user;
  return password || user;
}

/**
 * @param {Organization|null} org Authenticated organization, if any.
 * @returns {boolean} Whether the organization can pull the zero-day feed.
 */
function hasZeroDay(org) {
  return Boolean(org && zeroDayTiers.has(org.tier));
}

/**
 * Determine the OCI/Docker `Content-Type` from a manifest JSON buffer.
 * Returns null if the buffer is not a valid v2 manifest or index JSON.
 *
 * @param {Uint8Array} bytes Complete manifest document.
 * @returns {string|null}
 */
function detectManifestMediaType(bytes) {
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (parsed?.schemaVersion !== 2) return null;
  const index = Array.isArray(parsed.manifests);
  const image = parsed.config !== null && typeof parsed.config === 'object' &&
    !Array.isArray(parsed.config) && Array.isArray(parsed.layers);
  if (index === image) return null;
  const type = parsed.mediaType;
  if (type === undefined) return index ? ociIndexType : ociManifestType;
  if (typeof type !== 'string' || !/^application\/vnd\.[a-z0-9.+-]{1,127}$/i.test(type)) return null;
  // Preserve vendor extensions, but known types must agree with the document.
  const normalized = type.toLowerCase();
  if (normalized === ociIndexType || normalized === 'application/vnd.docker.distribution.manifest.list.v2+json') {
    return index ? type : null;
  }
  if (normalized === ociManifestType || normalized === 'application/vnd.docker.distribution.manifest.v2+json') {
    return image ? type : null;
  }
  return type;
}

/**
 * Parse a single HTTP `Range: bytes=…` specifier. Multi-range or non-byte
 * headers return null (caller serves the full representation per RFC 9110).
 *
 * @param {string|null} header Range header from the request.
 * @returns {{start: number, end?: number, suffix?: never}|{suffix: number}|null}
 *   A byte interval or a suffix length, when supported.
 */
function parseRange(header) {
  const trimmed = String(header || '').trim();
  const match = /^bytes=([^,]+)$/i.exec(trimmed);
  if (!match) return null;
  const spec = match[1].trim();
  const suffix = /^-(\d+)$/.exec(spec);
  /**
   * @param {string} digits Decimal byte position or length.
   * @returns {number} Value clamped to the largest safe integer.
   */
  const position = (digits) => Math.min(Number(digits), Number.MAX_SAFE_INTEGER);
  if (suffix) return { suffix: position(suffix[1]) };
  const range = /^(\d+)-(\d*)$/.exec(spec);
  if (!range) return null;
  const start = position(range[1]);
  const end = range[2] === '' ? undefined : position(range[2]);
  if (end !== undefined && end < start) return null;
  return { start, end };
}

/**
 * Resolve a parsed byte range against a known object length.
 *
 * @param {NonNullable<ReturnType<typeof parseRange>>} parsed Supported byte range.
 * @param {number} size Object length in bytes.
 * @returns {{start: number, end: number}|null} Null when unsatisfiable (416).
 */
function resolveRange(parsed, size) {
  if (size <= 0) return null;
  if (parsed.suffix !== undefined) {
    if (parsed.suffix <= 0) return null;
    const length = Math.min(parsed.suffix, size);
    return { start: size - length, end: size - 1 };
  }
  const start = parsed.start;
  if (start >= size) return null;
  const end = parsed.end === undefined ? size - 1 : Math.min(parsed.end, size - 1);
  return end >= start ? { start, end } : null;
}

/**
 * Whether an `If-None-Match` header matches the given strong ETag.
 *
 * @param {string|null} header If-None-Match header from the request.
 * @param {string} etag Quoted validator for the current representation.
 * @returns {boolean} Whether the request can reuse the representation.
 */
function etagMatches(header, etag) {
  if (!header) return false;
  return header.split(',').some((part) => {
    const tag = part.trim();
    return tag === '*' || tag === etag || tag === `W/${etag}`;
  });
}

/**
 * @param {boolean} isPrivate Whether the representation requires authentication.
 * @param {boolean} immutable Whether the URL is addressed by digest.
 * @returns {string} Cache-Control value for this representation.
 */
function cacheControl(isPrivate, immutable) {
  const scope = isPrivate ? 'private' : 'public';
  return immutable ? `${scope}, max-age=31536000, immutable` : `${scope}, max-age=60`;
}

/**
 * Standard OCI `401` with `WWW-Authenticate: Bearer realm=…`.
 *
 * @param {URL} url Validated registry URL for the token realm.
 * @param {string} scope Optional OCI scope string.
 * @param {string} message Reason authentication is required.
 * @returns {Response} OCI error with the Bearer challenge.
 */
function bearerChallenge(url, scope, message) {
  const parts = [`realm="${url.origin}/v2/token"`, `service="${url.host}"`];
  if (scope) parts.push(`scope="${scope}"`);
  const res = ociError(401, 'UNAUTHORIZED', message);
  res.headers.set('www-authenticate', `Bearer ${parts.join(',')}`);
  return res;
}

/**
 * Standard OCI Distribution Spec JSON error response.
 *
 * @param {number} status HTTP error status.
 * @param {string} code OCI Distribution error code.
 * @param {string} message Client-facing error message.
 * @returns {Response} Uncacheable OCI error response.
 */
function ociError(status, code, message) {
  return new Response(JSON.stringify({ errors: [{ code, message }] }), {
    status,
    headers: {
      'content-type': 'application/json',
      'docker-distribution-api-version': 'registry/2.0',
      'cache-control': 'no-store',
    },
  });
}

/**
 * Plain-text landing page at `/`.
 *
 * @param {string} host Registry host to display in pull and login commands.
 * @returns {Response} Plain-text usage instructions.
 */
function docs(host) {
  const body = [
    'Atomdrift OCI container registry',
    '',
    `  ${host}/scan:latest     open-source feed (daily, anonymous)`,
    `  ${host}/scanz:latest    zero-day feed (15-minute updates, Zero-Day plan)`,
    '',
    'Open-source image (no login required):',
    '',
    `  docker pull ${host}/scan:latest`,
    '',
    'Zero-day image (authenticate with your Atomdrift token):',
    '',
    `  echo "$SCAN_TOKEN" | docker login ${host} -u atomdrift --password-stdin`,
    `  docker pull ${host}/scanz:latest`,
    '',
    'Keys live at https://console.atomdrift.com',
    '',
  ].join('\n');
  return new Response(body, {
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=300' },
  });
}

const structuredLogs = typeof navigator !== 'undefined' && /Cloudflare/i.test(navigator.userAgent || '');
let logsMuted = false;

/**
 * Emit one structured log line.
 *
 * @param {string} event Stable event name.
 * @param {Record<string, unknown>} fields Safe structured fields.
 * @returns {void}
 */
function logLine(event, fields) {
  if (logsMuted) return;
  try {
    const definedFields = Object.entries(fields).filter(([, value]) => value !== undefined);
    const row = { event, ...Object.fromEntries(definedFields) };
    console.log(structuredLogs ? row : JSON.stringify(row));
  } catch {
    // Logging must never fail a request.
  }
}

/** Internals for unit tests. Not part of this module's public contract. */
export const testHooks = {
  parseRange,
  resolveRange,
  extractBasicToken,
  detectManifestMediaType,
  /**
   * @param {boolean} muted Whether to suppress registry logs in a test.
   * @returns {void}
   */
  muteLogs(muted) {
    logsMuted = muted;
  },
};
