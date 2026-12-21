# oci

The Atomdrift read-only OCI container registry, behind `oci.atomdrift.org`. One
JavaScript file, no npm packages. It runs as a Cloudflare Worker, or locally as
`node local.js`.

It serves two repositories out of the same Cloudflare R2 buckets [pulsar](../pulsar)
already publishes to, gated by the same `dash-tokens` KV namespace [beamline](../beamline)
and [iso13/rules](../../iso13/rules) read:

| repository | bucket | cadence | access |
| --- | --- | --- | --- |
| `oci.atomdrift.org/scan` | `atomdrift-updates` (`OCI_PUBLIC`) | daily (OSS) | anonymous (no login required) |
| `oci.atomdrift.org/scanz` | `isotope13-updates` (`OCI_FRESH`) | every 15 minutes (zero-day) | `business` (Zero-Day Basic), `enhanced` (Zero-Day Enhanced), `poc`, `oem` (Zero-Day Critical), `internal` |

## Why a standalone Worker

Like `iso13/rules`, this Worker stays separate from `beamline` and `rules` so
each protocol fails apart cleanly:

- `rules` is the update lifeline for every running CLI and server; container
  registry changes should never risk `updates.isotope13.ai`.
- OCI Distribution Spec v2 uses a distinct error envelope, `/v2/token` auth
  negotiation, strict `Content-Type` / `Docker-Content-Digest` headers, and
  multi-hundred-MiB `Range` streaming.
- Streaming directly from the R2 binding (`object.body`) gives $0 egress and
  zero Worker memory buffering without S3 signing keys or leakable presigned
  URLs.

## Authentication

Customers authenticate with their existing Atomdrift `i13_…` token (the same
key used for `SCAN_TOKEN`, `beamline`, and `updates.isotope13.ai`):

```sh
# Open-source image (anonymous)
docker pull oci.atomdrift.org/scan:latest

# Zero-day image
echo "$SCAN_TOKEN" | docker login oci.atomdrift.org -u atomdrift --password-stdin
docker pull oci.atomdrift.org/scanz:latest
```

Kubernetes (`imagePullSecrets`):

```sh
kubectl -n atomscan create secret docker-registry atomdrift-reg \
  --docker-server=oci.atomdrift.org \
  --docker-username=atomdrift \
  --docker-password="$SCAN_TOKEN"
```

`/v2/token` validates the Basic credential (accepting the `i13_…` token as
either password or username) against `TOKENS_KV` and returns that same opaque
token as the Bearer credential. Treat the response as a long-lived secret.
`expires_in` tells clients when to refresh and does not expire the underlying
key. The registry checks private requests against `TOKENS_KV` with a 60-second
cache TTL. [KV changes can take longer to propagate](https://developers.cloudflare.com/kv/concepts/how-kv-works/#consistency)
after a revocation.

The Worker accepts only `https://oci.atomdrift.org`. If the registry moves,
update both the custom domain in `wrangler.toml` and `REGISTRY_ORIGIN` in
`oci.js`. Token requests may omit `service` or specify the registry host.
The supported repository scopes are `repository:scan:pull` and
`repository:scanz:pull`.

## R2 layout

Pulsar writes each image's OCI layout directly to R2 with `rclone` — blobs
first (`--ignore-existing`), tag pointers last:

```text
oci/blobs/sha256/<64-hex>         immutable blobs (indexes, manifests, configs, layers)
oci/tags/<repo>/<tag>             72-byte pointer: "sha256:<64-hex>\n"
```

Because `apko` splits the binary, models, bloom filters, NSRL allowlist, and
traits into distinct origin layers, each 15-minute zero-day publish uploads
only the small changed `traits` layer and manifests, and pulling nodes reuse
their cached base layers.

## Usage telemetry

Writes one datapoint per request into the shared `beamline_requests` Analytics
Engine dataset (`blob1 = "oci"`, `blob2 = <repo>`, `blob6 = <status>`,
`blob7 = <token fingerprint>`, `index = <oid>`), so Dash shows container pulls
and key last-used timestamps alongside API and rules traffic.

## Running and deploying

```sh
make test
make lint
make dev     # http://127.0.0.1:8789
make deploy  # lint, test, then wrangler deploy
```

`make dev` serves from trusted local directories with the `oci/` layout.
Keep these directories writable only by trusted users. The adapter rejects
symlinks inside them. Local token records follow Dash's format, including
26-character lowercase alphanumeric organization IDs.

```sh
OCI_PUBLIC_DIR=/path/to/public \
OCI_FRESH_DIR=/path/to/fresh \
OCI_TOKENS='{"i13_krypton85_h7q3mx2p9wkd4rz8bn5tvcyfd0":{"oid":"7k3mq9x2wd4prz8bn5tvcyfd0e","tier":"oem"}}' \
  make dev
```
