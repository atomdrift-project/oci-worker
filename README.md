# Atomdrift OCI registry

Inspired by Chainguard, we built a read-only OCI registry for
[Atomdrift Scan](https://github.com/atomdrift-project/scan). A Cloudflare
Worker at `oci.atomdrift.org` streams image layers directly from R2.

## Pull an image

Both images include the rules and models so you can scan offline on amd64
or arm64. We refresh the open source image daily. Anyone can pull it.

```sh
docker pull oci.atomdrift.org/scan:latest
```

We refresh the Zero-Day image every 15 minutes. Log in once with the same
Atomdrift token you use for Zero-Day rules.

```sh
echo "$SCAN_TOKEN" | docker login oci.atomdrift.org -u atomdrift --password-stdin
docker pull oci.atomdrift.org/scanz:latest
```

## How it works

We use [apko](https://github.com/chainguard-dev/apko) to put the scanner,
models, and rules in separate layers. When only the rules change, Docker
reuses the scanner and models from your last pull.

Pulsar uploads layers and manifests to R2 by SHA-256 digest. It moves
the `latest` tag only after the entire image is in place.

## Run locally

To run the registry with Node.js, point `OCI_PUBLIC_DIR` at the directory
containing `oci/blobs/sha256/` and `oci/tags/scan/`.

```sh
OCI_PUBLIC_DIR=/path/to/bucket make dev  # http://127.0.0.1:8789
```
