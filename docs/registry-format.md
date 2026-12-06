# Registry format

All files are UTF-8 JSON with sorted keys, 2-space indent and a trailing newline. Schemas (JSON Schema draft
2020-12) are in [`schemas/`](../schemas) and embedded in the binary; every write is validated against them and
`bedrock-data registry validate` re-checks everything.

```
registry/
  index.json                         derived   schemas/index.schema.json
  channels/release.json, preview.json derived   schemas/channel.schema.json
  releases/<version>.json            append-only   schemas/release.schema.json
  builds/<executable_sha256>.json    IMMUTABLE     schemas/build.schema.json
  compatibility/<executable_sha256>.json append-only schemas/compatibility.schema.json
  keys/trusted.json                  public keys only   schemas/keyring.schema.json
```

Readable straight from GitHub raw URLs or GitHub Pages; `index.json` lists the path templates.

## `builds/<sha256>.json` (essentials)

* `identity` – `BuildIdentity` (version, channel, platform, architecture, `archive_sha256`, `executable_sha256`, `build_id`).
* `source` – URL and `provenance[]` (source id, kind `official_source|computed|manual`, observation time, note on limits).
* `package` – archive size, `hashes[]` each with `origin: computed_by_rustone | published_by_source`, ETag, Last-Modified.
* `executable`, `availability`, `discovered_at`, `published_at` (nullable), `recorded_at`, `recorded_by`.
* `inspection` – full static report (see `schemas/build.schema.json#/$defs/inspection`).
* `signature` – `{"status":"unsigned","reason":…}` or `{"status":"signed","algorithm":"ed25519","key_id":…,"payload":"rustone-canonical-json-v1","signature":…,"signed_at":…}`.

## `releases/<version>.json`

`sightings[]` (append-only observations: availability, HTTP status, published size / MD5 / ETag / Last-Modified,
`discovered_at`, `republished`, provenance) and `builds[]` (links to build manifests).

## `compatibility/<sha256>.json`

Records `{executable_sha256, rustone_version, foundation_version, status, analysis_result, evidence[], dynamic_tests[], recorded_at}`.
Status is one of `unverified | analysis_pending | static_compatible | runtime_compatible | incompatible`.
Enforced by both the CLI and the schema: `static_compatible` / `incompatible` need ≥1 evidence item;
`runtime_compatible` also needs a passing dynamic test and no failing one. The latest record is the current status.

## Canonical form and signatures

`canonical_bytes` = compact JSON, object keys sorted by UTF-8 bytes, integers only (floats are rejected).
A signature covers `b"rustone-bedrock-data/manifest/v1\n" ‖ canonical_bytes(document without its "signature" field)`,
so reformatting a file does not invalidate it and any content change does.
