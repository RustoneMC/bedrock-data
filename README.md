# Rustone Bedrock Data

Verified release intelligence for the Minecraft **Bedrock Dedicated Server** (BDS): discover official
releases, identify each concrete build by content, analyse the executable statically, and publish a
static, verifiable registry of **metadata only**.

* Organisation: RustoneMC · Repository: `RustoneMC/bedrock-data` · Version **0.0.1** · License Apache-2.0
* Rust edition 2024, Linux and Windows, no database, no runtime service.
* **No Mojang executable is ever stored or redistributed here.** The registry holds metadata and references
  to the official download URLs. Archives and executables only live in a local cache (`--cache-dir`).
* Independent implementation, not derived from `EndstoneMC/bedrock-server-data`.

## Quick start

```bash
cargo build --release
bd=./target/release/bedrock-data

$bd discover                         # ask the official sources, record what was observed (HEAD only)
$bd list
$bd latest --channel release
$bd download --version 1.26.66.1 --platform linux   # download, verify, inspect, record the build
$bd inspect ~/bds/bedrock_server     # static analysis, never executes the file
$bd verify  ~/bds/bedrock_server     # compare against the registry
$bd diff 1.26.66.1:linux 1.27.0.20:linux
$bd sync                             # discover + ingest the newest unrecorded builds
$bd registry validate
```

Every command accepts `--json`. Registry location: `--registry <dir>` (default `./registry`).
Exit codes: `0` ok, `1` error / mismatch / invalid registry, `3` `verify` could not find the build (unknown, not "bad").

## What a build is

A build is identified by content, not by its marketing version:

```rust
pub struct BuildIdentity {
    pub version: BedrockVersion, pub channel: ReleaseChannel,
    pub platform: Platform,      pub architecture: Architecture,
    pub archive_sha256: Option<Sha256>,
    pub executable_sha256: Sha256,
    pub build_id: Option<String>,
}
```

The registry key is `executable_sha256`. Two executables with the same version but different hashes are two
distinct build files; an existing build file is never overwritten (see [docs/architecture.md](docs/architecture.md)).

## Implemented in 0.0.1 vs planned

| Area | Implemented | Planned / not done |
|---|---|---|
| Discovery | pluggable `ReleaseProvider`; Minecraft download-links endpoint; operator JSON list; HEAD probe (size, Content-MD5, ETag, Last-Modified); new / republished / unavailable detection; provenance on every record | additional providers; historical version enumeration (no official source lists old versions) |
| Download | async streaming, incremental SHA-256 + MD5, retry with exponential backoff, idle timeout, ranged resume with `If-Range`, concurrency limit, size/hash validation, atomic rename, cache re-hash on hit | bandwidth limiting, parallel range requests |
| ZIP safety | traversal, absolute/drive/ADS names, symlinks, duplicates (case-insensitive), entry-count, per-entry/total size, ratio and lying-header limits, CRC failure cleanup | — |
| Inspection | ELF32/64 and PE32/PE32+ via `object`: arch, endianness, entry, sections (+SHA-256 each), segments, imports, exports, dependencies, relocation tables, build-id / CodeView, interpreter, RELRO, BIND_NOW, `.comment`, PE hardening flags, code-section hash; facts vs inferences separated | disassembly, symbol recovery |
| Identity & registry | content-addressed immutable builds, append-only sightings, derived channel/index files, JSON Schemas, advisory lock | GitHub Pages publishing |
| Integrity | SHA-256, canonical JSON, Ed25519 signing/verification, key id, keyring with `active/retired/revoked`, explicit `unsigned` | key rotation workflow, revocation propagation policy, transparency log |
| Diff | structural comparison (size, entry, sections, hashes, build-id, imports/exports/deps, ELF/PE characteristics) | semantic function-level analysis (Rustone Foundation) |
| Compatibility | separate append-only registry, evidence rules enforced | producing the evidence (Foundation / runtime tests) |
| CLI | all commands in the specification, plus `keygen`, `sign`, `compat`, `bench` | shell completions |
| CI | fmt, clippy, tests (Linux + Windows), registry validation, scheduled metadata discovery → pull request | automatic publication of signed manifests (deliberately off) |

## Documentation

* [Architecture and decisions](docs/architecture.md)
* [Registry format and schemas](docs/registry-format.md)
* [Official sources verified, and their limits](docs/sources.md)
* [Security: signing, keys, archive hardening](docs/security.md)
* [Tests, real-binary validation and benchmarks](docs/testing.md)
* [Limitations](docs/limitations.md)

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release
tests/validate-local-bds.sh ~/bds/bedrock_server   # compares computed values to reference values
```
