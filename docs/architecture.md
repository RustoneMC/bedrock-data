# Architecture

```
bedrock-data-core        types: BedrockVersion, BuildIdentity, Sha256, Platform..., canonical JSON, Error
bedrock-data-discovery   ReleaseProvider trait, providers, HEAD probe (SourceObservation)
bedrock-data-download    Downloader (resume/retry/verify/atomic), hardened ZIP extraction
bedrock-data-inspect     ELF/PE static inspection, InspectionReport, structural diff
bedrock-data-integrity   streaming SHA-256, Content-MD5 decoding, Ed25519 signing/verification, Keyring
bedrock-data-registry    on-disk registry, schemas, validation, compatibility registry
bedrock-data-cli         `bedrock-data` binary (+ ingest pipeline, bench)
```

Dependencies flow downward only: `core` ← `discovery`/`download`/`inspect`/`integrity` ← `registry` ← `cli`.
`registry` depends on `discovery` (observation types, official-URL check) and `inspect` (report type); nothing
depends on `cli`.

## Data flow

```
provider ──► DiscoveredRelease ──► probe(HEAD) ──► Sighting ──► releases/<version>.json (append-only)
                                                                          │
download(zip) ─► verify size + Content-MD5 ─► extract executable ─► inspect ─► BuildManifest
                                                                          │
                                          builds/<executable_sha256>.json (create-only)
                                                                          ▼
                                  derived: channels/*.json, index.json (deterministic)
```

## Decisions

* **Identity is content.** `builds/<executable_sha256>.json`. The filename, `identity.executable_sha256`,
  `executable.sha256` and `inspection.file_sha256` must agree (`registry validate` checks).
* **Never overwrite.** New build files are written to a temp file then published with `hard_link`, which fails if
  the target exists. Re-recording an existing hash returns `AlreadyPresent` and leaves the bytes alone. If the same
  bytes show up under another version label, that is reported (`already_present_other_label`) and linked from the
  other version's release record, but the first manifest is not edited.
  The one permitted mutation of a build file is attaching a signature to an *unsigned* manifest (only the
  `signature` field changes; a signed manifest is never re-signed).
* **Observations are append-only.** A sighting is appended only if the observation (URL, availability, size,
  Content-MD5, ETag, Last-Modified) differs from the previous one for that version/channel/platform, so re-running
  discovery is idempotent. `republished` means *the origin changed its metadata for a label that was already
  available*; it is not proof that the bytes changed. Only a different `executable_sha256` proves that.
* **Mutable vs immutable.** Immutable: `builds/`. Append-only: `releases/`, `compatibility/`. Derived and
  rewritten: `index.json`, `channels/` (pure function of the rest; no timestamps, so idempotent).
* **Facts vs inferences.** `InspectionReport` fields are read from headers or computed from bytes. Interpretations
  (`pie`, `stripped`, `compiler`, PE `linker`) are in `inferences[]` with their `basis` and `confidence`.
* **Hash provenance.** Every hash record states `computed_by_rustone` or `published_by_source`. The only published
  hash is the `Content-MD5` header; Rustone's SHA-256 is its own computation.
* **Low resource use.** Inspection parses through `object::read::ReadCache` (no whole-file read) and hashes
  sections with a 1 MiB buffer: ~11 MiB peak RSS for a 253 MiB executable. JSON Schemas are validated with `boon`
  and compiled once per process (an earlier attempt with `jsonschema` used ~170 MiB just to compile the schemas).
* **Locking.** Mutating CLI commands take an exclusive advisory lock on `registry/.lock` (`File::try_lock`), and
  every mutating `Registry` method requires the lock guard as an argument. CI additionally serialises registry
  jobs with a `concurrency` group.
* **Discovery safety.** Provider output is only accepted if URLs are `https` on `www.minecraft.net` under
  `/bedrockdedicatedserver/`. An empty or failed answer never causes the registry to be modified, and a transport
  error / 5xx is never recorded as "unavailable" (only 403/404/410 are).

## Extension points

* New source: implement `ReleaseProvider` (`id()`, `discover()`).
* Foundation integration: `DiffReport.semantic_analysis` is `"not_performed"` today; the compatibility registry
  already carries `foundation_version`, `evidence` and `dynamic_tests`.
