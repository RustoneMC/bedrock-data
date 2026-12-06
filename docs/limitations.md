# Limitations (v0.0.1)

* **Single undocumented source.** Discovery relies on the endpoint behind the minecraft.net download page. It may
  change without notice; there is no official listing of historical versions.
* **Architecture** is inferred from the download type at discovery and confirmed from headers only once a build is ingested.
* **Windows is unverified locally** (see testing.md); the file-locking and hard-link code uses std APIs available on Windows
  but has not been run there. `bench` memory numbers are Linux-only.
* **Only x86-64 builds** are discovered (Bedrock publishes none other); the inspector parses ELF32/PE32 and other
  architectures but those paths lack real-binary tests.
* **Relocation counts** are table entries from section headers (ELF) or the PE base-relocation directory *byte size*;
  `SHT_RELR` entries are packed, so they are not one-to-one with relocations.
* **PE imports** cover the import directory; delay-load imports are not listed. ELF imports carry no library name (symbol
  versions are not decoded).
* **Diff is structural.** It states that hashes/sections/symbols differ; it does not say whether behaviour or ABI changed.
  Function-level (semantic) analysis is planned with Rustone Foundation.
* **No compatibility evidence is produced here.** The compatibility registry stores and validates claims; nothing sets
  anything above `unverified` automatically.
* **Signing** is manual (`keygen`, `sign`). No key-management policy, rotation tooling, expiry or time-aware revocation yet,
  so CI deliberately records unsigned manifests and never publishes signed ones.
* `published_at` is never filled (no official publication date is available).
* The `republished` flag means origin metadata changed; it does not prove a different binary (ingest to find out).
* Archives and executables are cached locally and never pruned automatically.
* `sync` downloads whole archives (~100 MB each) on the machine running it.
