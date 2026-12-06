# Tests, real-binary validation and benchmarks

All numbers below were produced on 2026-12-06 on one machine (Intel Core i5-13420H, 12 threads, Linux, release build,
warm page cache). They are measurements of this run, not guarantees.

## Commands run

```
cargo fmt --all --check                                   ok
cargo clippy --workspace --all-targets -- -D warnings     ok (no warnings)
cargo test --workspace                                    68 passed, 0 failed
cargo build --release                                     ok (binary 8.7 MB)
```

The **Windows** target was not compiled locally (no MinGW toolchain here). `ci.yml` runs the test suite on
`windows-latest`; until that has run green, Windows support is unverified. The PE *inspector* was exercised for real
on the official Windows `bedrock_server.exe` files, on Linux.

## Test coverage (68 tests)

| Crate | Tests | Covers |
|---|---|---|
| core (7) | version parsing/round-trip/ordering/garbage, canonical JSON order/floats/pretty | |
| integrity (10) | SHA-256 vectors, incremental == one-shot, Content-MD5 conversion, sign/verify, key-order independence, tamper, unknown/revoked/retired key, forged key id, explicit unsigned, key file no-overwrite | |
| discovery (6) | real response shape, unofficial/malformed entries, URL rules, HEAD headers, 404 = unavailable, 503 = error, provider failure isolation | |
| download (18) | verify + cache, **interrupted download resumes with Range**, origin without Range restarts, retry/backoff, give-up, **corrupted content rejected and not kept**, MD5 and size enforcement, corrupted cache entry, concurrency cap, unsafe names; ZIP traversal/absolute/ADS/NUL, symlink, **bomb ratio**, entry/size limits, duplicates, CRC corruption + truncated + non-zip, non-empty destination | |
| inspect (8) | empty/garbage/zeros, truncated ELF, truncated PE, Mach-O, real executable (ELF here / PE on Windows), determinism, section hash recomputation, diff identical / diff categories without behavioural claims | |
| registry (12) | append-only sightings + idempotence, **republished detection**, unavailable/returned, **same version different hash = distinct builds, nothing overwritten**, relabelled bytes, inconsistent manifest, deterministic + signing + tamper, schema rejection, compatibility evidence rules, lock exclusion, find by prefix/label, embedded schemas valid | |
| cli (7) | invalid binary error, facts/inferences in JSON, verify known/unknown + diff, init/validate/reindex idempotence and repair, keygen→sign→validate→tamper, compat evidence, bench | |

Not covered by automated tests (honest gaps): a real ELF32 or PE32 (only PE32+ and ELF64 binaries were available;
the generic code paths are shared), `Content-Range` mismatch handling on resume, running `discover` end-to-end against
the live network in CI (done manually, below), Windows execution.

## Real validation of the local server (`~/bds/bedrock_server`)

`tests/validate-local-bds.sh` compares what the inspector **computes** with the reference values in
`tests/reference/bds-1.26.66.1-linux.json` (no value is hard-coded in the tool):

```
[ok] sha256               computed=dba89ef4…409887   reference=dba89ef4…409887
[ok] gnu build id         computed=5c51eac8c55341d7defb1b7cdd419a8be5f49a4c   reference=same
[ok] format               computed=elf64
[ok] architecture         computed=x86_64
[ok] pie (inferred)       True    (e_type=dyn, DF_1_PIE=true, PT_INTERP present)
[ok] stripped (inferred)  True    (no .symtab, no .debug_*)
```

Other facts from the same run: entry `0x41d98a0`, 34 sections, 12 segments, 389 imports, 0 exports, 7 `DT_NEEDED`
libraries, `.text` sha256 `85170ec3…ff766`, 746 116 relocation-table entries, `.comment` shows clang 22.1.5 + LLD
(plus GCC 10.2.1 strings from linked runtime objects, so the compiler inference is only "medium").

Live pipeline on the same day: `discover` found 1.26.66.1 (release) and 1.27.0.20 (preview) for Linux and Windows;
a second `discover` reported 4 unchanged and changed no file. `download --version 1.26.66.1 --platform linux` fetched
93.6 MiB, the SHA-256 computed by Rustone was `e87bcd95…aa6bf`, the origin's `Content-MD5` matched, and the executable
extracted from the official archive hashed to exactly `dba89ef4…409887`, i.e. **the local binary is bit-identical to the
official 1.26.66.1 Linux executable**. The Windows PE (`3ced9e27…77c16`, CodeView `55601369…-1`, PDB path recorded) and both
preview builds were ingested the same way. `bedrock-data verify ~/bds/bedrock_server` → `VERIFIED` (6/6 checks).

## Benchmarks (`bedrock-data bench --binary ~/bds/bedrock_server --runs 5`)

| Metric | Result |
|---|---|
| SHA-256 throughput, 265 503 224-byte file | median 0.171 s → **1 484 MiB/s** (warm cache) |
| Full inspection of the same file (header parse + whole-file SHA-256 + SHA-256 of every file-backed section) | median **0.343 s**, min 0.326 s |
| Peak RSS: inspect (`ru_maxrss` of the CLI process) | **11 MiB** for a 253 MiB executable |
| Peak RSS: `registry validate`, `list` | 11 MiB |
| Read 2 release records + 4 build manifests | 0.55 ms |
| `registry validate` (4 builds, schema + signature + derived-index checks) | 6 ms in-process, 9 ms wall |
| Manifest sizes | builds 43 919 – 70 327 B (4 files, 223 524 B total; the Windows ones are larger because of 577 imports and 56 DLL names); releases ≈ 2.5 KB; channels ≈ 0.75 KB |
| `download` of 93.6 MiB archive incl. extraction, inspection and recording | 2.7 s wall (network dependent) |

Caveats: hashing numbers depend on the page cache (cold disk reads will be slower) and on SHA extensions in the CPU;
RSS was read with `getrusage`/`/proc/self/status` (Linux only; `bench` prints `n/a` elsewhere).
A bug found by measuring: the first implementation compiled the JSON Schemas with the `jsonschema` crate and peaked at
~172 MiB for `registry validate`; switching to `boon` brought it to 11 MiB.
