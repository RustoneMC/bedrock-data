# Security

## Signatures

* Ed25519 over the canonical manifest (see registry-format). `key_id` = `ed25519:` + first 8 bytes of SHA-256(public key), hex.
* A Rustone signature authenticates **the Rustone manifest**. It is not a Mojang or Microsoft signature and no
  output of this tool says otherwise.
* Without a configured key, manifests are written with `signature.status = "unsigned"` and `verify` prints that.
* Private keys are never stored in the repository: `bedrock-data keygen --out <file>` writes a 0600 file (refuses to
  overwrite), `.gitignore` excludes `*.key`/`*.secret`, and the keyring (`registry/keys/trusted.json`) holds public keys only.
* Keyring entries have a status: `active`, `retired` (earlier signatures still verify) or `revoked` (rejected).
  Rotation = add a new key, mark the old one `retired`; revocation = mark `revoked`. A keyring entry whose public key does not
  hash to its own `key_id` is rejected.
* **Planned, not implemented:** signing-time-aware revocation, key expiry, threshold signing, a transparency log.
* **No automatic publication of signed manifests.** The workflows record unsigned data and open pull requests.
  Enabling signing in CI needs a key-management policy first (who holds the key, rotation cadence, revocation process).

## Downloads and archives

* Hashes are computed incrementally while streaming; the origin's `Content-MD5` is checked independently of SHA-256.
  Failed verification deletes the partial file and its resume metadata; nothing unverified reaches the cache path.
* Ranged resume requires a saved strong `ETag` and sends `If-Range`; a server that answers 200 or an unexpected
  `Content-Range` makes the download restart from zero.
* ZIP: the whole central directory is validated before any byte is written (limits in `ZipLimits`: 20 000 entries,
  2 GiB per entry, 4 GiB total, 200:1 ratio above 1 MiB). Names with `..`, absolute paths, backslashes, NUL, `:`,
  symlinks, encrypted entries and case-insensitive duplicates are rejected. Extraction streams with a hard cap equal to the
  declared size, so a lying header cannot expand further; files are created with `create_new`; the executable is
  extracted to a temp file and renamed.
* Executables are parsed, never run.
* Discovery accepts only `https://www.minecraft.net/bedrockdedicatedserver/…` URLs.
