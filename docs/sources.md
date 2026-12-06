# Official sources

Verified on 2026-12-06 with real requests.

| Source | What | Status |
|---|---|---|
| `https://net-secondary.web.minecraft-services.net/api/v1.0/download/links` | JSON list `{result:{links:[{downloadType,downloadUrl}]}}` used by the minecraft.net Bedrock server download page. Types: `serverBedrockLinux`, `serverBedrockWindows`, `serverBedrockPreviewLinux`, `serverBedrockPreviewWindows` (+ Java `serverJar`, ignored). | HTTP 200. **Undocumented**: not a published API; shape, host or availability may change. Rustone fails loudly if `result.links` is missing and refuses entries that are not official https URLs. |
| `https://www.minecraft.net/bedrockdedicatedserver/{bin-linux,bin-win,bin-linux-preview,bin-win-preview}/bedrock-server-<version>.zip` | The archives. | `HEAD` returns `Content-Length`, **`Content-MD5`**, `ETag`, `Last-Modified`, `Accept-Ranges: bytes`. Content-MD5 matched Rustone's MD5 of the downloaded archive for 1.26.66.1 (Linux). |
| `https://www.minecraft.net/en-us/download/server/bedrock` | Human download page. | Not used (HTML; HEAD from curl was reset by the CDN). |

## Limits that matter

* The endpoint lists only the **current** release and preview per platform. There is no official listing of older
  versions, so history starts when the registry starts recording. Old versions can be fed through the
  `--static-file` provider; they are still required to be official URLs.
* The endpoint does not state the architecture. `x86_64` is recorded as an inference from the download type and is
  then **confirmed from the executable's headers** when a build is ingested.
* `Last-Modified` is the blob's modification time, not a confirmed publication date, so `published_at` stays `null`
  unless a source states one.
* The only hash an origin publishes is MD5 (Content-MD5), which is weak; Rustone's SHA-256 is computed locally and
  labelled as such.
* Some CDN edges reset `HEAD`; the probe falls back to `GET` with `Range: bytes=0-0`.
