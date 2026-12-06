use std::time::Duration;

use bedrock_data_core::{Availability, Error, Result};
use bedrock_data_integrity::md5_base64_to_hex;
use reqwest::{StatusCode, header};
use serde::{Deserialize, Serialize};

/// What the origin server says about a URL, without downloading it.
/// Every value here is **published by the source**, not computed by Rustone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceObservation {
    pub availability: Availability,
    pub http_status: u16,
    pub size: Option<u64>,
    /// Lowercase hex of the `Content-MD5` header, when present.
    pub content_md5: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub accepts_ranges: bool,
}

fn hdr(h: &header::HeaderMap, name: header::HeaderName) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

fn observation(status: StatusCode, h: &header::HeaderMap, size: Option<u64>) -> SourceObservation {
    SourceObservation {
        availability: Availability::Available,
        http_status: status.as_u16(),
        size,
        content_md5: hdr(h, header::HeaderName::from_static("content-md5"))
            .and_then(|v| md5_base64_to_hex(&v).ok()),
        etag: hdr(h, header::ETAG),
        last_modified: hdr(h, header::LAST_MODIFIED),
        accepts_ranges: hdr(h, header::ACCEPT_RANGES)
            .is_some_and(|v| v.eq_ignore_ascii_case("bytes")),
    }
}

fn unavailable(status: StatusCode) -> SourceObservation {
    SourceObservation {
        availability: Availability::Unavailable,
        http_status: status.as_u16(),
        size: None,
        content_md5: None,
        etag: None,
        last_modified: None,
        accepts_ranges: false,
    }
}

async fn attempt(http: &reqwest::Client, url: &str) -> Result<SourceObservation> {
    // HEAD first; some CDNs reset HEAD, so fall back to a 1-byte ranged GET.
    match http.head(url).send().await {
        Ok(r) if r.status().is_success() => {
            let size = hdr(r.headers(), header::CONTENT_LENGTH).and_then(|v| v.parse().ok());
            return Ok(observation(r.status(), r.headers(), size));
        }
        Ok(r)
            if matches!(
                r.status(),
                StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::FORBIDDEN
            ) =>
        {
            return Ok(unavailable(r.status()));
        }
        _ => {}
    }
    let r = http
        .get(url)
        .header(header::RANGE, "bytes=0-0")
        .send()
        .await
        .map_err(|e| Error::Network(format!("{url}: {e}")))?;
    let st = r.status();
    if matches!(
        st,
        StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::FORBIDDEN
    ) {
        return Ok(unavailable(st));
    }
    if !st.is_success() {
        return Err(Error::Network(format!("{url}: HTTP {st}")));
    }
    let size = if st == StatusCode::PARTIAL_CONTENT {
        hdr(r.headers(), header::CONTENT_RANGE)
            .and_then(|v| v.rsplit('/').next().and_then(|n| n.parse().ok()))
    } else {
        hdr(r.headers(), header::CONTENT_LENGTH).and_then(|v| v.parse().ok())
    };
    let mut o = observation(st, r.headers(), size);
    o.accepts_ranges |= st == StatusCode::PARTIAL_CONTENT;
    Ok(o)
}

/// Probe one URL. 404/403/410 become `Unavailable`; transport errors and 5xx are errors
/// (and must NOT be recorded as "unavailable"). Retries three times with backoff.
pub async fn probe(http: &reqwest::Client, url: &str) -> Result<SourceObservation> {
    let mut last = None;
    for n in 0..3u32 {
        match attempt(http, url).await {
            Ok(o) => return Ok(o),
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(250 * 2u64.pow(n))).await;
    }
    Err(last.expect("loop ran"))
}
