use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use bedrock_data_core::{Error, Result, Sha256};
use futures_util::StreamExt;
use md5::Md5;
use reqwest::{StatusCode, header};
use sha2::{Digest, Sha256 as Sha2};
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub struct DownloadConfig {
    pub cache_dir: PathBuf,
    /// Connect timeout and maximum idle time between body chunks. Not a total deadline,
    /// so a slow but progressing 100 MB download is not killed.
    pub timeout: Duration,
    /// Retries after the first attempt.
    pub max_retries: u32,
    /// First backoff; doubles on each retry up to `max_backoff`.
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    /// Maximum simultaneous downloads sharing this [`Downloader`].
    pub concurrency: usize,
    pub user_agent: String,
}

impl DownloadConfig {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            timeout: Duration::from_secs(30),
            max_retries: 4,
            base_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
            concurrency: 2,
            user_agent: format!("rustone-bedrock-data/{}", bedrock_data_core::TOOL_VERSION),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DownloadRequest {
    pub url: String,
    /// Final file name inside the cache entry; must be a plain file name.
    pub file_name: String,
    pub expected_size: Option<u64>,
    pub expected_sha256: Option<Sha256>,
    /// Lowercase hex MD5 as published by the source (`Content-MD5`).
    pub expected_md5: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DownloadOutcome {
    pub path: PathBuf,
    pub size: u64,
    /// Computed by Rustone from the bytes on disk.
    pub sha256: Sha256,
    pub md5: String,
    pub from_cache: bool,
    /// Bytes that were already present and reused by a ranged resume (0 if none).
    pub resumed_from: u64,
    pub attempts: u32,
}

pub struct Downloader {
    http: reqwest::Client,
    cfg: DownloadConfig,
    permits: Arc<Semaphore>,
}

enum AttemptError {
    Retry(String),
    /// Retry immediately without consuming an attempt or sleeping (e.g. stale partial file).
    Restart,
    Fatal(Error),
}

struct Hashes {
    sha: Sha2,
    md5: Md5,
    len: u64,
}

impl Hashes {
    fn new() -> Self {
        Self {
            sha: Sha2::new(),
            md5: Md5::new(),
            len: 0,
        }
    }
    fn update(&mut self, b: &[u8]) {
        self.sha.update(b);
        self.md5.update(b);
        self.len += b.len() as u64;
    }
    fn finish(self) -> (Sha256, String, u64) {
        (
            Sha256::from_bytes(self.sha.finalize().into()),
            hex::encode(self.md5.finalize()),
            self.len,
        )
    }
}

fn hash_existing(path: &Path) -> std::io::Result<Hashes> {
    let mut f = File::open(path)?;
    let mut h = Hashes::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(h);
        }
        h.update(&buf[..n]);
    }
}

fn plain_file_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0', ':'])
}

impl Downloader {
    pub fn new(cfg: DownloadConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(cfg.user_agent.clone())
            .connect_timeout(cfg.timeout)
            .read_timeout(cfg.timeout)
            .build()
            .map_err(|e| Error::Network(format!("cannot build HTTP client: {e}")))?;
        let permits = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
        Ok(Self { http, cfg, permits })
    }

    pub fn config(&self) -> &DownloadConfig {
        &self.cfg
    }

    fn entry_dir(&self, url: &str) -> PathBuf {
        let d = Sha2::digest(url.as_bytes());
        self.cfg.cache_dir.join(hex::encode(&d[..12]))
    }

    fn check(req: &DownloadRequest, size: u64, sha: &Sha256, md5: &str) -> Result<()> {
        if let Some(e) = req.expected_size
            && e != size
        {
            return Err(Error::Integrity(format!(
                "size mismatch: expected {e} bytes, got {size}"
            )));
        }
        if let Some(e) = &req.expected_sha256
            && e != sha
        {
            return Err(Error::Integrity(format!(
                "SHA-256 mismatch: expected {e}, got {sha}"
            )));
        }
        if let Some(e) = &req.expected_md5
            && !e.eq_ignore_ascii_case(md5)
        {
            return Err(Error::Integrity(format!(
                "MD5 mismatch against source-published value: expected {e}, got {md5}"
            )));
        }
        Ok(())
    }

    /// Download `req` into the cache (or reuse a verified cached copy).
    pub async fn download(&self, req: &DownloadRequest) -> Result<DownloadOutcome> {
        if !plain_file_name(&req.file_name) {
            return Err(Error::Other(format!(
                "unsafe cache file name {:?}",
                req.file_name
            )));
        }
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|e| Error::Other(e.to_string()))?;
        let dir = self.entry_dir(&req.url);
        fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
        let final_path = dir.join(&req.file_name);
        let part = dir.join(format!("{}.part", req.file_name));
        let etag_file = dir.join(format!("{}.part.etag", req.file_name));

        // Cache hit: always re-hash; a cached file is never trusted by name alone.
        if final_path.exists() {
            let h = hash_existing(&final_path).map_err(|e| Error::io(&final_path, e))?;
            let (sha, md5, len) = h.finish();
            if Self::check(req, len, &sha, &md5).is_ok() {
                return Ok(DownloadOutcome {
                    path: final_path,
                    size: len,
                    sha256: sha,
                    md5,
                    from_cache: true,
                    resumed_from: 0,
                    attempts: 0,
                });
            }
            fs::remove_file(&final_path).map_err(|e| Error::io(&final_path, e))?;
        }

        let mut attempts = 0u32;
        let mut backoff = self.cfg.base_backoff;
        let mut restarts = 0;
        loop {
            attempts += 1;
            match self.attempt(req, &part, &etag_file).await {
                Ok((size, sha, md5, resumed_from)) => {
                    fs::rename(&part, &final_path).map_err(|e| Error::io(&final_path, e))?;
                    let _ = fs::remove_file(&etag_file);
                    return Ok(DownloadOutcome {
                        path: final_path,
                        size,
                        sha256: sha,
                        md5,
                        from_cache: false,
                        resumed_from,
                        attempts,
                    });
                }
                Err(AttemptError::Fatal(e)) => return Err(e),
                Err(AttemptError::Restart) if restarts < 3 => {
                    restarts += 1;
                    attempts -= 1;
                }
                Err(AttemptError::Restart) => {
                    return Err(Error::Network(
                        "server keeps rejecting resume requests".into(),
                    ));
                }
                Err(AttemptError::Retry(why)) => {
                    if attempts > self.cfg.max_retries {
                        return Err(Error::Network(format!(
                            "{}: giving up after {attempts} attempts: {why}",
                            req.url
                        )));
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.cfg.max_backoff);
                }
            }
        }
    }

    async fn attempt(
        &self,
        req: &DownloadRequest,
        part: &Path,
        etag_file: &Path,
    ) -> std::result::Result<(u64, Sha256, String, u64), AttemptError> {
        let fatal = |e: Error| AttemptError::Fatal(e);
        let io = |p: &Path, e: std::io::Error| AttemptError::Fatal(Error::io(p, e));

        // Decide whether a ranged resume is possible: we need a partial file AND a validator.
        let saved_etag = fs::read_to_string(etag_file)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let mut existing = fs::metadata(part).map(|m| m.len()).unwrap_or(0);
        if existing > 0 && saved_etag.is_none() {
            existing = 0;
        }
        if let Some(exp) = req.expected_size
            && existing > exp
        {
            existing = 0;
        }

        let mut rb = self.http.get(&req.url);
        if existing > 0 {
            rb = rb
                .header(header::RANGE, format!("bytes={existing}-"))
                .header(
                    header::IF_RANGE,
                    saved_etag.clone().unwrap_or_default().trim(),
                );
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AttemptError::Retry(format!("request failed: {e}")))?;
        let status = resp.status();

        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            let _ = fs::remove_file(part);
            return Err(AttemptError::Restart);
        }
        if !status.is_success() {
            let retryable = status.is_server_error()
                || status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::REQUEST_TIMEOUT;
            let msg = format!("HTTP {status}");
            return Err(if retryable {
                AttemptError::Retry(msg)
            } else {
                AttemptError::Fatal(Error::Network(format!("{}: {msg}", req.url)))
            });
        }

        let resumed = status == StatusCode::PARTIAL_CONTENT;
        if resumed {
            // The server must resume exactly where we asked.
            let ok = resp
                .headers()
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("bytes "))
                .and_then(|v| v.split('-').next())
                .and_then(|v| v.parse::<u64>().ok())
                == Some(existing);
            if !ok {
                let _ = fs::remove_file(part);
                return Err(AttemptError::Restart);
            }
        } else {
            existing = 0;
        }

        // Remember the validator for future resumes.
        if let Some(etag) = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            && !etag.starts_with("W/")
        {
            fs::write(etag_file, etag).map_err(|e| io(etag_file, e))?;
        } else {
            let _ = fs::remove_file(etag_file);
        }

        let mut hashes = if existing > 0 {
            hash_existing(part).map_err(|e| io(part, e))?
        } else {
            Hashes::new()
        };
        if existing > 0 && hashes.len != existing {
            let _ = fs::remove_file(part);
            return Err(AttemptError::Restart);
        }
        let mut opts = OpenOptions::new();
        opts.write(true);
        if existing > 0 {
            opts.append(true);
        } else {
            opts.create(true).truncate(true);
        }
        let mut file = opts.open(part).map_err(|e| io(part, e))?;

        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| {
                AttemptError::Retry(format!("stream interrupted at {} bytes: {e}", hashes.len))
            })?;
            hashes.update(&chunk);
            if let Some(exp) = req.expected_size
                && hashes.len > exp
            {
                let _ = fs::remove_file(part);
                return Err(fatal(Error::Integrity(format!(
                    "server sent more than the expected {exp} bytes"
                ))));
            }
            file.write_all(&chunk).map_err(|e| io(part, e))?;
        }
        file.flush().map_err(|e| io(part, e))?;
        file.sync_all().map_err(|e| io(part, e))?;
        drop(file);

        let (sha, md5, len) = hashes.finish();
        if let Err(e) = Self::check(req, len, &sha, &md5) {
            // Never keep (or resume from) bytes that failed verification.
            let _ = fs::remove_file(part);
            let _ = fs::remove_file(etag_file);
            return Err(fatal(e));
        }
        Ok((len, sha, md5, existing))
    }
}
