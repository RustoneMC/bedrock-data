use std::{
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bedrock_data_core::{Error, Sha256};
use sha2::Digest;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

use super::*;

// ---------------------------------------------------------------- test HTTP server

#[derive(Clone, Default)]
struct Behaviour {
    data: Arc<Vec<u8>>,
    etag: &'static str,
    /// First N requests answer 503.
    fail_503: usize,
    /// First N successful-looking responses are cut after `cut_at` bytes.
    cut_first: usize,
    cut_at: usize,
    /// Ignore Range headers (always 200 full body).
    no_range: bool,
    delay_ms: u64,
}

#[derive(Default)]
struct Stats {
    requests: AtomicUsize,
    ranges: Mutex<Vec<String>>,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

async fn serve(b: Behaviour) -> (String, Arc<Stats>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/bds.zip", l.local_addr().unwrap());
    let stats = Arc::new(Stats::default());
    let st = stats.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let (b, st) = (b.clone(), st.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let idx = st.requests.fetch_add(1, Ordering::SeqCst);
                let now = st.active.fetch_add(1, Ordering::SeqCst) + 1;
                st.max_active.fetch_max(now, Ordering::SeqCst);
                if b.delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(b.delay_ms)).await;
                }
                let range = req.lines().find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("range: bytes=")
                        .map(|v| v.trim_end_matches('-').trim().to_string())
                });
                if let Some(r) = &range {
                    st.ranges.lock().unwrap().push(r.clone());
                }
                if idx < b.fail_503 {
                    let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                } else {
                    let total = b.data.len();
                    let start: usize = if b.no_range {
                        0
                    } else {
                        range.as_ref().and_then(|r| r.parse().ok()).unwrap_or(0)
                    };
                    let head = if start > 0 {
                        format!(
                            "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes {start}-{}/{total}\r\ncontent-length: {}\r\netag: {}\r\nconnection: close\r\n\r\n",
                            total - 1,
                            total - start,
                            b.etag
                        )
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {total}\r\netag: {}\r\naccept-ranges: bytes\r\nconnection: close\r\n\r\n",
                            b.etag
                        )
                    };
                    let _ = s.write_all(head.as_bytes()).await;
                    let body = &b.data[start..];
                    if idx < b.fail_503 + b.cut_first {
                        let _ = s.write_all(&body[..b.cut_at.min(body.len())]).await;
                    } else {
                        let _ = s.write_all(body).await;
                    }
                }
                let _ = s.shutdown().await;
                st.active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (url, stats)
}

fn blob(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 7)) as u8)
        .collect()
}

fn sha(b: &[u8]) -> Sha256 {
    Sha256::from_bytes(sha2::Sha256::digest(b).into())
}

fn md5hex(b: &[u8]) -> String {
    use md5::Digest;
    hex::encode(md5::Md5::digest(b))
}

fn cfg(dir: &std::path::Path) -> DownloadConfig {
    let mut c = DownloadConfig::new(dir);
    c.base_backoff = Duration::from_millis(5);
    c.max_backoff = Duration::from_millis(20);
    c.timeout = Duration::from_secs(5);
    c
}

fn req(url: &str, data: &[u8]) -> DownloadRequest {
    DownloadRequest {
        url: url.into(),
        file_name: "bds.zip".into(),
        expected_size: Some(data.len() as u64),
        expected_sha256: Some(sha(data)),
        expected_md5: Some(md5hex(data)),
    }
}

// ---------------------------------------------------------------- downloads

#[tokio::test]
async fn downloads_verifies_and_caches() {
    let data = blob(3_000_000);
    let (url, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    let o = d.download(&req(&url, &data)).await.unwrap();
    assert!(!o.from_cache);
    assert_eq!(std::fs::read(&o.path).unwrap(), data);
    assert_eq!(o.sha256, sha(&data));
    // No leftovers besides the final file.
    let names: Vec<_> = std::fs::read_dir(o.path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["bds.zip"]);
    // Second call is served from cache without touching the network.
    let o2 = d.download(&req(&url, &data)).await.unwrap();
    assert!(o2.from_cache);
    assert_eq!(stats.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn interrupted_download_resumes_with_range() {
    let data = blob(2_000_000);
    let (url, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        cut_first: 1,
        cut_at: 700_000,
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    let o = d.download(&req(&url, &data)).await.unwrap();
    assert_eq!(std::fs::read(&o.path).unwrap(), data);
    assert_eq!(o.sha256, sha(&data));
    assert!(o.attempts >= 2);
    assert!(
        o.resumed_from > 0,
        "second attempt must reuse the partial bytes"
    );
    let ranges = stats.ranges.lock().unwrap().clone();
    assert_eq!(ranges.len(), 1, "exactly one ranged request: {ranges:?}");
    assert_eq!(ranges[0].parse::<u64>().unwrap(), o.resumed_from);
}

#[tokio::test]
async fn origin_without_range_support_restarts_from_zero() {
    let data = blob(1_500_000);
    let (url, _) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        cut_first: 1,
        cut_at: 400_000,
        no_range: true,
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    let o = d.download(&req(&url, &data)).await.unwrap();
    assert_eq!(std::fs::read(&o.path).unwrap(), data);
    assert_eq!(o.resumed_from, 0);
}

#[tokio::test]
async fn retries_5xx_with_backoff_then_succeeds() {
    let data = blob(10_000);
    let (url, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        fail_503: 2,
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let o = Downloader::new(cfg(dir.path()))
        .unwrap()
        .download(&req(&url, &data))
        .await
        .unwrap();
    assert_eq!(o.attempts, 3);
    assert_eq!(stats.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn gives_up_after_max_retries() {
    let data = blob(100);
    let (url, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        fail_503: 100,
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path());
    c.max_retries = 2;
    let e = Downloader::new(c)
        .unwrap()
        .download(&req(&url, &data))
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Network(_)), "{e}");
    assert_eq!(stats.requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn corrupted_content_is_rejected_and_not_kept() {
    let data = blob(500_000);
    let mut corrupt = data.clone();
    corrupt[250_000] ^= 0xff;
    let (url, _) = serve(Behaviour {
        data: Arc::new(corrupt),
        etag: "\"v1\"",
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    let e = d.download(&req(&url, &data)).await.unwrap_err();
    assert!(matches!(e, Error::Integrity(_)), "{e}");
    // Neither a final file nor a resumable partial survives.
    let leftovers: Vec<_> = walk(dir.path());
    assert!(
        leftovers
            .iter()
            .all(|p| !p.ends_with("bds.zip") && !p.ends_with("bds.zip.part")),
        "{leftovers:?}"
    );
}

#[tokio::test]
async fn md5_published_by_source_is_enforced_independently() {
    let data = blob(50_000);
    let (url, _) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = req(&url, &data);
    r.expected_sha256 = None;
    r.expected_md5 = Some("00000000000000000000000000000000".into());
    let e = Downloader::new(cfg(dir.path()))
        .unwrap()
        .download(&r)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("MD5 mismatch"), "{e}");
}

#[tokio::test]
async fn wrong_size_is_rejected() {
    let data = blob(50_000);
    let (url, _) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = req(&url, &data);
    r.expected_size = Some(49_999);
    let e = Downloader::new(cfg(dir.path()))
        .unwrap()
        .download(&r)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Integrity(_)), "{e}");
}

#[tokio::test]
async fn corrupted_cache_entry_is_detected_and_redownloaded() {
    let data = blob(100_000);
    let (url, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    let o = d.download(&req(&url, &data)).await.unwrap();
    let mut bad = data.clone();
    bad[10] ^= 1;
    std::fs::write(&o.path, bad).unwrap();
    let o2 = d.download(&req(&url, &data)).await.unwrap();
    assert!(!o2.from_cache);
    assert_eq!(std::fs::read(&o2.path).unwrap(), data);
    assert_eq!(stats.requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn concurrency_is_limited() {
    let data = blob(1000);
    let (base, stats) = serve(Behaviour {
        data: Arc::new(data.clone()),
        etag: "\"v1\"",
        delay_ms: 80,
        ..Default::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path());
    c.concurrency = 2;
    let d = Arc::new(Downloader::new(c).unwrap());
    let mut tasks = vec![];
    for i in 0..6 {
        let d = d.clone();
        let mut r = req(&format!("{base}?n={i}"), &data);
        r.file_name = "f.bin".into();
        tasks.push(tokio::spawn(async move { d.download(&r).await.unwrap() }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(stats.max_active.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn unsafe_cache_names_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = Downloader::new(cfg(dir.path())).unwrap();
    for n in ["../x", "a/b", "", "..", "C:evil"] {
        let r = DownloadRequest {
            url: "http://127.0.0.1:9/x".into(),
            file_name: n.into(),
            expected_size: None,
            expected_sha256: None,
            expected_md5: None,
        };
        assert!(d.download(&r).await.is_err(), "{n:?}");
    }
}

fn walk(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut v = vec![];
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap().path();
        if e.is_dir() {
            v.extend(walk(&e));
        } else {
            v.push(e);
        }
    }
    v
}

// ---------------------------------------------------------------- ZIP safety

fn make_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> tempfile::NamedTempFile {
    let f = tempfile::NamedTempFile::new().unwrap();
    let mut w = ZipWriter::new(f.reopen().unwrap());
    for (n, d, m) in entries {
        w.start_file(
            *n,
            SimpleFileOptions::default()
                .compression_method(*m)
                .unix_permissions(0o644),
        )
        .unwrap();
        w.write_all(d).unwrap();
    }
    w.finish().unwrap();
    f
}

#[test]
fn extracts_a_benign_archive() {
    let z = make_zip(&[
        (
            "bedrock_server",
            b"ELF-ish payload",
            CompressionMethod::Deflated,
        ),
        ("docs/readme.txt", b"hi", CompressionMethod::Stored),
    ]);
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("bedrock_server");
    let (n, h) = extract_entry(z.path(), "bedrock_server", &dest, &ZipLimits::default()).unwrap();
    assert_eq!(n, 15);
    assert_eq!(h, sha(b"ELF-ish payload"));
    assert_eq!(std::fs::read(&dest).unwrap(), b"ELF-ish payload");
    let all = tempfile::tempdir().unwrap();
    let all_dir = all.path().join("srv");
    assert_eq!(
        extract_all(z.path(), &all_dir, &ZipLimits::default()).unwrap(),
        17
    );
    assert!(all_dir.join("docs/readme.txt").exists());
}

#[test]
fn rejects_path_traversal_and_absolute_names() {
    for bad in [
        "../evil.txt",
        "a/../../evil.txt",
        "/etc/passwd",
        "..\\evil.txt",
        "C:\\evil.txt",
        "dir/C:stream",
        "ok\0.txt",
    ] {
        let z = make_zip(&[(bad, b"x", CompressionMethod::Stored)]);
        let out = tempfile::tempdir().unwrap();
        let e = extract_all(z.path(), &out.path().join("o"), &ZipLimits::default());
        assert!(
            matches!(e, Err(Error::UnsafeArchive(_))),
            "{bad:?} -> {e:?}"
        );
        assert!(!out.path().join("evil.txt").exists());
    }
}

#[test]
fn rejects_symlinks() {
    let f = tempfile::NamedTempFile::new().unwrap();
    let mut w = ZipWriter::new(f.reopen().unwrap());
    w.add_symlink("link", "/etc/passwd", SimpleFileOptions::default())
        .unwrap();
    w.finish().unwrap();
    let out = tempfile::tempdir().unwrap();
    assert!(matches!(
        extract_all(f.path(), &out.path().join("o"), &ZipLimits::default()),
        Err(Error::UnsafeArchive(_))
    ));
}

#[test]
fn rejects_zip_bombs_and_too_many_entries() {
    // 64 MiB of zeros deflates to a few dozen KiB: ratio far above the limit.
    let z = make_zip(&[(
        "bomb.bin",
        &vec![0u8; 64 << 20],
        CompressionMethod::Deflated,
    )]);
    let out = tempfile::tempdir().unwrap();
    let e = extract_all(z.path(), &out.path().join("o"), &ZipLimits::default());
    assert!(
        matches!(&e, Err(Error::UnsafeArchive(m)) if m.contains("ratio")),
        "{e:?}"
    );
    assert!(!out.path().join("o/bomb.bin").exists());

    // Absolute size caps.
    let z = make_zip(&[
        ("a", &vec![1u8; 4096], CompressionMethod::Stored),
        ("b", &vec![2u8; 4096], CompressionMethod::Stored),
    ]);
    let lim = ZipLimits {
        max_total_size: 5000,
        ..Default::default()
    };
    assert!(matches!(
        inspect_zip(z.path(), &lim),
        Err(Error::UnsafeArchive(_))
    ));
    let lim = ZipLimits {
        max_entry_size: 100,
        ..Default::default()
    };
    assert!(matches!(
        inspect_zip(z.path(), &lim),
        Err(Error::UnsafeArchive(_))
    ));
    let lim = ZipLimits {
        max_entries: 1,
        ..Default::default()
    };
    assert!(matches!(
        inspect_zip(z.path(), &lim),
        Err(Error::UnsafeArchive(_))
    ));
}

#[test]
fn rejects_duplicate_names_differing_only_by_case() {
    let z = make_zip(&[
        ("Bedrock_Server", b"1", CompressionMethod::Stored),
        ("bedrock_server", b"2", CompressionMethod::Stored),
    ]);
    assert!(matches!(
        inspect_zip(z.path(), &ZipLimits::default()),
        Err(Error::UnsafeArchive(_))
    ));
}

#[test]
fn corrupted_or_truncated_archives_fail_cleanly() {
    let z = make_zip(&[("bedrock_server", &blob(100_000), CompressionMethod::Stored)]);
    let mut bytes = std::fs::read(z.path()).unwrap();
    // Flip a byte inside the stored data: CRC check must fail and no file remains.
    bytes[50_000] ^= 0xff;
    let bad = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(bad.path(), &bytes).unwrap();
    let out = tempfile::tempdir().unwrap();
    let dest = out.path().join("bedrock_server");
    assert!(extract_entry(bad.path(), "bedrock_server", &dest, &ZipLimits::default()).is_err());
    assert!(!dest.exists());
    assert_eq!(
        std::fs::read_dir(out.path()).unwrap().count(),
        0,
        "temporary file must be cleaned up"
    );
    // Truncated archive (central directory lost).
    std::fs::write(bad.path(), &bytes[..bytes.len() / 2]).unwrap();
    assert!(inspect_zip(bad.path(), &ZipLimits::default()).is_err());
    // Not a zip at all.
    std::fs::write(bad.path(), b"not a zip").unwrap();
    assert!(inspect_zip(bad.path(), &ZipLimits::default()).is_err());
}

#[test]
fn extract_all_refuses_non_empty_destination() {
    let z = make_zip(&[("a", b"1", CompressionMethod::Stored)]);
    let out = tempfile::tempdir().unwrap();
    std::fs::write(out.path().join("existing"), b"x").unwrap();
    assert!(extract_all(z.path(), out.path(), &ZipLimits::default()).is_err());
}
