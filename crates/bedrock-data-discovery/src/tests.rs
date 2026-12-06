use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use bedrock_data_core::{Availability, Platform, ReleaseChannel};
use chrono::Utc;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;

/// Real response captured from the official endpoint on 2026-12-06.
fn sample() -> serde_json::Value {
    json!({"result":{"links":[
      {"downloadType":"serverBedrockWindows","downloadUrl":"https://www.minecraft.net/bedrockdedicatedserver/bin-win/bedrock-server-1.26.66.1.zip"},
      {"downloadType":"serverBedrockLinux","downloadUrl":"https://www.minecraft.net/bedrockdedicatedserver/bin-linux/bedrock-server-1.26.66.1.zip"},
      {"downloadType":"serverBedrockPreviewWindows","downloadUrl":"https://www.minecraft.net/bedrockdedicatedserver/bin-win-preview/bedrock-server-1.27.0.20.zip"},
      {"downloadType":"serverBedrockPreviewLinux","downloadUrl":"https://www.minecraft.net/bedrockdedicatedserver/bin-linux-preview/bedrock-server-1.27.0.20.zip"},
      {"downloadType":"serverJar","downloadUrl":"https://piston-data.mojang.com/v1/objects/x/server.jar"}]}})
}

#[test]
fn parses_the_real_response_shape() {
    let r = parse_download_links(&sample(), Utc::now(), "ep", "src").unwrap();
    assert_eq!(r.len(), 4, "Java serverJar must be ignored");
    let lin = r
        .iter()
        .find(|x| x.channel == ReleaseChannel::Release && x.platform == Platform::Linux)
        .unwrap();
    assert_eq!(lin.version.to_string(), "1.26.66.1");
    let pre = r
        .iter()
        .find(|x| x.channel == ReleaseChannel::Preview && x.platform == Platform::Windows)
        .unwrap();
    assert_eq!(pre.version.to_string(), "1.27.0.20");
    assert!(
        lin.provenance
            .note
            .as_ref()
            .unwrap()
            .contains("undocumented")
    );
}

#[test]
fn rejects_unofficial_or_malformed_entries() {
    let bad_host = json!({"result":{"links":[{"downloadType":"serverBedrockLinux","downloadUrl":"https://evil.example/bedrockdedicatedserver/bin-linux/bedrock-server-1.0.0.1.zip"}]}});
    assert!(parse_download_links(&bad_host, Utc::now(), "e", "s").is_err());
    let http = json!({"result":{"links":[{"downloadType":"serverBedrockLinux","downloadUrl":"http://www.minecraft.net/bedrockdedicatedserver/bin-linux/bedrock-server-1.0.0.1.zip"}]}});
    assert!(parse_download_links(&http, Utc::now(), "e", "s").is_err());
    let no_ver = json!({"result":{"links":[{"downloadType":"serverBedrockLinux","downloadUrl":"https://www.minecraft.net/bedrockdedicatedserver/bin-linux/latest.zip"}]}});
    assert!(parse_download_links(&no_ver, Utc::now(), "e", "s").is_err());
    assert!(parse_download_links(&json!({"oops": 1}), Utc::now(), "e", "s").is_err());
}

#[test]
fn official_url_rules() {
    assert!(is_official_url(
        "https://www.minecraft.net/bedrockdedicatedserver/bin-linux/bedrock-server-1.26.66.1.zip"
    ));
    assert!(!is_official_url(
        "https://www.minecraft.net.evil.com/bedrockdedicatedserver/x.zip"
    ));
    assert!(!is_official_url("https://www.minecraft.net/other/x.zip"));
    assert!(!is_official_url(
        "https://www.minecraft.net/bedrockdedicatedserver/x.zip?token=1"
    ));
}

/// Minimal HTTP/1.1 server: path -> canned raw response. Counts requests.
async fn serve(routes: Vec<(&'static str, String)>) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let routes = routes.clone();
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                h.fetch_add(1, Ordering::SeqCst);
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let resp = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .into()
                    });
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), hits)
}

#[tokio::test]
async fn probe_reads_published_headers_and_flags_404() {
    let ok = "HTTP/1.1 200 OK\r\ncontent-length: 98095547\r\ncontent-md5: x+Q8i0OvuYw7D6+CZmNk3A==\r\netag: \"0x8DF\"\r\nlast-modified: Wed, 18 Nov 2026 21:27:52 GMT\r\naccept-ranges: bytes\r\nconnection: close\r\n\r\n".to_string();
    let (base, _) = serve(vec![("/ok.zip", ok)]).await;
    let http = http_client(std::time::Duration::from_secs(5)).unwrap();
    let o = probe(&http, &format!("{base}/ok.zip")).await.unwrap();
    assert_eq!(o.availability, Availability::Available);
    assert_eq!(o.size, Some(98_095_547));
    assert_eq!(
        o.content_md5.as_deref(),
        Some("c7e43c8b43afb98c3b0faf82666364dc")
    );
    assert_eq!(o.etag.as_deref(), Some("\"0x8DF\""));
    assert!(o.accepts_ranges);
    let gone = probe(&http, &format!("{base}/missing.zip")).await.unwrap();
    assert_eq!(gone.availability, Availability::Unavailable);
    assert_eq!(gone.http_status, 404);
}

#[tokio::test]
async fn server_errors_are_errors_not_unavailability() {
    let (base, _) = serve(vec![(
        "/e.zip",
        "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".into(),
    )])
    .await;
    let http = http_client(std::time::Duration::from_secs(5)).unwrap();
    assert!(probe(&http, &format!("{base}/e.zip")).await.is_err());
}

#[tokio::test]
async fn provider_fetches_and_one_failing_provider_does_not_hide_others() {
    let body = sample().to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let (base, _) = serve(vec![("/links", resp)]).await;
    let http = http_client(std::time::Duration::from_secs(5)).unwrap();
    let providers: Vec<Box<dyn ReleaseProvider>> = vec![
        Box::new(StaticFileProvider::new("/nonexistent/list.json")),
        Box::new(MinecraftServicesProvider::with_endpoint(format!(
            "{base}/links"
        ))),
        Box::new(MinecraftServicesProvider::with_endpoint(format!(
            "{base}/links"
        ))),
    ];
    let (found, errors) = discover_all(&providers, &http).await;
    assert_eq!(found.len(), 4, "duplicates from two providers collapse");
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, "static-file");
}
