use std::{fs::File, io::Read, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use bedrock_data_core::{Error, Result, Sha256};
use sha2::Digest;

/// Incremental SHA-256.
#[derive(Default)]
pub struct Sha256Hasher {
    inner: sha2::Sha256,
    bytes: u64,
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.bytes += data.len() as u64;
    }
    pub fn bytes_hashed(&self) -> u64 {
        self.bytes
    }
    pub fn finalize(self) -> Sha256 {
        Sha256::from_bytes(self.inner.finalize().into())
    }
}

const BUF: usize = 1 << 20;

/// Stream a reader through SHA-256. Returns the digest and the number of bytes read.
pub fn hash_reader<R: Read>(mut r: R) -> Result<(Sha256, u64)> {
    let mut h = Sha256Hasher::new();
    let mut buf = vec![0u8; BUF];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let n = h.bytes_hashed();
    Ok((h.finalize(), n))
}

pub fn hash_file(path: &Path) -> Result<(Sha256, u64)> {
    let f = File::open(path).map_err(|e| Error::io(path, e))?;
    hash_reader(f).map_err(|e| match e {
        Error::Io { source, .. } => Error::io(path, source),
        other => other,
    })
}

/// Convert an HTTP `Content-MD5` header value (base64 of the 16 raw bytes) to lowercase hex.
pub fn md5_base64_to_hex(b64: &str) -> Result<String> {
    let raw = STANDARD
        .decode(b64.trim())
        .map_err(|e| Error::Parse(format!("invalid Content-MD5 {b64:?}: {e}")))?;
    if raw.len() != 16 {
        return Err(Error::Parse(format!(
            "Content-MD5 must decode to 16 bytes, got {}",
            raw.len()
        )));
    }
    Ok(hex::encode(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        let (h, n) = hash_reader(&b"abc"[..]).unwrap();
        assert_eq!(
            h.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(n, 3);
        let (h, n) = hash_reader(&b""[..]).unwrap();
        assert_eq!(
            h.as_str(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(n, 0);
    }

    #[test]
    fn incremental_equals_oneshot() {
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let (one, _) = hash_reader(&data[..]).unwrap();
        let mut h = Sha256Hasher::new();
        for c in data.chunks(777) {
            h.update(c);
        }
        assert_eq!(h.finalize(), one);
    }

    #[test]
    fn content_md5_header_conversion() {
        // Header observed on the official 1.26.66.1 Linux archive.
        assert_eq!(
            md5_base64_to_hex("x+Q8i0OvuYw7D6+CZmNk3A==").unwrap(),
            "c7e43c8b43afb98c3b0faf82666364dc"
        );
        assert!(md5_base64_to_hex("AAAA").is_err());
        assert!(md5_base64_to_hex("!!!").is_err());
    }
}
