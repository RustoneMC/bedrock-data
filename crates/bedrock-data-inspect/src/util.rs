use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use bedrock_data_core::{Error, Result, Sha256};
use sha2::{Digest, Sha256 as Hasher};

pub struct Ctx {
    pub raw: File,
    pub file_size: u64,
    pub file_sha256: Sha256,
}

pub fn hash_file(path: &Path) -> Result<(Sha256, u64)> {
    let mut f = File::open(path).map_err(|e| Error::io(path, e))?;
    hash_stream(&mut f, u64::MAX).map_err(|e| Error::io(path, e))
}

fn hash_stream<R: Read>(r: &mut R, limit: u64) -> std::io::Result<(Sha256, u64)> {
    let mut h = Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    while total < limit {
        let want = buf
            .len()
            .min((limit - total).min(usize::MAX as u64) as usize);
        let n = r.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((Sha256::from_bytes(h.finalize().into()), total))
}

impl Ctx {
    /// SHA-256 of `size` bytes at `offset`; `None` if the range lies outside the file.
    pub fn hash_range(&mut self, offset: u64, size: u64) -> Option<Sha256> {
        if offset.checked_add(size)? > self.file_size {
            return None;
        }
        self.raw.seek(SeekFrom::Start(offset)).ok()?;
        let (h, n) = hash_stream(&mut self.raw, size).ok()?;
        (n == size).then_some(h)
    }
}

pub fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}
