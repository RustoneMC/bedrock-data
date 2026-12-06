use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

use bedrock_data_core::{Error, Result, Sha256};
use sha2::{Digest, Sha256 as Sha2};
use zip::ZipArchive;

/// Bounds that make hostile archives fail instead of exhausting disk, memory or inodes.
#[derive(Debug, Clone)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_size: u64,
    pub max_total_size: u64,
    /// Maximum uncompressed/compressed ratio for entries above `ratio_floor` bytes.
    pub max_ratio: u64,
    pub ratio_floor: u64,
    pub max_path_len: usize,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: 20_000,
            max_entry_size: 2 << 30,
            max_total_size: 4 << 30,
            max_ratio: 200,
            ratio_floor: 1 << 20,
            max_path_len: 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntryInfo {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
}

fn unsafe_zip(msg: impl Into<String>) -> Error {
    Error::UnsafeArchive(msg.into())
}

fn open(path: &Path) -> Result<ZipArchive<File>> {
    let f = File::open(path).map_err(|e| Error::io(path, e))?;
    ZipArchive::new(f).map_err(|e| unsafe_zip(format!("not a readable ZIP archive: {e}")))
}

/// Validate an entry name. Returns the sanitised relative path.
fn safe_relative(name: &str, limits: &ZipLimits) -> Result<PathBuf> {
    if name.is_empty() || name.len() > limits.max_path_len {
        return Err(unsafe_zip(format!(
            "entry name has invalid length: {name:?}"
        )));
    }
    if name.contains('\0') || name.contains('\\') {
        return Err(unsafe_zip(format!(
            "entry name contains NUL or backslash: {name:?}"
        )));
    }
    let p = Path::new(name);
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => {
                // Reject drive letters / alternate data streams on Windows hosts.
                if s.to_string_lossy().contains(':') {
                    return Err(unsafe_zip(format!(
                        "entry name has a ':' component: {name:?}"
                    )));
                }
                out.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(unsafe_zip(format!(
                    "path traversal or absolute path: {name:?}"
                )));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(unsafe_zip(format!(
            "entry name is empty after normalisation: {name:?}"
        )));
    }
    Ok(out)
}

/// Validate the whole central directory without extracting anything.
pub fn inspect_zip(path: &Path, limits: &ZipLimits) -> Result<Vec<ZipEntryInfo>> {
    let mut z = open(path)?;
    validate(&mut z, limits)
}

fn validate(z: &mut ZipArchive<File>, limits: &ZipLimits) -> Result<Vec<ZipEntryInfo>> {
    if z.len() > limits.max_entries {
        return Err(unsafe_zip(format!(
            "{} entries exceeds the limit of {}",
            z.len(),
            limits.max_entries
        )));
    }
    let mut seen = HashSet::new();
    let mut total: u64 = 0;
    let mut out = Vec::with_capacity(z.len());
    for i in 0..z.len() {
        let e = z
            .by_index_raw(i)
            .map_err(|e| unsafe_zip(format!("corrupt entry #{i}: {e}")))?;
        let name = e.name().to_string();
        let rel = safe_relative(&name, limits)?;
        if let Some(mode) = e.unix_mode()
            && mode & 0o170000 != 0o100000
            && mode & 0o170000 != 0o040000
            && mode & 0o170000 != 0
        {
            return Err(unsafe_zip(format!(
                "entry {name:?} is a symlink or special file"
            )));
        }
        if e.encrypted() {
            return Err(unsafe_zip(format!("entry {name:?} is encrypted")));
        }
        if !seen.insert(rel.to_string_lossy().to_lowercase()) {
            return Err(unsafe_zip(format!(
                "duplicate entry (case-insensitive): {name:?}"
            )));
        }
        let (size, csize) = (e.size(), e.compressed_size());
        if size > limits.max_entry_size {
            return Err(unsafe_zip(format!(
                "entry {name:?} declares {size} bytes, above the per-entry limit"
            )));
        }
        if size > limits.ratio_floor && size / csize.max(1) > limits.max_ratio {
            return Err(unsafe_zip(format!(
                "entry {name:?} has a suspicious compression ratio ({size}/{csize})"
            )));
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| unsafe_zip("total size overflow"))?;
        if total > limits.max_total_size {
            return Err(unsafe_zip(format!(
                "archive expands beyond {} bytes",
                limits.max_total_size
            )));
        }
        out.push(ZipEntryInfo {
            name,
            size,
            compressed_size: csize,
            is_dir: e.is_dir(),
        });
    }
    Ok(out)
}

/// Copy at most `declared` bytes, failing if the stream produces more (a lying header).
fn copy_bounded<R: Read, W: Write>(mut r: R, w: &mut W, declared: u64) -> Result<(u64, Sha256)> {
    let mut hasher = Sha2::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = r
            .read(&mut buf)
            .map_err(|e| unsafe_zip(format!("corrupt entry data (CRC/inflate failure): {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > declared {
            return Err(unsafe_zip("entry inflates beyond its declared size"));
        }
        hasher.update(&buf[..n]);
        w.write_all(&buf[..n])?;
    }
    if total != declared {
        return Err(unsafe_zip(format!(
            "entry is {total} bytes but declares {declared}"
        )));
    }
    Ok((total, Sha256::from_bytes(hasher.finalize().into())))
}

/// Extract exactly one regular-file entry to `dest` (atomic: temp file + rename).
/// The whole archive is validated first. `dest`'s parent must exist. Returns size and SHA-256.
pub fn extract_entry(
    zip_path: &Path,
    entry_name: &str,
    dest: &Path,
    limits: &ZipLimits,
) -> Result<(u64, Sha256)> {
    let mut z = open(zip_path)?;
    let infos = validate(&mut z, limits)?;
    let info = infos
        .iter()
        .find(|i| i.name == entry_name)
        .ok_or_else(|| Error::NotFound(format!("{entry_name} in {}", zip_path.display())))?;
    if info.is_dir {
        return Err(unsafe_zip(format!("{entry_name} is a directory")));
    }
    let idx = z
        .index_for_name(entry_name)
        .ok_or_else(|| Error::NotFound(entry_name.into()))?;
    let entry = z
        .by_index(idx)
        .map_err(|e| unsafe_zip(format!("cannot open {entry_name}: {e}")))?;
    let tmp = dest.with_extension("extracting");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| Error::io(&tmp, e))?;
    let res = copy_bounded(entry, &mut f, info.size);
    let res = res.and_then(|r| {
        f.sync_all()?;
        Ok(r)
    });
    drop(f);
    match res {
        Ok(r) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                    .map_err(|e| Error::io(&tmp, e))?;
            }
            fs::rename(&tmp, dest).map_err(|e| Error::io(dest, e))?;
            Ok(r)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Extract the whole archive into `dest_dir`, which must be absent or empty.
/// Never overwrites (`create_new`), never follows or creates symlinks.
pub fn extract_all(zip_path: &Path, dest_dir: &Path, limits: &ZipLimits) -> Result<u64> {
    let mut z = open(zip_path)?;
    let infos = validate(&mut z, limits)?;
    fs::create_dir_all(dest_dir).map_err(|e| Error::io(dest_dir, e))?;
    if fs::read_dir(dest_dir)
        .map_err(|e| Error::io(dest_dir, e))?
        .next()
        .is_some()
    {
        return Err(Error::Other(format!("{} is not empty", dest_dir.display())));
    }
    let mut written = 0;
    for (i, info) in infos.iter().enumerate() {
        let target = dest_dir.join(safe_relative(&info.name, limits)?);
        if info.is_dir {
            fs::create_dir_all(&target).map_err(|e| Error::io(&target, e))?;
            continue;
        }
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).map_err(|e| Error::io(p, e))?;
        }
        let entry = z
            .by_index(i)
            .map_err(|e| unsafe_zip(format!("cannot open {}: {e}", info.name)))?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|e| Error::io(&target, e))?;
        written += copy_bounded(entry, &mut f, info.size)?.0;
    }
    Ok(written)
}
