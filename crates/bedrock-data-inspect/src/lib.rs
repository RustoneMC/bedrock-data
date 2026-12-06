//! Static binary inspection. Executables are parsed, never executed.
//!
//! Everything in [`InspectionReport`] outside the `inferences` list is read directly
//! from file headers or computed from file bytes. Anything that is an interpretation
//! (e.g. "this binary is stripped", "built with GCC") is listed in `inferences`
//! together with the evidence it is based on.

mod diff;
mod elf;
mod model;
mod pe;
mod util;

pub use diff::{Change, ChangeKind, DiffReport, DiffSummary, diff_reports};
pub use model::*;

use std::{fs::File, path::Path};

use bedrock_data_core::{Error, Result};
use object::{FileKind, read::ReadCache};

pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Inspect an ELF or PE executable on disk without running it.
pub fn inspect_file(path: &Path) -> Result<InspectionReport> {
    let file = File::open(path).map_err(|e| Error::io(path, e))?;
    let file_size = file.metadata().map_err(|e| Error::io(path, e))?.len();
    if file_size == 0 {
        return Err(Error::InvalidBinary("file is empty".into()));
    }
    let (file_sha256, _) = bedrock_data_integrity_hash(path)?;
    let cache = ReadCache::new(file);
    let kind = FileKind::parse(&cache)
        .map_err(|e| Error::InvalidBinary(format!("not a recognised executable: {e}")))?;
    let raw = File::open(path).map_err(|e| Error::io(path, e))?;
    let ctx = util::Ctx {
        raw,
        file_size,
        file_sha256,
    };
    match kind {
        FileKind::Elf32 => elf::inspect::<object::elf::FileHeader32<object::Endianness>, _>(
            &cache,
            ctx,
            BinaryFormat::Elf32,
        ),
        FileKind::Elf64 => elf::inspect::<object::elf::FileHeader64<object::Endianness>, _>(
            &cache,
            ctx,
            BinaryFormat::Elf64,
        ),
        FileKind::Pe32 => {
            pe::inspect::<object::pe::ImageNtHeaders32, _>(&cache, ctx, BinaryFormat::Pe32)
        }
        FileKind::Pe64 => {
            pe::inspect::<object::pe::ImageNtHeaders64, _>(&cache, ctx, BinaryFormat::Pe32Plus)
        }
        other => Err(Error::InvalidBinary(format!(
            "unsupported executable kind {other:?} (only ELF and PE are supported)"
        ))),
    }
}

fn bedrock_data_integrity_hash(path: &Path) -> Result<(bedrock_data_core::Sha256, u64)> {
    util::hash_file(path)
}

#[cfg(test)]
mod tests;
