use std::io::Write;

use sha2::Digest;

use super::*;

fn write_tmp(bytes: &[u8]) -> tempfile::NamedTempFile {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(bytes).unwrap();
    f.flush().unwrap();
    f
}

fn expect_invalid(bytes: &[u8]) {
    let f = write_tmp(bytes);
    match inspect_file(f.path()) {
        Err(Error::InvalidBinary(_)) => {}
        other => panic!(
            "expected InvalidBinary for {} bytes, got {other:?}",
            bytes.len()
        ),
    }
}

#[test]
fn rejects_empty_garbage_and_text() {
    expect_invalid(b"");
    expect_invalid(b"hello world, definitely not an executable");
    expect_invalid(&[0u8; 4096]);
    expect_invalid(&(0..255u8).cycle().take(10_000).collect::<Vec<_>>());
}

#[test]
fn rejects_truncated_elf() {
    // Valid ELF64 magic + class/endianness, then cut off.
    let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    b.extend([0u8; 8]);
    expect_invalid(&b);
    // Full-size header of zeros after the magic: section/program header offsets are bogus.
    let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
    b.extend(vec![0xffu8; 56]);
    expect_invalid(&b);
}

#[test]
fn rejects_truncated_pe() {
    let mut b = vec![b'M', b'Z'];
    b.extend(vec![0u8; 58]);
    b.extend(0x40u32.to_le_bytes()); // e_lfanew
    b.extend(b"PE\0\0"); // then nothing
    expect_invalid(&b);
}

#[test]
fn rejects_unsupported_kinds() {
    // Mach-O 64 magic.
    expect_invalid(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1, 3, 0, 0, 0, 2, 0, 0, 0]);
}

/// The test executable itself is a real ELF (Linux) or PE (Windows) file.
#[test]
fn inspects_a_real_executable() {
    let exe = std::env::current_exe().unwrap();
    let r = inspect_file(&exe).unwrap();
    assert_eq!(r.file_size, std::fs::metadata(&exe).unwrap().len());
    assert!(r.entry_point != 0);
    assert!(!r.sections.is_empty());
    assert!(r.code_hash.is_some());
    if cfg!(target_os = "linux") {
        assert!(matches!(
            r.format,
            BinaryFormat::Elf64 | BinaryFormat::Elf32
        ));
        assert!(r.elf.is_some() && r.pe.is_none());
        assert!(r.dependencies.iter().any(|d| d.contains("libc")));
        assert!(r.inference("pie").is_some());
        assert!(r.inference("stripped").is_some());
    } else if cfg!(target_os = "windows") {
        assert!(matches!(
            r.format,
            BinaryFormat::Pe32 | BinaryFormat::Pe32Plus
        ));
        assert!(r.pe.is_some() && r.elf.is_none());
    }
    // Section hashes are consistent with a recomputation from the file.
    let bytes = std::fs::read(&exe).unwrap();
    let text = r.sections.iter().find(|s| s.name == ".text").unwrap();
    let off = text.file_offset.unwrap() as usize;
    let expected: String = sha2::Sha256::digest(&bytes[off..off + text.size as usize])
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert_eq!(expected, text.sha256.clone().unwrap().to_string());
}

#[test]
fn inspection_is_deterministic() {
    let exe = std::env::current_exe().unwrap();
    assert_eq!(inspect_file(&exe).unwrap(), inspect_file(&exe).unwrap());
}

#[test]
fn diff_of_identical_reports_is_empty() {
    let r = inspect_file(&std::env::current_exe().unwrap()).unwrap();
    let d = diff_reports(&r, &r);
    assert!(d.identical_file);
    assert!(d.changes.is_empty(), "{:?}", d.changes);
    assert!(d.semantic_analysis.starts_with("not_performed"));
}

#[test]
fn diff_detects_structural_changes_without_classifying_them() {
    let a = inspect_file(&std::env::current_exe().unwrap()).unwrap();
    let mut b = a.clone();
    b.file_size += 10;
    b.entry_point += 0x10;
    b.build_id = Some("deadbeef".into());
    b.sections[1].size += 1;
    b.sections[1].sha256 = None;
    b.sections.pop();
    b.imports.push(ImportInfo {
        library: None,
        name: "brand_new_symbol".into(),
    });
    b.exports.clear();
    b.dependencies.push("libnew.so".into());
    if let Some(e) = &mut b.elf {
        e.df_1_pie = !e.df_1_pie;
    }
    b.file_sha256 = "00".repeat(32).parse().unwrap();
    let d = diff_reports(&a, &b);
    let cats: Vec<&str> = d.summary.by_category.keys().map(String::as_str).collect();
    for want in [
        "size",
        "entry_point",
        "build_id",
        "sections",
        "imports",
        "dependencies",
    ] {
        assert!(cats.contains(&want), "missing category {want}: {cats:?}");
    }
    assert!(d.changes.iter().any(|c| c.category == "imports"
        && c.kind == ChangeKind::Added
        && c.key == "brand_new_symbol"));
    assert!(!d.identical_file);
    // The report never claims behavioural/ABI significance.
    let json = serde_json::to_string(&d).unwrap();
    assert!(!json.contains("abi_break") && !json.contains("behavior_change"));
}
