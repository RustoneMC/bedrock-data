use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::InspectionReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub category: String,
    pub kind: ChangeKind,
    pub key: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub total: usize,
    pub by_category: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub schema_version: u32,
    pub old_sha256: String,
    pub new_sha256: String,
    pub identical_file: bool,
    pub changes: Vec<Change>,
    pub summary: DiffSummary,
    /// Always states what this report is NOT.
    pub scope: String,
    pub semantic_analysis: String,
}

fn push(
    out: &mut Vec<Change>,
    category: &str,
    key: &str,
    old: Option<String>,
    new: Option<String>,
) {
    let kind = match (&old, &new) {
        (None, Some(_)) => ChangeKind::Added,
        (Some(_), None) => ChangeKind::Removed,
        _ => ChangeKind::Changed,
    };
    out.push(Change {
        category: category.into(),
        kind,
        key: key.into(),
        old,
        new,
    });
}

fn scalar<T: ToString + PartialEq>(out: &mut Vec<Change>, cat: &str, key: &str, a: &T, b: &T) {
    if a != b {
        push(out, cat, key, Some(a.to_string()), Some(b.to_string()));
    }
}

fn opt<T: ToString + PartialEq>(
    out: &mut Vec<Change>,
    cat: &str,
    key: &str,
    a: &Option<T>,
    b: &Option<T>,
) {
    if a != b {
        push(
            out,
            cat,
            key,
            a.as_ref().map(ToString::to_string),
            b.as_ref().map(ToString::to_string),
        );
    }
}

fn set_diff(
    out: &mut Vec<Change>,
    cat: &str,
    a: impl IntoIterator<Item = String>,
    b: impl IntoIterator<Item = String>,
) {
    let a: BTreeSet<String> = a.into_iter().collect();
    let b: BTreeSet<String> = b.into_iter().collect();
    for k in a.difference(&b) {
        push(out, cat, k, Some(k.clone()), None);
    }
    for k in b.difference(&a) {
        push(out, cat, k, None, Some(k.clone()));
    }
}

/// Structural comparison of two inspection reports.
///
/// The result lists *observable differences*. It deliberately does not classify them as
/// behavioural changes or ABI breaks: a differing hash only proves the bytes differ.
pub fn diff_reports(old: &InspectionReport, new: &InspectionReport) -> DiffReport {
    let mut c = Vec::new();

    scalar(&mut c, "size", "file_size", &old.file_size, &new.file_size);
    scalar(
        &mut c,
        "format",
        "format",
        &format!("{:?}", old.format),
        &format!("{:?}", new.format),
    );
    scalar(
        &mut c,
        "format",
        "architecture",
        &old.architecture.to_string(),
        &new.architecture.to_string(),
    );
    scalar(
        &mut c,
        "format",
        "endianness",
        &old.endianness,
        &new.endianness,
    );
    scalar(
        &mut c,
        "entry_point",
        "entry_point",
        &format!("{:#x}", old.entry_point),
        &format!("{:#x}", new.entry_point),
    );
    opt(&mut c, "build_id", "build_id", &old.build_id, &new.build_id);

    // Sections by name.
    fn by_name(r: &InspectionReport) -> BTreeMap<&str, &crate::SectionInfo> {
        r.sections.iter().map(|s| (s.name.as_str(), s)).collect()
    }
    let (os, ns) = (by_name(old), by_name(new));
    for (name, a) in &os {
        match ns.get(name) {
            None => push(
                &mut c,
                "sections",
                name,
                Some(format!("size {}", a.size)),
                None,
            ),
            Some(b) => {
                scalar(
                    &mut c,
                    "sections",
                    &format!("{name}.size"),
                    &a.size,
                    &b.size,
                );
                scalar(
                    &mut c,
                    "sections",
                    &format!("{name}.address"),
                    &format!("{:#x}", a.address),
                    &format!("{:#x}", b.address),
                );
                scalar(
                    &mut c,
                    "sections",
                    &format!("{name}.flags"),
                    &format!("{:#x}", a.flags),
                    &format!("{:#x}", b.flags),
                );
                opt(&mut c, "section_hashes", name, &a.sha256, &b.sha256);
            }
        }
    }
    for (name, b) in &ns {
        if !os.contains_key(name) {
            push(
                &mut c,
                "sections",
                name,
                None,
                Some(format!("size {}", b.size)),
            );
        }
    }
    let code = |r: &InspectionReport| {
        r.code_hash
            .as_ref()
            .map(|h| format!("{}:{}", h.section, h.sha256))
    };
    opt(
        &mut c,
        "section_hashes",
        "code_section",
        &code(old),
        &code(new),
    );

    set_diff(
        &mut c,
        "imports",
        old.imports.iter().map(|i| {
            format!(
                "{}{}",
                i.library
                    .as_deref()
                    .map(|l| format!("{l}!"))
                    .unwrap_or_default(),
                i.name
            )
        }),
        new.imports.iter().map(|i| {
            format!(
                "{}{}",
                i.library
                    .as_deref()
                    .map(|l| format!("{l}!"))
                    .unwrap_or_default(),
                i.name
            )
        }),
    );
    set_diff(
        &mut c,
        "exports",
        old.exports.iter().cloned(),
        new.exports.iter().cloned(),
    );
    set_diff(
        &mut c,
        "dependencies",
        old.dependencies.iter().cloned(),
        new.dependencies.iter().cloned(),
    );
    set_diff(
        &mut c,
        "compiler_strings",
        old.compiler_strings.iter().cloned(),
        new.compiler_strings.iter().cloned(),
    );
    scalar(
        &mut c,
        "relocations",
        "total_entries",
        &old.relocations.total_entries,
        &new.relocations.total_entries,
    );

    // Segments by (kind, index-within-kind).
    let seg = |r: &InspectionReport| -> BTreeMap<String, String> {
        let mut n: BTreeMap<&str, usize> = BTreeMap::new();
        r.segments
            .iter()
            .map(|s| {
                let i = n.entry(&s.kind).or_default();
                let k = format!("{}#{}", s.kind, i);
                *i += 1;
                (
                    k,
                    format!(
                        "flags={} filesz={} memsz={}",
                        s.flags, s.file_size, s.memory_size
                    ),
                )
            })
            .collect()
    };
    let (sa, sb) = (seg(old), seg(new));
    for (k, a) in &sa {
        match sb.get(k) {
            None => push(&mut c, "segments", k, Some(a.clone()), None),
            Some(b) if a != b => push(&mut c, "segments", k, Some(a.clone()), Some(b.clone())),
            _ => {}
        }
    }
    for (k, b) in &sb {
        if !sa.contains_key(k) {
            push(&mut c, "segments", k, None, Some(b.clone()));
        }
    }

    // Format-specific characteristics.
    if let (Some(a), Some(b)) = (&old.elf, &new.elf) {
        scalar(
            &mut c,
            "elf_characteristics",
            "file_type",
            &a.file_type,
            &b.file_type,
        );
        opt(
            &mut c,
            "elf_characteristics",
            "interpreter",
            &a.interpreter,
            &b.interpreter,
        );
        opt(
            &mut c,
            "elf_characteristics",
            "soname",
            &a.soname,
            &b.soname,
        );
        opt(&mut c, "elf_characteristics", "rpath", &a.rpath, &b.rpath);
        opt(
            &mut c,
            "elf_characteristics",
            "runpath",
            &a.runpath,
            &b.runpath,
        );
        scalar(
            &mut c,
            "elf_characteristics",
            "df_1_pie",
            &a.df_1_pie,
            &b.df_1_pie,
        );
        scalar(
            &mut c,
            "elf_characteristics",
            "bind_now",
            &a.bind_now,
            &b.bind_now,
        );
        scalar(
            &mut c,
            "elf_characteristics",
            "has_relro_segment",
            &a.has_relro_segment,
            &b.has_relro_segment,
        );
        scalar(
            &mut c,
            "elf_characteristics",
            "has_symtab",
            &a.has_symtab,
            &b.has_symtab,
        );
        scalar(
            &mut c,
            "elf_characteristics",
            "has_debug_sections",
            &a.has_debug_sections,
            &b.has_debug_sections,
        );
        opt(
            &mut c,
            "elf_characteristics",
            "gnu_stack_executable",
            &a.gnu_stack_executable,
            &b.gnu_stack_executable,
        );
    } else if old.elf.is_some() != new.elf.is_some() {
        push(
            &mut c,
            "format",
            "container",
            Some(format!("{:?}", old.format)),
            Some(format!("{:?}", new.format)),
        );
    }
    if let (Some(a), Some(b)) = (&old.pe, &new.pe) {
        scalar(
            &mut c,
            "pe_characteristics",
            "image_base",
            &format!("{:#x}", a.image_base),
            &format!("{:#x}", b.image_base),
        );
        scalar(
            &mut c,
            "pe_characteristics",
            "subsystem",
            &a.subsystem,
            &b.subsystem,
        );
        scalar(
            &mut c,
            "pe_characteristics",
            "dll_characteristics",
            &format!("{:#x}", a.dll_characteristics),
            &format!("{:#x}", b.dll_characteristics),
        );
        scalar(
            &mut c,
            "pe_characteristics",
            "linker_version",
            &a.linker_version,
            &b.linker_version,
        );
        scalar(
            &mut c,
            "pe_characteristics",
            "size_of_image",
            &a.size_of_image,
            &b.size_of_image,
        );
        scalar(
            &mut c,
            "pe_characteristics",
            "time_date_stamp",
            &a.time_date_stamp,
            &b.time_date_stamp,
        );
        let pdb = |p: &Option<crate::PdbInfo>| {
            p.as_ref()
                .map(|p| format!("{} {}-{}", p.path, p.guid, p.age))
        };
        opt(
            &mut c,
            "pe_characteristics",
            "pdb",
            &pdb(&a.pdb),
            &pdb(&b.pdb),
        );
    }

    c.sort_by(|a, b| (&a.category, &a.key).cmp(&(&b.category, &b.key)));
    let mut summary = DiffSummary {
        total: c.len(),
        ..Default::default()
    };
    for ch in &c {
        *summary.by_category.entry(ch.category.clone()).or_default() += 1;
    }
    DiffReport {
        schema_version: 1,
        old_sha256: old.file_sha256.to_string(),
        new_sha256: new.file_sha256.to_string(),
        identical_file: old.file_sha256 == new.file_sha256,
        changes: c,
        summary,
        scope: "structural comparison of file headers, sections, symbols and hashes only; \
                differences are not classified as behavioural or ABI changes"
            .into(),
        semantic_analysis: "not_performed (planned: Rustone Foundation function-level analysis)"
            .into(),
    }
}
