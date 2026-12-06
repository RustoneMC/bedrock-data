use bedrock_data_core::{Architecture, Error, Result};
use object::{
    Endian, Endianness, Object, ObjectSection, elf,
    read::{
        ReadRef,
        elf::{Dyn, ElfFile, FileHeader, ProgramHeader, SectionHeader},
    },
};

use crate::{
    BinaryFormat, CodeHash, Confidence, ElfFacts, ImportInfo, Inference, InspectionReport,
    REPORT_SCHEMA_VERSION, RelocationSection, RelocationSummary, SectionInfo, SegmentInfo,
    util::{Ctx, lossy},
};

pub fn arch_of(a: object::Architecture) -> Architecture {
    match a {
        object::Architecture::X86_64 | object::Architecture::X86_64_X32 => Architecture::X86_64,
        object::Architecture::I386 => Architecture::X86,
        object::Architecture::Aarch64 => Architecture::Aarch64,
        object::Architecture::Arm => Architecture::Arm,
        _ => Architecture::Other,
    }
}

fn bad<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::InvalidBinary(format!("{what}: {e}"))
}

fn p_type_name(t: u32) -> String {
    match t {
        elf::PT_NULL => "NULL".into(),
        elf::PT_LOAD => "LOAD".into(),
        elf::PT_DYNAMIC => "DYNAMIC".into(),
        elf::PT_INTERP => "INTERP".into(),
        elf::PT_NOTE => "NOTE".into(),
        elf::PT_PHDR => "PHDR".into(),
        elf::PT_TLS => "TLS".into(),
        elf::PT_GNU_EH_FRAME => "GNU_EH_FRAME".into(),
        elf::PT_GNU_STACK => "GNU_STACK".into(),
        elf::PT_GNU_RELRO => "GNU_RELRO".into(),
        elf::PT_GNU_PROPERTY => "GNU_PROPERTY".into(),
        other => format!("0x{other:08x}"),
    }
}

fn p_flags_str(f: u32) -> String {
    format!(
        "{}{}{}",
        if f & elf::PF_R != 0 { 'R' } else { '-' },
        if f & elf::PF_W != 0 { 'W' } else { '-' },
        if f & elf::PF_X != 0 { 'X' } else { '-' }
    )
}

pub fn inspect<'d, Elf, R>(data: R, mut ctx: Ctx, format: BinaryFormat) -> Result<InspectionReport>
where
    Elf: FileHeader<Endian = Endianness>,
    R: ReadRef<'d>,
{
    let f = ElfFile::<Elf, R>::parse(data).map_err(bad("ELF parse"))?;
    let endian = f.endian();
    let header = f.elf_header();

    // Sections (+ hashes of every file-backed section).
    let mut sections = Vec::new();
    let mut relocs = RelocationSummary::default();
    let mut has_symtab = false;
    let mut has_debug = false;
    for s in f.sections() {
        let name = s.name().unwrap_or("<invalid>").to_string();
        let sh = s.elf_section_header();
        let sh_type = sh.sh_type(endian);
        let range = s.file_range();
        has_symtab |= sh_type == elf::SHT_SYMTAB;
        has_debug |= name.starts_with(".debug_") || name.starts_with(".zdebug_");
        if matches!(sh_type, elf::SHT_REL | elf::SHT_RELA | elf::SHT_RELR) {
            let entsize: u64 = sh.sh_entsize(endian).into();
            let size: u64 = sh.sh_size(endian).into();
            let entries = size.checked_div(entsize).unwrap_or(0);
            relocs.total_entries += entries;
            relocs.sections.push(RelocationSection {
                name: name.clone(),
                entries,
            });
        }
        let sha256 = range.and_then(|(o, sz)| ctx.hash_range(o, sz));
        sections.push(SectionInfo {
            name,
            kind: format!("{:?}", s.kind()).to_lowercase(),
            address: s.address(),
            size: s.size(),
            file_offset: range.map(|r| r.0),
            flags: sh.sh_flags(endian).into(),
            section_type: Some(sh_type),
            sha256,
        });
    }

    // Segments.
    let phdrs = f.elf_program_headers();
    let mut segments = Vec::new();
    let (mut interpreter, mut has_relro, mut stack_exec) = (None, false, None);
    for p in phdrs {
        let t = p.p_type(endian);
        let fl = p.p_flags(endian);
        let off: u64 = p.p_offset(endian).into();
        let filesz: u64 = p.p_filesz(endian).into();
        match t {
            elf::PT_INTERP => {
                if let Ok(b) = data.read_bytes_at(off, filesz) {
                    interpreter = Some(lossy(b.split(|c| *c == 0).next().unwrap_or(b)));
                }
            }
            elf::PT_GNU_RELRO => has_relro = true,
            elf::PT_GNU_STACK => stack_exec = Some(fl & elf::PF_X != 0),
            _ => {}
        }
        segments.push(SegmentInfo {
            kind: p_type_name(t),
            flags: p_flags_str(fl),
            virtual_address: p.p_vaddr(endian).into(),
            file_offset: off,
            file_size: filesz,
            memory_size: p.p_memsz(endian).into(),
        });
    }

    // Dynamic section: DT_NEEDED, SONAME, RPATH/RUNPATH, flags.
    let (mut deps, mut soname, mut rpath, mut runpath) = (Vec::new(), None, None, None);
    let (mut df1_pie, mut bind_now) = (false, false);
    if let Ok(table) = header.sections(endian, data) {
        for (idx, sh) in table.iter().enumerate() {
            if sh.sh_type(endian) != elf::SHT_DYNAMIC {
                continue;
            }
            let Ok(Some((dynamic, link))) = sh.dynamic(endian, data) else {
                continue;
            };
            let strings = table.strings(endian, data, link).ok();
            let _ = idx;
            for d in dynamic {
                let Some(tag) = d.tag32(endian) else { continue };
                let val: u64 = d.d_val(endian).into();
                let text = || {
                    d.is_string(endian)
                        .then(|| {
                            strings
                                .and_then(|s| u32::try_from(val).ok().and_then(|o| s.get(o).ok()))
                                .map(lossy)
                        })
                        .flatten()
                };
                match tag {
                    elf::DT_NEEDED => deps.extend(text()),
                    elf::DT_SONAME => soname = text(),
                    elf::DT_RPATH => rpath = text(),
                    elf::DT_RUNPATH => runpath = text(),
                    elf::DT_FLAGS_1 => {
                        df1_pie |= val & u64::from(elf::DF_1_PIE) != 0;
                        bind_now |= val & u64::from(elf::DF_1_NOW) != 0;
                    }
                    elf::DT_FLAGS => bind_now |= val & u64::from(elf::DF_BIND_NOW) != 0,
                    elf::DT_BIND_NOW => bind_now = true,
                    _ => {}
                }
            }
        }
    }
    deps.sort();
    deps.dedup();

    // Symbols.
    let mut imports: Vec<ImportInfo> = f
        .imports()
        .map_err(bad("imports"))?
        .into_iter()
        .map(|i| ImportInfo {
            library: None,
            name: lossy(i.name()),
        })
        .collect();
    imports.sort();
    imports.dedup();
    let mut exports: Vec<String> = f
        .exports()
        .map_err(bad("exports"))?
        .into_iter()
        .map(|e| lossy(e.name()))
        .collect();
    exports.sort();
    exports.dedup();

    // `.comment`
    let compiler_strings: Vec<String> = f
        .section_by_name(".comment")
        .and_then(|s| s.data().ok())
        .map(|d| {
            let mut v: Vec<String> = d
                .split(|c| *c == 0)
                .filter(|s| !s.is_empty())
                .map(lossy)
                .collect();
            v.dedup();
            v
        })
        .unwrap_or_default();

    let code_hash = sections.iter().find(|s| s.name == ".text").and_then(|s| {
        s.sha256.clone().map(|sha256| CodeHash {
            section: s.name.clone(),
            sha256,
        })
    });

    let e_type = header.e_type(endian);
    let file_type = match e_type {
        elf::ET_REL => "rel".to_string(),
        elf::ET_EXEC => "exec".into(),
        elf::ET_DYN => "dyn".into(),
        elf::ET_CORE => "core".into(),
        n => format!("other({n})"),
    };

    // Inferences, each with its evidence.
    let mut inferences = Vec::new();
    let pie = e_type == elf::ET_DYN && (df1_pie || interpreter.is_some());
    inferences.push(Inference {
        key: "pie".into(),
        value: pie.to_string(),
        basis: format!(
            "e_type={file_type}, DF_1_PIE={df1_pie}, PT_INTERP={}",
            interpreter.is_some()
        ),
        confidence: if df1_pie {
            Confidence::High
        } else {
            Confidence::Medium
        },
    });
    inferences.push(Inference {
        key: "stripped".into(),
        value: (!has_symtab).to_string(),
        basis: format!("has .symtab={has_symtab}; has .debug_* sections={has_debug}"),
        confidence: if has_symtab || has_debug {
            Confidence::Medium
        } else {
            Confidence::High
        },
    });
    if let Some(c) = compiler_strings.iter().find(|s| {
        let l = s.to_ascii_lowercase();
        l.contains("gcc") || l.contains("clang") || l.contains("rustc")
    }) {
        let l = c.to_ascii_lowercase();
        let vendor = if l.contains("clang") {
            "clang"
        } else if l.contains("rustc") {
            "rustc"
        } else {
            "gcc"
        };
        inferences.push(Inference {
            key: "compiler".into(),
            value: vendor.into(),
            basis: format!(".comment contains {c:?}"),
            confidence: Confidence::Medium,
        });
    }

    let facts = ElfFacts {
        file_type,
        os_abi: header.e_ident().os_abi,
        machine: header.e_machine(endian),
        interpreter,
        soname,
        rpath,
        runpath,
        df_1_pie: df1_pie,
        bind_now,
        has_relro_segment: has_relro,
        gnu_stack_executable: stack_exec,
        has_symtab,
        has_debug_sections: has_debug,
    };

    Ok(InspectionReport {
        schema_version: REPORT_SCHEMA_VERSION,
        inspector: format!("bedrock-data-inspect {}", bedrock_data_core::TOOL_VERSION),
        file_size: ctx.file_size,
        file_sha256: ctx.file_sha256.clone(),
        format,
        architecture: arch_of(f.architecture()),
        endianness: if endian.is_little_endian() {
            "little"
        } else {
            "big"
        }
        .into(),
        entry_point: f.entry(),
        build_id: f
            .build_id()
            .map_err(bad("build-id"))?
            .map(hex::encode_bytes),
        sections,
        segments,
        imports,
        exports,
        dependencies: deps,
        relocations: relocs,
        code_hash,
        compiler_strings,
        elf: Some(facts),
        pe: None,
        inferences,
    })
}

mod hex {
    pub fn encode_bytes(b: &[u8]) -> String {
        use std::fmt::Write;
        b.iter()
            .fold(String::with_capacity(b.len() * 2), |mut s, x| {
                let _ = write!(s, "{x:02x}");
                s
            })
    }
}
