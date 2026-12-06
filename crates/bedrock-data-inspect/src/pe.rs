use bedrock_data_core::{Error, Result};
use object::{
    LittleEndian as LE, Object, ObjectSection, pe,
    read::{
        ReadRef,
        pe::{ImageNtHeaders, ImageOptionalHeader, PeFile},
    },
};

use crate::{
    BinaryFormat, CodeHash, Confidence, ImportInfo, Inference, InspectionReport, PdbInfo, PeFacts,
    REPORT_SCHEMA_VERSION, RelocationSection, RelocationSummary, SectionInfo,
    elf::arch_of,
    util::{Ctx, lossy},
};

fn bad<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> Error + '_ {
    move |e| Error::InvalidBinary(format!("{what}: {e}"))
}

pub fn inspect<'d, Pe, R>(data: R, mut ctx: Ctx, format: BinaryFormat) -> Result<InspectionReport>
where
    Pe: ImageNtHeaders,
    R: ReadRef<'d>,
{
    let f = PeFile::<Pe, R>::parse(data).map_err(bad("PE parse"))?;
    let nt = f.nt_headers();
    let fh = nt.file_header();
    let oh = nt.optional_header();
    let image_base = oh.image_base();

    let mut sections = Vec::new();
    for s in f.sections() {
        let range = s.file_range();
        let characteristics = match s.flags() {
            object::SectionFlags::Coff { characteristics } => u64::from(characteristics),
            _ => 0,
        };
        sections.push(SectionInfo {
            name: s.name().unwrap_or("<invalid>").to_string(),
            kind: format!("{:?}", s.kind()).to_lowercase(),
            address: s.address(),
            size: s.size(),
            file_offset: range.map(|r| r.0),
            flags: characteristics,
            section_type: None,
            sha256: range.and_then(|(o, sz)| ctx.hash_range(o, sz)),
        });
    }

    let mut imports: Vec<ImportInfo> = f
        .imports()
        .map_err(bad("imports"))?
        .into_iter()
        .map(|i| ImportInfo {
            library: Some(lossy(i.library())),
            name: lossy(i.name()),
        })
        .collect();
    imports.sort();
    imports.dedup();
    let mut deps: Vec<String> = imports.iter().filter_map(|i| i.library.clone()).collect();
    deps.sort_by_key(|d| d.to_ascii_lowercase());
    deps.dedup_by_key(|d| d.to_ascii_lowercase());
    let mut exports: Vec<String> = f
        .exports()
        .map_err(bad("exports"))?
        .into_iter()
        .map(|e| lossy(e.name()))
        .collect();
    exports.sort();
    exports.dedup();

    // Base relocation directory size (bytes -> not an entry count; reported as table size / 2
    // would be misleading, so only the directory byte size is exposed as one pseudo-entry set).
    let mut relocs = RelocationSummary::default();
    if let Some(dir) = f
        .data_directories()
        .get(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
    {
        let size = u64::from(dir.size.get(LE));
        if size > 0 {
            relocs.sections.push(RelocationSection {
                name: ".reloc(directory bytes)".into(),
                entries: size,
            });
            relocs.total_entries = size;
        }
    }

    let pdb = f.pdb_info().map_err(bad("CodeView"))?.map(|cv| PdbInfo {
        path: lossy(cv.path()),
        guid: cv.guid().iter().map(|b| format!("{b:02x}")).collect(),
        age: cv.age(),
    });
    let build_id = pdb.as_ref().map(|p| format!("{}-{}", p.guid, p.age));

    let dll = oh.dll_characteristics();
    let facts = PeFacts {
        machine: fh.machine.get(LE),
        image_base,
        entry_rva: u64::from(oh.address_of_entry_point()),
        subsystem: oh.subsystem(),
        characteristics: fh.characteristics.get(LE),
        dll_characteristics: dll,
        time_date_stamp: fh.time_date_stamp.get(LE),
        size_of_image: oh.size_of_image(),
        linker_version: format!(
            "{}.{}",
            oh.major_linker_version(),
            oh.minor_linker_version()
        ),
        aslr: dll & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
        high_entropy_va: dll & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA != 0,
        nx_compat: dll & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
        control_flow_guard: dll & pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF != 0,
        pdb,
    };

    let code_hash = sections
        .iter()
        .find(|s| s.name == ".text")
        .or_else(|| sections.iter().find(|s| s.kind == "text"))
        .and_then(|s| {
            s.sha256.clone().map(|sha256| CodeHash {
                section: s.name.clone(),
                sha256,
            })
        });

    let mut inferences = Vec::new();
    inferences.push(Inference {
        key: "linker".into(),
        value: format!("MSVC-compatible linker {}", facts.linker_version),
        basis: "OptionalHeader MajorLinkerVersion/MinorLinkerVersion; these fields are also set by other linkers".into(),
        confidence: Confidence::Low,
    });

    Ok(InspectionReport {
        schema_version: REPORT_SCHEMA_VERSION,
        inspector: format!("bedrock-data-inspect {}", bedrock_data_core::TOOL_VERSION),
        file_size: ctx.file_size,
        file_sha256: ctx.file_sha256.clone(),
        format,
        architecture: arch_of(f.architecture()),
        endianness: "little".into(),
        entry_point: f.entry(),
        build_id,
        sections,
        segments: vec![],
        imports,
        exports,
        dependencies: deps,
        relocations: relocs,
        code_hash,
        compiler_strings: vec![],
        elf: None,
        pe: Some(facts),
        inferences,
    })
}
