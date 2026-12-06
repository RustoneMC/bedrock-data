use bedrock_data_core::{Architecture, Sha256};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe32Plus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub kind: String,
    /// Virtual address (ELF `sh_addr`; PE: image base + RVA).
    pub address: u64,
    pub size: u64,
    pub file_offset: Option<u64>,
    /// ELF `sh_flags` / PE section `Characteristics`.
    pub flags: u64,
    /// ELF `sh_type`; absent for PE.
    pub section_type: Option<u32>,
    /// SHA-256 of the raw bytes of the section as stored in the file, when file-backed.
    pub sha256: Option<Sha256>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentInfo {
    pub kind: String,
    pub flags: String,
    pub virtual_address: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub memory_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ImportInfo {
    /// Library name when the format records it (PE). ELF dynamic symbols carry none.
    pub library: Option<String>,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationSection {
    pub name: String,
    pub entries: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelocationSummary {
    /// ELF `SHT_REL`/`SHT_RELA`/`SHT_RELR` tables and the PE base relocation directory.
    /// `entries` counts table entries; `SHT_RELR` entries are packed bitmaps, so they
    /// are not one-to-one with relocations.
    pub sections: Vec<RelocationSection>,
    pub total_entries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeHash {
    pub section: String,
    pub sha256: Sha256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfFacts {
    /// `rel`, `exec`, `dyn`, `core` or `other(N)`.
    pub file_type: String,
    pub os_abi: u8,
    pub machine: u16,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub rpath: Option<String>,
    pub runpath: Option<String>,
    /// `DT_FLAGS_1` contains `DF_1_PIE`.
    pub df_1_pie: bool,
    pub bind_now: bool,
    pub has_relro_segment: bool,
    /// `PT_GNU_STACK` requests an executable stack (None when the header is absent).
    pub gnu_stack_executable: Option<bool>,
    pub has_symtab: bool,
    pub has_debug_sections: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdbInfo {
    pub path: String,
    /// 16 raw GUID bytes in file order, hex.
    pub guid: String,
    pub age: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFacts {
    pub machine: u16,
    pub image_base: u64,
    pub entry_rva: u64,
    pub subsystem: u16,
    pub characteristics: u16,
    pub dll_characteristics: u16,
    pub time_date_stamp: u32,
    pub size_of_image: u32,
    pub linker_version: String,
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub nx_compat: bool,
    pub control_flow_guard: bool,
    pub pdb: Option<PdbInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// An interpretation, as opposed to a header fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inference {
    pub key: String,
    pub value: String,
    pub basis: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReport {
    pub schema_version: u32,
    pub inspector: String,
    pub file_size: u64,
    pub file_sha256: Sha256,
    pub format: BinaryFormat,
    pub architecture: Architecture,
    /// `little` or `big`.
    pub endianness: String,
    pub entry_point: u64,
    /// ELF GNU build-id note, or PE CodeView `<guid>-<age>`.
    pub build_id: Option<String>,
    pub sections: Vec<SectionInfo>,
    pub segments: Vec<SegmentInfo>,
    /// Sorted, de-duplicated.
    pub imports: Vec<ImportInfo>,
    /// Sorted, de-duplicated.
    pub exports: Vec<String>,
    /// ELF `DT_NEEDED` / PE imported DLLs, sorted.
    pub dependencies: Vec<String>,
    pub relocations: RelocationSummary,
    /// SHA-256 of the main code section (`.text`).
    pub code_hash: Option<CodeHash>,
    /// Raw strings found in `.comment` (ELF). These are facts about the file's text;
    /// what they imply about the compiler is in `inferences`.
    pub compiler_strings: Vec<String>,
    pub elf: Option<ElfFacts>,
    pub pe: Option<PeFacts>,
    pub inferences: Vec<Inference>,
}

impl InspectionReport {
    pub fn inference(&self, key: &str) -> Option<&Inference> {
        self.inferences.iter().find(|i| i.key == key)
    }
}
