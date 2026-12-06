//! `bedrock-data` command line interface.

mod bench;
mod cmd;
mod ingest;
mod output;

use std::{path::PathBuf, process::ExitCode};

use bedrock_data_core::{Platform, ReleaseChannel};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "bedrock-data",
    version,
    about = "Verified release intelligence for Minecraft Bedrock Dedicated Server"
)]
pub struct Cli {
    /// Registry directory.
    #[arg(
        long,
        global = true,
        default_value = "registry",
        env = "BEDROCK_DATA_REGISTRY"
    )]
    pub registry: PathBuf,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,
    /// Download cache (proprietary archives and executables are only ever stored here, never in the registry).
    #[arg(long, global = true, env = "BEDROCK_DATA_CACHE")]
    pub cache_dir: Option<PathBuf>,
    /// Network timeout in seconds (connect and per-read idle).
    #[arg(long, global = true, default_value_t = 30)]
    pub timeout: u64,
    /// Ed25519 private key file used to sign newly recorded manifests. Without it manifests are explicitly unsigned.
    #[arg(long, global = true, env = "RUSTONE_SIGNING_KEY")]
    pub sign_key: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Query official sources for releases and record what was observed (metadata only, no downloads).
    Discover {
        /// Skip the HEAD probe of each URL.
        #[arg(long)]
        no_probe: bool,
        /// Do not re-probe known URLs that are no longer listed.
        #[arg(long)]
        no_recheck: bool,
        /// Show what would change without writing to the registry.
        #[arg(long)]
        dry_run: bool,
        /// Extra operator-supplied release list (JSON).
        #[arg(long)]
        static_file: Option<PathBuf>,
        /// Write a Markdown report of the changes.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// List releases known to the registry.
    List {
        #[arg(long)]
        channel: Option<ReleaseChannel>,
    },
    /// Show the latest version of a channel.
    Latest {
        #[arg(long)]
        channel: ReleaseChannel,
        #[arg(long)]
        platform: Option<Platform>,
    },
    /// Download an official archive, verify it, inspect the executable and record the build.
    Download {
        #[arg(long)]
        version: String,
        #[arg(long)]
        platform: Platform,
        #[arg(long)]
        channel: Option<ReleaseChannel>,
        /// Also extract the whole archive here (directory must be empty).
        #[arg(long)]
        extract_dir: Option<PathBuf>,
        /// Do not write to the registry.
        #[arg(long)]
        no_record: bool,
    },
    /// Statically analyse an ELF/PE executable. It is never executed.
    Inspect { path: PathBuf },
    /// Check an executable against the registry (hash, build id, section hashes, signature, compatibility).
    Verify { path: PathBuf },
    /// Compare two builds. Each side is a binary path, a manifest .json, a hash prefix or `version[:platform]`.
    Diff { old: String, new: String },
    /// Discover, then download and record the newest build of each channel/platform that is not recorded yet.
    Sync {
        /// Only discover; list what would be ingested.
        #[arg(long)]
        no_download: bool,
    },
    /// Registry maintenance.
    #[command(subcommand)]
    Registry(RegistryCmd),
    /// Compatibility registry (separate from build manifests).
    #[command(subcommand)]
    Compat(CompatCmd),
    /// Generate an Ed25519 signing key. The private key is written to --out and must never be committed.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// Also add the public key to registry/keys/trusted.json.
        #[arg(long)]
        trust: bool,
    },
    /// Sign unsigned build manifests (needs --sign-key).
    Sign {
        /// Build reference; omit with --all.
        reference: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Measure hashing throughput, inspection time, registry read time, memory and manifest sizes.
    Bench {
        /// Binary to inspect and hash (default: none; hashing then uses synthetic data).
        #[arg(long)]
        binary: Option<PathBuf>,
        #[arg(long, default_value_t = 3)]
        runs: usize,
    },
}

#[derive(Subcommand)]
pub enum RegistryCmd {
    /// Validate schemas, immutability, signatures, cross references and derived indexes.
    Validate,
    /// Create the directory skeleton.
    Init,
    /// Recompute index.json and channels/*.json.
    Reindex,
}

#[derive(Subcommand)]
pub enum CompatCmd {
    /// Show the compatibility history of a build.
    Show { reference: String },
    /// Append a compatibility record. Claims other than unverified/analysis_pending need evidence.
    Add {
        reference: String,
        #[arg(long)]
        status: bedrock_data_registry::CompatibilityStatus,
        #[arg(long)]
        rustone_version: String,
        #[arg(long)]
        foundation_version: Option<String>,
        #[arg(long)]
        result: Option<String>,
        /// `kind:description[@reference]`, repeatable.
        #[arg(long)]
        evidence: Vec<String>,
        /// `name=passed|failed|skipped`, repeatable.
        #[arg(long)]
        test: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match cmd::run(cli).await {
        Ok(code) => code,
        Err(e) => {
            if json {
                println!("{}", serde_json::json!({"error": e.to_string()}));
            } else {
                eprintln!("error: {e}");
            }
            ExitCode::from(1)
        }
    }
}
