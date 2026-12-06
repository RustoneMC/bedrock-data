use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use bedrock_data_core::{
    Availability, BedrockVersion, Error, Platform, Provenance, ProvenanceKind, ReleaseChannel,
    Result, Sha256, canonical::to_pretty_of,
};
use bedrock_data_discovery::{
    MinecraftServicesProvider, ReleaseProvider, StaticFileProvider, discover_all, http_client,
    probe,
};
use bedrock_data_inspect::{InspectionReport, diff_reports};
use bedrock_data_integrity::{RustoneSigningKey, SignatureState, VerifyOutcome, verify_document};
use bedrock_data_registry::{
    BuildManifest, CompatRecord, CompatibilityStatus, DynamicTest, Evidence, Registry,
    RegistryLock, Sighting, SightingOutcome, TestOutcome,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    Cli, Command, CompatCmd, RegistryCmd, ingest,
    output::{bytes, emit},
};

fn load_key(p: &Option<PathBuf>) -> Result<Option<RustoneSigningKey>> {
    p.as_deref().map(RustoneSigningKey::load).transpose()
}

pub async fn run(cli: Cli) -> Result<ExitCode> {
    let registry = Registry::open(&cli.registry);
    let json = cli.json;
    let timeout = Duration::from_secs(cli.timeout);
    let cache = cli
        .cache_dir
        .clone()
        .unwrap_or_else(ingest::default_cache_dir);
    let key = load_key(&cli.sign_key)?;

    match cli.command {
        Command::Discover {
            no_probe,
            no_recheck,
            dry_run,
            static_file,
            report,
        } => {
            let opts = DiscoverOpts {
                probe: !no_probe,
                recheck: !no_recheck,
                static_file,
            };
            let rep = if dry_run {
                let tmp = tempdir_copy(registry.root())?;
                let scratch = Registry::open(tmp.join("registry"));
                let lock = scratch.lock()?;
                let mut r = run_discovery(&scratch, &lock, &opts, timeout).await?;
                r.dry_run = true;
                drop(lock);
                let _ = fs::remove_dir_all(&tmp);
                r
            } else {
                let lock = registry.lock()?;
                registry.init(&lock)?;
                run_discovery(&registry, &lock, &opts, timeout).await?
            };
            if let Some(p) = report {
                fs::write(&p, rep.markdown()).map_err(|e| Error::io(&p, e))?;
            }
            emit(json, &rep, || rep.human());
        }
        Command::List { channel } => {
            let releases = registry.list_releases()?;
            let rows: Vec<Value> = releases
                .iter()
                .rev()
                .filter(|r| channel.is_none_or(|c| r.sightings.iter().any(|s| s.channel == c)))
                .map(|r| {
                    let platforms: Vec<Value> = Platform::ALL
                        .iter()
                        .filter_map(|p| {
                            let s = r.sightings.iter().rev().find(|s| s.platform == *p && channel.is_none_or(|c| s.channel == c))?;
                            Some(json!({"platform": p, "channel": s.channel, "availability": s.availability, "republished": r.sightings.iter().any(|x| x.platform == *p && x.republished),
                                        "builds": r.builds.iter().filter(|b| b.platform == *p).map(|b| b.executable_sha256.as_str()[..12].to_string()).collect::<Vec<_>>()}))
                        })
                        .collect();
                    json!({"version": r.version, "platforms": platforms})
                })
                .collect();
            emit(json, &rows, || {
                if rows.is_empty() {
                    return "registry has no releases (run `bedrock-data discover`)".into();
                }
                let mut s = String::new();
                for r in &rows {
                    for p in r["platforms"].as_array().unwrap() {
                        let b = p["builds"].as_array().unwrap();
                        let _ = writeln!(
                            s,
                            "{:<14} {:<8} {:<8} {:<12} builds: {}{}",
                            r["version"].as_str().unwrap(),
                            p["channel"].as_str().unwrap(),
                            p["platform"].as_str().unwrap(),
                            p["availability"].as_str().unwrap(),
                            if b.is_empty() {
                                "-".into()
                            } else {
                                b.iter()
                                    .map(|x| x.as_str().unwrap())
                                    .collect::<Vec<_>>()
                                    .join(",")
                            },
                            if p["republished"] == true {
                                "  (origin metadata changed: republished)"
                            } else {
                                ""
                            }
                        );
                    }
                }
                s
            });
        }
        Command::Latest { channel, platform } => {
            let idx = registry.derive_indexes()?;
            let doc = &idx[&format!("channels/{channel}.json")];
            let latest = doc["latest"].as_object().cloned().unwrap_or_default();
            let sel: serde_json::Map<String, Value> = latest
                .into_iter()
                .filter(|(k, _)| platform.is_none_or(|p| p.as_str() == k))
                .collect();
            if sel.is_empty() {
                return Err(Error::NotFound(format!(
                    "no available {channel} release in the registry (run `bedrock-data discover`)"
                )));
            }
            emit(json, &json!({"channel": channel, "latest": sel}), || {
                sel.iter()
                    .map(|(p, v)| {
                        format!(
                            "{channel} {p}: {} {}",
                            v["version"].as_str().unwrap(),
                            v["url"].as_str().unwrap()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Command::Download {
            version,
            platform,
            channel,
            extract_dir,
            no_record,
        } => {
            let version: BedrockVersion = version.parse()?;
            let lock = if no_record {
                None
            } else {
                Some(registry.lock()?)
            };
            if let Some(l) = &lock {
                registry.init(l)?;
            }
            let env = ingest::Env {
                registry: &registry,
                lock: lock.as_ref(),
                cache,
                timeout,
                sign: key.as_ref(),
            };
            let s = ingest::ensure_sighting(&env, version, platform, channel).await?;
            let r = ingest::ingest(&env, version, &s, extract_dir.as_deref()).await?;
            emit(json, &r, || {
                format!(
                    "{} {} {}\n  archive      {} ({}, {})\n  archive sha256 {}  (computed by Rustone)\n  source MD5   {}\n  executable   {}\n  exe sha256   {}\n  build id     {}\n  registry     {}{}",
                    r.version,
                    r.channel,
                    r.platform,
                    r.archive_path.display(),
                    bytes(r.archive_size),
                    if r.from_cache {
                        "from cache"
                    } else if r.resumed_from > 0 {
                        "resumed"
                    } else {
                        "downloaded"
                    },
                    r.archive_sha256,
                    match r.source_md5_verified {
                        Some(true) => "matches the Content-MD5 published by the source",
                        _ => "not published by the source",
                    },
                    r.executable_path.display(),
                    r.executable_sha256,
                    r.build_id.as_deref().unwrap_or("-"),
                    r.record,
                    if r.signed {
                        " (signed)"
                    } else if r.record == "not_recorded" {
                        ""
                    } else {
                        " (unsigned)"
                    }
                )
            });
        }
        Command::Inspect { path } => {
            let rep = bedrock_data_inspect::inspect_file(&path)?;
            emit(json, &rep, || human_inspection(&path, &rep));
        }
        Command::Verify { path } => return verify(&registry, &path, json),
        Command::Diff { old, new } => {
            let a = resolve_report(&registry, &old)?;
            let b = resolve_report(&registry, &new)?;
            let d = diff_reports(&a, &b);
            emit(json, &d, || {
                let mut s = format!("old {}\nnew {}\n", d.old_sha256, d.new_sha256);
                if d.identical_file {
                    s.push_str("files are byte-identical\n");
                }
                let mut cat = "";
                let mut shown = 0;
                for c in &d.changes {
                    if c.category != cat {
                        cat = &c.category;
                        shown = 0;
                        let _ = writeln!(s, "\n[{cat}] {} change(s)", d.summary.by_category[cat]);
                    }
                    shown += 1;
                    if shown > 25 {
                        if shown == 26 {
                            s.push_str("  ... (use --json for the complete list)\n");
                        }
                        continue;
                    }
                    let sym = match c.kind {
                        bedrock_data_inspect::ChangeKind::Added => "+",
                        bedrock_data_inspect::ChangeKind::Removed => "-",
                        _ => "~",
                    };
                    let _ = writeln!(
                        s,
                        "  {sym} {}{}",
                        c.key,
                        match (&c.old, &c.new) {
                            (Some(o), Some(n)) => format!(": {o} -> {n}"),
                            _ => String::new(),
                        }
                    );
                }
                let _ = write!(
                    s,
                    "\n{} difference(s) in total.\nScope: {}\nSemantic analysis: {}",
                    d.summary.total, d.scope, d.semantic_analysis
                );
                s
            });
        }
        Command::Sync { no_download } => {
            let lock = registry.lock()?;
            registry.init(&lock)?;
            let rep = run_discovery(
                &registry,
                &lock,
                &DiscoverOpts {
                    probe: true,
                    recheck: true,
                    static_file: None,
                },
                timeout,
            )
            .await?;
            let env = ingest::Env {
                registry: &registry,
                lock: Some(&lock),
                cache,
                timeout,
                sign: key.as_ref(),
            };
            let mut todo = vec![];
            for ch in ReleaseChannel::ALL {
                for plat in Platform::ALL {
                    if let Some((v, s)) = newest_needing_ingest(&registry, ch, plat)? {
                        todo.push((v, s));
                    }
                }
            }
            let mut ingested = vec![];
            if !no_download {
                for (v, s) in &todo {
                    ingested.push(ingest::ingest(&env, *v, s, None).await?);
                }
            }
            let out = json!({"discovery": rep, "pending": todo.iter().map(|(v, s)| json!({"version": v, "channel": s.channel, "platform": s.platform})).collect::<Vec<_>>(), "ingested": ingested});
            emit(json, &out, || {
                let mut s = rep.human();
                if todo.is_empty() {
                    s.push_str("\nAll newest builds are already recorded.");
                }
                for (v, sg) in &todo {
                    let _ = write!(
                        s,
                        "\n{} {} {} {}",
                        if no_download {
                            "would ingest"
                        } else {
                            "ingested"
                        },
                        v,
                        sg.channel,
                        sg.platform
                    );
                }
                for i in &ingested {
                    let _ = write!(
                        s,
                        "\n  -> {} sha256 {} ({})",
                        i.platform, i.executable_sha256, i.record
                    );
                }
                s
            });
        }
        Command::Registry(RegistryCmd::Validate) => {
            let rep = registry.validate()?;
            emit(json, &rep, || {
                let mut s = format!(
                    "checked {} release(s), {} build(s), {} compatibility file(s); signatures: {} verified, {} unsigned\n",
                    rep.releases_checked,
                    rep.builds_checked,
                    rep.compatibility_checked,
                    rep.signatures_verified,
                    rep.signatures_missing
                );
                for w in &rep.warnings {
                    let _ = writeln!(s, "warning: {}: {}", w.path, w.message);
                }
                for e in &rep.errors {
                    let _ = writeln!(s, "error: {}: {}", e.path, e.message);
                }
                s.push_str(if rep.ok() {
                    "registry is valid"
                } else {
                    "registry is INVALID"
                });
                s
            });
            return Ok(if rep.ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        Command::Registry(RegistryCmd::Init) => {
            let lock = registry.lock()?;
            registry.init(&lock)?;
            emit(json, &json!({"initialized": registry.root()}), || {
                format!("initialized {}", registry.root().display())
            });
        }
        Command::Registry(RegistryCmd::Reindex) => {
            let lock = registry.lock()?;
            let changed = registry.rebuild_indexes(&lock)?;
            emit(json, &json!({"changed": changed}), || {
                if changed.is_empty() {
                    "indexes already up to date".into()
                } else {
                    format!("updated: {}", changed.join(", "))
                }
            });
        }
        Command::Compat(c) => compat(&registry, c, json)?,
        Command::Keygen { out, trust } => {
            let k = RustoneSigningKey::generate();
            k.save(&out)?;
            let tk = k.trusted_key(Some("generated by `bedrock-data keygen`".into()));
            if trust {
                let lock = registry.lock()?;
                registry.init(&lock)?;
                let mut ring = registry.keyring()?;
                ring.keys.push(tk.clone());
                let p = registry.root().join("keys/trusted.json");
                fs::write(&p, to_pretty_of(&ring)?).map_err(|e| Error::io(&p, e))?;
            }
            emit(
                json,
                &json!({"key_id": tk.key_id, "public_key": tk.public_key, "private_key_file": out, "trusted": trust}),
                || {
                    format!(
                        "key id      {}\npublic key  {}\nprivate key written to {} (owner-only permissions). NEVER commit it.{}",
                        tk.key_id,
                        tk.public_key,
                        out.display(),
                        if trust {
                            "\npublic key added to the registry keyring"
                        } else {
                            "\nadd the public key to keys/trusted.json (or re-run with --trust) so signatures verify"
                        }
                    )
                },
            );
        }
        Command::Sign { reference, all } => {
            let key = key.ok_or_else(|| {
                Error::Other("signing needs --sign-key <file> (or RUSTONE_SIGNING_KEY)".into())
            })?;
            let lock = registry.lock()?;
            let targets: Vec<BuildManifest> =
                if all {
                    registry
                        .list_builds()?
                        .into_iter()
                        .filter(|b| matches!(b.signature, SignatureState::Unsigned { .. }))
                        .collect()
                } else {
                    vec![registry.find_build(
                        reference.as_deref().ok_or_else(|| {
                            Error::Other("give a build reference or --all".into())
                        })?,
                    )?]
                };
            let mut done = vec![];
            for b in &targets {
                registry.sign_build(&lock, &b.identity.executable_sha256, &key)?;
                done.push(b.identity.executable_sha256.to_string());
            }
            emit(
                json,
                &json!({"signed": done, "key_id": key.key_id(), "note": "authenticates the Rustone manifest only; this is not a Mojang signature"}),
                || {
                    format!(
                        "signed {} manifest(s) with {}\nNote: a Rustone signature authenticates the Rustone manifest, not the Mojang binary.",
                        done.len(),
                        key.key_id()
                    )
                },
            );
        }
        Command::Bench { binary, runs } => {
            crate::bench::run(&registry, binary.as_deref(), runs, json)?
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ------------------------------------------------------------------------ discovery

pub struct DiscoverOpts {
    pub probe: bool,
    pub recheck: bool,
    pub static_file: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct DiscoverEntry {
    pub version: BedrockVersion,
    pub channel: ReleaseChannel,
    pub platform: Platform,
    pub url: String,
    pub outcome: SightingOutcome,
    pub availability: Availability,
    pub published_size: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct DiscoverReport {
    pub dry_run: bool,
    pub provider_errors: Vec<String>,
    pub entries: Vec<DiscoverEntry>,
    pub files_changed: Vec<String>,
}

impl DiscoverReport {
    fn count(&self, o: SightingOutcome) -> usize {
        self.entries.iter().filter(|e| e.outcome == o).count()
    }
    pub fn human(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            let tag = match e.outcome {
                SightingOutcome::Unchanged => continue,
                SightingOutcome::New => "NEW",
                SightingOutcome::Republished => "REPUBLISHED",
                SightingOutcome::BecameUnavailable => "UNAVAILABLE",
                SightingOutcome::BecameAvailableAgain => "AVAILABLE AGAIN",
                SightingOutcome::Changed => "CHANGED",
            };
            let _ = writeln!(
                s,
                "{tag:<15} {:<8} {:<14} {:<8} {}",
                e.channel,
                e.version,
                e.platform,
                e.published_size.map(bytes).unwrap_or_else(|| "?".into())
            );
        }
        for e in &self.provider_errors {
            let _ = writeln!(s, "warning: {e}");
        }
        let _ = write!(
            s,
            "{} observation(s): {} new, {} republished, {} unavailable, {} unchanged. {}{}",
            self.entries.len(),
            self.count(SightingOutcome::New),
            self.count(SightingOutcome::Republished),
            self.count(SightingOutcome::BecameUnavailable),
            self.count(SightingOutcome::Unchanged),
            if self.files_changed.is_empty() {
                "No registry files changed.".to_string()
            } else {
                format!("{} registry file(s) changed.", self.files_changed.len())
            },
            if self.dry_run {
                " (dry run: nothing written)"
            } else {
                ""
            }
        );
        s
    }
    pub fn markdown(&self) -> String {
        let mut s = String::from("## Bedrock Dedicated Server discovery\n\n");
        let notable: Vec<&DiscoverEntry> = self
            .entries
            .iter()
            .filter(|e| e.outcome != SightingOutcome::Unchanged)
            .collect();
        if notable.is_empty() {
            s.push_str("No changes in official sources.\n");
        } else {
            s.push_str("| Event | Channel | Version | Platform | Published size |\n|---|---|---|---|---|\n");
            for e in notable {
                let _ = writeln!(
                    s,
                    "| {:?} | {} | `{}` | {} | {} |",
                    e.outcome,
                    e.channel,
                    e.version,
                    e.platform,
                    e.published_size.map(bytes).unwrap_or_else(|| "?".into())
                );
            }
        }
        if !self.provider_errors.is_empty() {
            s.push_str("\n### Source warnings\n");
            for e in &self.provider_errors {
                let _ = writeln!(s, "- {e}");
            }
        }
        s.push_str("\nMetadata only: no executable was downloaded or stored. `republished` means the origin changed its metadata for an existing version; it does not by itself prove the bytes differ.\n");
        s
    }
}

pub async fn run_discovery(
    registry: &Registry,
    lock: &RegistryLock,
    opts: &DiscoverOpts,
    timeout: Duration,
) -> Result<DiscoverReport> {
    let http = http_client(timeout)?;
    let mut providers: Vec<Box<dyn ReleaseProvider>> =
        vec![Box::new(MinecraftServicesProvider::new())];
    if let Some(p) = &opts.static_file {
        providers.push(Box::new(StaticFileProvider::new(p)));
    }
    let (found, errors) = discover_all(&providers, &http).await;
    let mut report = DiscoverReport {
        dry_run: false,
        provider_errors: errors.iter().map(|(p, e)| format!("{p}: {e}")).collect(),
        entries: vec![],
        files_changed: vec![],
    };
    if found.is_empty() {
        // Never conclude "everything disappeared" from an empty/failed answer.
        return Err(Error::Network(format!(
            "no provider returned any release; registry left untouched ({})",
            report.provider_errors.join("; ")
        )));
    }
    let listed: BTreeSet<(BedrockVersion, ReleaseChannel, Platform, String)> = found
        .iter()
        .map(|f| (f.version, f.channel, f.platform, f.url.clone()))
        .collect();

    for f in &found {
        let obs = if opts.probe {
            match probe(&http, &f.url).await {
                Ok(o) => o,
                Err(e) => {
                    report.provider_errors.push(format!("probe {}: {e}", f.url));
                    continue;
                }
            }
        } else {
            bedrock_data_discovery::SourceObservation {
                availability: Availability::Unknown,
                http_status: 0,
                size: None,
                content_md5: None,
                etag: None,
                last_modified: None,
                accepts_ranges: false,
            }
        };
        let s = Sighting::from_observation(
            f.channel,
            f.platform,
            f.architecture,
            &f.url,
            &obs,
            bedrock_data_core::now(),
            f.provenance.clone(),
        );
        let outcome = registry.record_sighting(lock, f.version, s)?;
        report.entries.push(DiscoverEntry {
            version: f.version,
            channel: f.channel,
            platform: f.platform,
            url: f.url.clone(),
            outcome,
            availability: obs.availability,
            published_size: obs.size,
        });
    }

    if opts.recheck && opts.probe {
        for r in registry.list_releases()? {
            let mut seen = BTreeSet::new();
            for s in r.sightings.iter().rev() {
                if !seen.insert((s.channel, s.platform))
                    || s.availability != Availability::Available
                {
                    continue;
                }
                if listed.contains(&(r.version, s.channel, s.platform, s.url.clone())) {
                    continue;
                }
                match probe(&http, &s.url).await {
                    Ok(obs) => {
                        let prov = Provenance { source_id: "recheck-head".into(), kind: ProvenanceKind::OfficialSource, url: Some(s.url.clone()), observed_at: bedrock_data_core::now(), note: Some("re-probe of a previously seen URL that is no longer listed by the discovery endpoint".into()) };
                        let n = Sighting::from_observation(
                            s.channel,
                            s.platform,
                            s.architecture,
                            &s.url,
                            &obs,
                            bedrock_data_core::now(),
                            prov,
                        );
                        let outcome = registry.record_sighting(lock, r.version, n)?;
                        report.entries.push(DiscoverEntry {
                            version: r.version,
                            channel: s.channel,
                            platform: s.platform,
                            url: s.url.clone(),
                            outcome,
                            availability: obs.availability,
                            published_size: obs.size,
                        });
                    }
                    Err(e) => report
                        .provider_errors
                        .push(format!("recheck {}: {e}", s.url)),
                }
            }
        }
    }
    report.files_changed = registry.rebuild_indexes(lock)?;
    Ok(report)
}

fn newest_needing_ingest(
    registry: &Registry,
    ch: ReleaseChannel,
    plat: Platform,
) -> Result<Option<(BedrockVersion, Sighting)>> {
    let mut best: Option<(BedrockVersion, Sighting)> = None;
    for r in registry.list_releases()? {
        if let Some(s) = r.latest_sighting(ch, plat)
            && s.availability == Availability::Available
            && best.as_ref().is_none_or(|(v, _)| r.version > *v)
        {
            best = Some((r.version, s.clone()));
        }
    }
    let Some((v, s)) = best else { return Ok(None) };
    let rec = registry.load_release(&v)?.expect("exists");
    let builds: Vec<_> = rec
        .builds
        .iter()
        .filter(|b| b.channel == ch && b.platform == plat)
        .collect();
    let stale = s.republished && {
        let last = builds
            .iter()
            .filter_map(|b| registry.load_build(&b.executable_sha256).ok().flatten())
            .map(|m| m.recorded_at)
            .max();
        last.is_none_or(|t| s.discovered_at > t)
    };
    Ok((builds.is_empty() || stale).then_some((v, s)))
}

fn tempdir_copy(src: &Path) -> Result<PathBuf> {
    fn copy(a: &Path, b: &Path) -> Result<()> {
        fs::create_dir_all(b).map_err(|e| Error::io(b, e))?;
        let Ok(rd) = fs::read_dir(a) else {
            return Ok(());
        };
        for e in rd.flatten() {
            let (p, t) = (e.path(), b.join(e.file_name()));
            if e.file_name().to_string_lossy() == ".lock" {
                continue;
            }
            if p.is_dir() {
                copy(&p, &t)?;
            } else {
                fs::copy(&p, &t).map_err(|e| Error::io(&p, e))?;
            }
        }
        Ok(())
    }
    let dir = std::env::temp_dir().join(format!("bedrock-data-dryrun-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    copy(src, &dir.join("registry"))?;
    Ok(dir)
}

// ------------------------------------------------------------------------ inspect / verify / diff

fn human_inspection(path: &Path, r: &InspectionReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "File          {}", path.display());
    let _ = writeln!(
        s,
        "Size          {} ({} bytes)",
        bytes(r.file_size),
        r.file_size
    );
    let _ = writeln!(s, "SHA-256       {}", r.file_sha256);
    let _ = writeln!(
        s,
        "Format        {:?}, {}, {}-endian",
        r.format, r.architecture, r.endianness
    );
    let _ = writeln!(s, "Entry point   {:#x}", r.entry_point);
    let _ = writeln!(
        s,
        "Build ID      {}",
        r.build_id.as_deref().unwrap_or("(none)")
    );
    if let Some(c) = &r.code_hash {
        let _ = writeln!(s, "Code hash     {} sha256 {}", c.section, c.sha256);
    }
    let _ = writeln!(
        s,
        "Sections      {}   Segments {}   Imports {}   Exports {}",
        r.sections.len(),
        r.segments.len(),
        r.imports.len(),
        r.exports.len()
    );
    let _ = writeln!(
        s,
        "Dependencies  {}",
        if r.dependencies.is_empty() {
            "(none)".into()
        } else {
            r.dependencies.join(", ")
        }
    );
    let _ = writeln!(
        s,
        "Relocations   {} table entries in {} table(s)",
        r.relocations.total_entries,
        r.relocations.sections.len()
    );
    for c in &r.compiler_strings {
        let _ = writeln!(s, "Comment       {c}");
    }
    if let Some(e) = &r.elf {
        let _ = writeln!(
            s,
            "\nELF facts (read from headers)\n  type {}  interpreter {}  DF_1_PIE {}  BIND_NOW {}  RELRO {}  GNU_STACK exec {:?}  .symtab {}  .debug_* {}",
            e.file_type,
            e.interpreter.as_deref().unwrap_or("-"),
            e.df_1_pie,
            e.bind_now,
            e.has_relro_segment,
            e.gnu_stack_executable,
            e.has_symtab,
            e.has_debug_sections
        );
    }
    if let Some(p) = &r.pe {
        let _ = writeln!(
            s,
            "\nPE facts (read from headers)\n  image base {:#x}  entry RVA {:#x}  subsystem {}  linker {}  ASLR {}  NX {}  CFG {}  PDB {}",
            p.image_base,
            p.entry_rva,
            p.subsystem,
            p.linker_version,
            p.aslr,
            p.nx_compat,
            p.control_flow_guard,
            p.pdb
                .as_ref()
                .map(|d| format!("{} ({}-{})", d.path, d.guid, d.age))
                .unwrap_or_else(|| "-".into())
        );
    }
    s.push_str("\nInferences (interpretation, not header facts)\n");
    for i in &r.inferences {
        let _ = writeln!(
            s,
            "  {} = {}  [{:?}]  basis: {}",
            i.key, i.value, i.confidence, i.basis
        );
    }
    s
}

fn resolve_report(registry: &Registry, spec: &str) -> Result<InspectionReport> {
    let p = Path::new(spec);
    if p.is_file() {
        if p.extension().is_some_and(|e| e == "json") {
            let b = fs::read(p).map_err(|e| Error::io(p, e))?;
            let v: Value = serde_json::from_slice(&b)?;
            let insp = v.get("inspection").cloned().unwrap_or(v);
            return Ok(serde_json::from_value(insp)?);
        }
        return bedrock_data_inspect::inspect_file(p);
    }
    Ok(registry.find_build(spec)?.inspection)
}

#[derive(Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

fn verify(registry: &Registry, path: &Path, json: bool) -> Result<ExitCode> {
    let r = bedrock_data_inspect::inspect_file(path)?;
    let known = registry.load_build(&r.file_sha256)?;
    let mut checks = vec![];
    let (verdict, mut doc) = match &known {
        None => ("unknown", json!({})),
        Some(m) => {
            let c = |name, ok: bool, detail: String| Check { name, ok, detail };
            checks.push(c(
                "sha256",
                true,
                format!("{} matches build manifest", r.file_sha256),
            ));
            checks.push(c(
                "size",
                m.inspection.file_size == r.file_size,
                format!("{} vs {}", m.inspection.file_size, r.file_size),
            ));
            checks.push(c(
                "build_id",
                m.inspection.build_id == r.build_id,
                format!("{:?} vs {:?}", m.inspection.build_id, r.build_id),
            ));
            checks.push(c(
                "code_section_hash",
                m.inspection.code_hash == r.code_hash,
                "sha256 of the main code section".into(),
            ));
            checks.push(c(
                "section_hashes",
                m.inspection
                    .sections
                    .iter()
                    .map(|s| (&s.name, &s.sha256))
                    .eq(r.sections.iter().map(|s| (&s.name, &s.sha256))),
                "every file-backed section".into(),
            ));
            checks.push(c(
                "entry_point",
                m.inspection.entry_point == r.entry_point,
                format!("{:#x} vs {:#x}", m.inspection.entry_point, r.entry_point),
            ));
            let ok = checks.iter().all(|c| c.ok);
            let ring = registry.keyring()?;
            let doc = serde_json::to_value(m)?;
            let sig = match verify_document(&doc, &ring)? {
                VerifyOutcome::Verified { key_id, key_status } => format!(
                    "verified Rustone signature by {key_id} ({key_status:?}); authenticates the Rustone manifest, not Mojang"
                ),
                VerifyOutcome::Unsigned => "manifest is explicitly unsigned".into(),
                other => format!("PROBLEM: {other:?}"),
            };
            let compat = registry
                .load_compat(&r.file_sha256)?
                .map(|f| f.current_status())
                .unwrap_or(CompatibilityStatus::Unverified);
            (
                if ok { "verified" } else { "mismatch" },
                json!({"build": {"version": m.identity.version, "channel": m.identity.channel, "platform": m.identity.platform, "architecture": m.identity.architecture}, "signature": sig, "compatibility": compat}),
            )
        }
    };
    doc["verdict"] = json!(verdict);
    doc["path"] = json!(path);
    doc["sha256"] = json!(r.file_sha256);
    doc["build_id"] = json!(r.build_id);
    doc["checks"] = json!(checks);
    if verdict == "unknown" {
        doc["note"] = json!(
            "no build with this SHA-256 exists in the registry; this does not mean the file is bad"
        );
    }
    emit(json, &doc, || {
        let mut s = format!(
            "{}\nSHA-256  {}\nBuild ID {}\n",
            path.display(),
            r.file_sha256,
            r.build_id.as_deref().unwrap_or("-")
        );
        match verdict {
            "unknown" => s.push_str("Result   UNKNOWN: no build with this SHA-256 in the registry (this does not mean the file is bad)\n"),
            _ => {
                let b = &doc["build"];
                let _ = writeln!(s, "Build    {} {} {} {}", b["version"].as_str().unwrap_or("?"), b["channel"].as_str().unwrap_or("?"), b["platform"].as_str().unwrap_or("?"), b["architecture"].as_str().unwrap_or("?"));
                for c in &checks { let _ = writeln!(s, "  [{}] {:<18} {}", if c.ok { "ok" } else { "FAIL" }, c.name, c.detail); }
                let _ = writeln!(s, "Signature     {}\nCompatibility {}", doc["signature"].as_str().unwrap_or(""), doc["compatibility"].as_str().unwrap_or("unverified"));
                let _ = writeln!(s, "Result   {}", verdict.to_uppercase());
            }
        }
        s
    });
    Ok(match verdict {
        "verified" => ExitCode::SUCCESS,
        "unknown" => ExitCode::from(3),
        _ => ExitCode::from(1),
    })
}

// ------------------------------------------------------------------------ compatibility

fn compat(registry: &Registry, c: CompatCmd, json: bool) -> Result<()> {
    match c {
        CompatCmd::Show { reference } => {
            let b = registry.find_build(&reference)?;
            let sha = b.identity.executable_sha256;
            let f = registry.load_compat(&sha)?;
            let status = f
                .as_ref()
                .map(|f| f.current_status())
                .unwrap_or(CompatibilityStatus::Unverified);
            emit(
                json,
                &json!({"executable_sha256": sha, "current_status": status, "records": f.map(|f| f.records).unwrap_or_default()}),
                || format!("{sha}\nstatus: {status:?}"),
            );
        }
        CompatCmd::Add {
            reference,
            status,
            rustone_version,
            foundation_version,
            result,
            evidence,
            test,
        } => {
            let b = registry.find_build(&reference)?;
            let now = bedrock_data_core::now();
            let evidence = evidence
                .iter()
                .map(|e| {
                    let (kind, rest) = e.split_once(':').ok_or_else(|| {
                        Error::Parse(format!(
                            "evidence must be kind:description[@reference], got {e:?}"
                        ))
                    })?;
                    let (d, r) = match rest.rsplit_once('@') {
                        Some((d, r)) => (d, Some(r.to_string())),
                        None => (rest, None),
                    };
                    Ok(Evidence {
                        kind: kind.into(),
                        description: d.into(),
                        reference: r,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let dynamic_tests = test
                .iter()
                .map(|t| {
                    let (n, o) = t.split_once('=').ok_or_else(|| {
                        Error::Parse(format!(
                            "test must be name=passed|failed|skipped, got {t:?}"
                        ))
                    })?;
                    let outcome = match o {
                        "passed" => TestOutcome::Passed,
                        "failed" => TestOutcome::Failed,
                        "skipped" => TestOutcome::Skipped,
                        _ => return Err(Error::Parse(format!("unknown test outcome {o:?}"))),
                    };
                    Ok(DynamicTest {
                        name: n.into(),
                        outcome,
                        ran_at: now,
                        notes: None,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let lock = registry.lock()?;
            let sha: Sha256 = b.identity.executable_sha256;
            registry.add_compat(
                &lock,
                CompatRecord {
                    executable_sha256: sha.clone(),
                    rustone_version,
                    foundation_version,
                    status,
                    analysis_result: result,
                    evidence,
                    dynamic_tests,
                    recorded_at: now,
                },
            )?;
            registry.rebuild_indexes(&lock)?;
            emit(
                json,
                &json!({"executable_sha256": sha, "status": status}),
                || format!("recorded {status:?} for {sha}"),
            );
        }
    }
    Ok(())
}
