//! End-to-end tests of the `bedrock-data` binary (no network).

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use bedrock_data_core::{Availability, Platform, Provenance, ProvenanceKind, ReleaseChannel};
use bedrock_data_registry::{BuildManifest, NewBuild, Registry};
use serde_json::Value;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bedrock-data"))
}

fn run(reg: &Path, args: &[&str]) -> Output {
    bin()
        .arg("--registry")
        .arg(reg)
        .args(args)
        .output()
        .unwrap()
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&o.stdout)))
}

fn self_exe() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_bedrock-data"))
}

/// Registry containing one real build: the CLI binary itself, labelled as a Linux release.
fn registry_with_self(dir: &Path) -> (PathBuf, String) {
    let root = dir.join("registry");
    let r = Registry::open(&root);
    let l = r.lock().unwrap();
    r.init(&l).unwrap();
    let insp = bedrock_data_inspect::inspect_file(&self_exe()).unwrap();
    let sha = insp.file_sha256.to_string();
    let m = BuildManifest::new(NewBuild {
        version: "1.26.66.1".parse().unwrap(),
        channel: ReleaseChannel::Release,
        platform: Platform::Linux,
        url: "https://www.minecraft.net/bedrockdedicatedserver/bin-linux/bedrock-server-1.26.66.1.zip",
        provenance: vec![Provenance {
            source_id: "test".into(),
            kind: ProvenanceKind::Manual,
            url: None,
            observed_at: bedrock_data_core::now(),
            note: None,
        }],
        archive_size: 1,
        archive_sha256: "a".repeat(64).parse().unwrap(),
        source_md5: None,
        etag: None,
        last_modified: None,
        availability: Availability::Available,
        discovered_at: bedrock_data_core::now(),
        executable_name: "bedrock_server",
        inspection: insp,
    });
    r.put_build(&l, &m).unwrap();
    r.rebuild_indexes(&l).unwrap();
    (root, sha)
}

#[test]
fn inspect_rejects_non_executables_with_a_clear_error() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("junk.bin");
    std::fs::write(&f, b"definitely not an executable").unwrap();
    let o = run(d.path(), &["inspect", f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("invalid binary"));
    let o = run(d.path(), &["--json", "inspect", f.to_str().unwrap()]);
    assert!(
        json(&o)["error"]
            .as_str()
            .unwrap()
            .contains("invalid binary")
    );
}

#[test]
fn inspect_json_separates_facts_from_inferences() {
    let d = tempfile::tempdir().unwrap();
    let v = json(&run(
        d.path(),
        &["--json", "inspect", self_exe().to_str().unwrap()],
    ));
    assert_eq!(v["file_sha256"].as_str().unwrap().len(), 64);
    assert!(
        v["inferences"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["basis"].is_string() && i["confidence"].is_string())
    );
}

#[test]
fn verify_known_unknown_and_diff() {
    let d = tempfile::tempdir().unwrap();
    let (reg, sha) = registry_with_self(d.path());
    let exe = self_exe();

    let o = run(&reg, &["--json", "verify", exe.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    let v = json(&o);
    assert_eq!(v["verdict"], "verified");
    assert_eq!(v["sha256"], sha.as_str());
    assert!(v["signature"].as_str().unwrap().contains("unsigned"));
    assert_eq!(v["compatibility"], "unverified");

    // A different file is "unknown" (exit 3), not an error and not a mismatch.
    let other = d.path().join("other");
    let mut bytes = std::fs::read(&exe).unwrap();
    bytes.push(0);
    std::fs::write(&other, bytes).unwrap();
    // Appending a byte keeps it a parseable ELF/PE for object; if the platform rejects it the error path is also acceptable.
    let o = run(&reg, &["--json", "verify", other.to_str().unwrap()]);
    assert!(
        matches!(o.status.code(), Some(3) | Some(1)),
        "{:?}",
        o.status
    );
    if o.status.code() == Some(3) {
        assert_eq!(json(&o)["verdict"], "unknown");
    }

    // Diff of a build with itself is empty; by registry reference and by path.
    let v = json(&run(
        &reg,
        &["--json", "diff", &sha[..12], exe.to_str().unwrap()],
    ));
    assert_eq!(v["identical_file"], true);
    assert_eq!(v["summary"]["total"], 0);
    assert!(
        v["semantic_analysis"]
            .as_str()
            .unwrap()
            .starts_with("not_performed")
    );
}

#[test]
fn registry_init_validate_and_reindex_are_idempotent() {
    let d = tempfile::tempdir().unwrap();
    let reg = d.path().join("r");
    assert!(run(&reg, &["registry", "init"]).status.success());
    assert!(run(&reg, &["registry", "validate"]).status.success());
    let o = run(&reg, &["--json", "registry", "reindex"]);
    assert_eq!(json(&o)["changed"].as_array().unwrap().len(), 0);
    // Corrupt a derived index: validate must notice, reindex must repair.
    std::fs::write(reg.join("index.json"), "{}").unwrap();
    assert_eq!(run(&reg, &["registry", "validate"]).status.code(), Some(1));
    assert!(run(&reg, &["registry", "reindex"]).status.success());
    assert!(run(&reg, &["registry", "validate"]).status.success());
}

#[test]
fn keygen_sign_verify_and_tamper_detection() {
    let d = tempfile::tempdir().unwrap();
    let (reg, sha) = registry_with_self(d.path());
    let key = d.path().join("signing.key");
    let o = run(
        &reg,
        &[
            "--json",
            "keygen",
            "--out",
            key.to_str().unwrap(),
            "--trust",
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let key_id = json(&o)["key_id"].as_str().unwrap().to_string();
    // The private key never lands inside the registry.
    assert!(
        !std::fs::read_to_string(reg.join("keys/trusted.json"))
            .unwrap()
            .contains(&std::fs::read_to_string(&key).unwrap().trim().to_string())
    );
    // Refuses to overwrite an existing key.
    assert!(
        !run(&reg, &["keygen", "--out", key.to_str().unwrap()])
            .status
            .success()
    );

    let o = run(
        &reg,
        &[
            "--json",
            "--sign-key",
            key.to_str().unwrap(),
            "sign",
            "--all",
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(json(&o)["signed"].as_array().unwrap().len(), 1);
    let v = json(&run(&reg, &["--json", "registry", "validate"]));
    assert_eq!(v["signatures_verified"], 1);
    assert!(v["errors"].as_array().unwrap().is_empty());
    let v = json(&run(
        &reg,
        &["--json", "verify", self_exe().to_str().unwrap()],
    ));
    assert!(v["signature"].as_str().unwrap().contains(&key_id));
    assert!(v["signature"].as_str().unwrap().contains("not Mojang"));
    // Re-signing a signed manifest is refused.
    assert!(
        !run(
            &reg,
            &["--sign-key", key.to_str().unwrap(), "sign", &sha[..12]]
        )
        .status
        .success()
    );

    // Edit one byte of the manifest: validation must fail.
    let p = reg.join("builds").join(format!("{sha}.json"));
    let mut doc: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    doc["package"]["size"] = Value::from(2);
    std::fs::write(&p, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    assert_eq!(run(&reg, &["registry", "validate"]).status.code(), Some(1));
}

#[test]
fn compatibility_needs_evidence() {
    let d = tempfile::tempdir().unwrap();
    let (reg, sha) = registry_with_self(d.path());
    let short = &sha[..12];
    let base = [
        "compat",
        "add",
        short,
        "--rustone-version",
        "0.1.0",
        "--status",
    ];
    let mut a = base.to_vec();
    a.push("static_compatible");
    assert!(!run(&reg, &a).status.success(), "no evidence -> refused");
    a.extend(["--evidence", "symbol-scan:all hooks resolved@reports/1"]);
    assert!(run(&reg, &a).status.success());
    let v = json(&run(&reg, &["--json", "compat", "show", short]));
    assert_eq!(v["current_status"], "static_compatible");
    assert!(run(&reg, &["registry", "validate"]).status.success());
    // The build manifest itself is untouched by compatibility data.
    let v = json(&run(
        &reg,
        &["--json", "verify", self_exe().to_str().unwrap()],
    ));
    assert_eq!(v["compatibility"], "static_compatible");
}

#[test]
fn bench_reports_real_measurements() {
    let d = tempfile::tempdir().unwrap();
    let (reg, _) = registry_with_self(d.path());
    let v = json(&run(
        &reg,
        &[
            "--json",
            "bench",
            "--binary",
            self_exe().to_str().unwrap(),
            "--runs",
            "1",
        ],
    ));
    assert!(v["sha256_throughput"]["mib_per_second"].as_f64().unwrap() > 0.0);
    assert_eq!(v["registry"]["builds"], 1);
    assert_eq!(v["registry"]["validate_ok"], true);
}
