use bedrock_data_core::{
    Architecture, Availability, BedrockVersion, Platform, Provenance, ProvenanceKind,
    ReleaseChannel, Sha256,
};
use bedrock_data_discovery::SourceObservation;
use bedrock_data_integrity::{Keyring, RustoneSigningKey};
use serde_json::{Value, json};

use super::*;

const URL: &str =
    "https://www.minecraft.net/bedrockdedicatedserver/bin-linux/bedrock-server-1.26.66.1.zip";

fn prov() -> Provenance {
    Provenance {
        source_id: "t".into(),
        kind: ProvenanceKind::OfficialSource,
        url: None,
        observed_at: bedrock_data_core::now(),
        note: None,
    }
}

fn obs(size: u64, etag: &str) -> SourceObservation {
    SourceObservation {
        availability: Availability::Available,
        http_status: 200,
        size: Some(size),
        content_md5: Some("c7e43c8b43afb98c3b0faf82666364dc".into()),
        etag: Some(etag.into()),
        last_modified: Some("Wed, 18 Nov 2026 21:27:52 GMT".into()),
        accepts_ranges: true,
    }
}

fn sighting(o: &SourceObservation) -> Sighting {
    Sighting::from_observation(
        ReleaseChannel::Release,
        Platform::Linux,
        Architecture::X86_64,
        URL,
        o,
        bedrock_data_core::now(),
        prov(),
    )
}

fn v(s: &str) -> BedrockVersion {
    s.parse().unwrap()
}

fn reg() -> (tempfile::TempDir, Registry, RegistryLock) {
    let d = tempfile::tempdir().unwrap();
    let r = Registry::open(d.path().join("registry"));
    let l = r.lock().unwrap();
    r.init(&l).unwrap();
    (d, r, l)
}

/// A real inspection report (of the test executable) re-labelled with a chosen hash.
fn manifest(version: &str, exe_sha_char: char) -> BuildManifest {
    let mut insp = bedrock_data_inspect::inspect_file(&std::env::current_exe().unwrap()).unwrap();
    let sha: Sha256 = exe_sha_char.to_string().repeat(64).parse().unwrap();
    insp.file_sha256 = sha;
    BuildManifest::new(NewBuild {
        version: v(version),
        channel: ReleaseChannel::Release,
        platform: Platform::Linux,
        url: URL,
        provenance: vec![prov()],
        archive_size: 98_095_547,
        archive_sha256: "a".repeat(64).parse().unwrap(),
        source_md5: Some("c7e43c8b43afb98c3b0faf82666364dc".into()),
        etag: Some("\"x\"".into()),
        last_modified: None,
        availability: Availability::Available,
        discovered_at: bedrock_data_core::now(),
        executable_name: "bedrock_server",
        inspection: insp,
    })
}

#[test]
fn fresh_registry_validates_and_indexes_are_idempotent() {
    let (_d, r, l) = reg();
    assert!(r.validate().unwrap().ok());
    assert!(
        r.rebuild_indexes(&l).unwrap().is_empty(),
        "second rebuild must change nothing"
    );
}

#[test]
fn sightings_are_append_only_and_idempotent() {
    let (_d, r, l) = reg();
    let o = obs(100, "\"a\"");
    assert_eq!(
        r.record_sighting(&l, v("1.26.66.1"), sighting(&o)).unwrap(),
        SightingOutcome::New
    );
    let before = std::fs::read(r.release_path(&v("1.26.66.1"))).unwrap();
    assert_eq!(
        r.record_sighting(&l, v("1.26.66.1"), sighting(&o)).unwrap(),
        SightingOutcome::Unchanged
    );
    assert_eq!(
        std::fs::read(r.release_path(&v("1.26.66.1"))).unwrap(),
        before,
        "unchanged observation must not touch the file"
    );
}

#[test]
fn republished_build_is_detected_and_history_is_kept() {
    let (_d, r, l) = reg();
    let ver = v("1.26.66.1");
    r.record_sighting(&l, ver, sighting(&obs(100, "\"a\"")))
        .unwrap();
    assert_eq!(
        r.record_sighting(&l, ver, sighting(&obs(101, "\"b\"")))
            .unwrap(),
        SightingOutcome::Republished
    );
    let rec = r.load_release(&ver).unwrap().unwrap();
    assert_eq!(rec.sightings.len(), 2);
    assert!(!rec.sightings[0].republished && rec.sightings[1].republished);
    assert_eq!(
        rec.sightings[0].etag.as_deref(),
        Some("\"a\""),
        "first sighting is never rewritten"
    );
}

#[test]
fn unavailability_and_return_are_tracked() {
    let (_d, r, l) = reg();
    let ver = v("1.26.66.1");
    let o = obs(100, "\"a\"");
    r.record_sighting(&l, ver, sighting(&o)).unwrap();
    let gone = SourceObservation {
        availability: Availability::Unavailable,
        http_status: 404,
        size: None,
        content_md5: None,
        etag: None,
        last_modified: None,
        accepts_ranges: false,
    };
    assert_eq!(
        r.record_sighting(&l, ver, sighting(&gone)).unwrap(),
        SightingOutcome::BecameUnavailable
    );
    // Latest channel entry must disappear while unavailable.
    r.rebuild_indexes(&l).unwrap();
    let ch: Value =
        serde_json::from_slice(&std::fs::read(r.root().join("channels/release.json")).unwrap())
            .unwrap();
    assert!(ch["latest"].get("linux").is_none());
    assert_eq!(
        r.record_sighting(&l, ver, sighting(&o)).unwrap(),
        SightingOutcome::BecameAvailableAgain
    );
    r.rebuild_indexes(&l).unwrap();
    let ch: Value =
        serde_json::from_slice(&std::fs::read(r.root().join("channels/release.json")).unwrap())
            .unwrap();
    assert_eq!(ch["latest"]["linux"]["version"], "1.26.66.1");
    assert!(r.validate().unwrap().ok());
}

#[test]
fn same_version_different_hash_are_distinct_builds_and_nothing_is_overwritten() {
    let (_d, r, l) = reg();
    let a = manifest("1.26.66.1", 'b');
    let b = manifest("1.26.66.1", 'c');
    assert_eq!(r.put_build(&l, &a).unwrap(), PutOutcome::Created);
    assert_eq!(r.put_build(&l, &b).unwrap(), PutOutcome::Created);
    let rec = r.load_release(&v("1.26.66.1")).unwrap().unwrap();
    assert_eq!(rec.builds.len(), 2);

    // Re-putting is a no-op and does not modify the stored bytes.
    let bytes = std::fs::read(r.build_path(&a.identity.executable_sha256)).unwrap();
    let mut tampered = a.clone();
    tampered.recorded_by = "someone else".into();
    tampered.package.size = 1;
    assert_eq!(
        r.put_build(&l, &tampered).unwrap(),
        PutOutcome::AlreadyPresent {
            label_matches: true
        }
    );
    assert_eq!(
        std::fs::read(r.build_path(&a.identity.executable_sha256)).unwrap(),
        bytes
    );

    // Same bytes under a different label: reported, linked, not rewritten.
    let relabelled = manifest("1.26.66.2", 'b');
    assert_eq!(
        r.put_build(&l, &relabelled).unwrap(),
        PutOutcome::AlreadyPresent {
            label_matches: false
        }
    );
    assert_eq!(
        std::fs::read(r.build_path(&a.identity.executable_sha256)).unwrap(),
        bytes
    );
    assert_eq!(
        r.load_release(&v("1.26.66.2"))
            .unwrap()
            .unwrap()
            .builds
            .len(),
        1
    );
    r.rebuild_indexes(&l).unwrap();
    assert!(
        r.validate().unwrap().ok(),
        "{:?}",
        r.validate().unwrap().errors
    );
}

#[test]
fn inconsistent_manifest_is_rejected() {
    let (_d, r, l) = reg();
    let mut m = manifest("1.26.66.1", 'b');
    m.executable.sha256 = "d".repeat(64).parse().unwrap();
    assert!(r.put_build(&l, &m).is_err());
}

#[test]
fn manifests_are_deterministic_and_signable() {
    let (_d, r, l) = reg();
    let m = manifest("1.26.66.1", 'b');
    assert_eq!(
        bedrock_data_core::canonical::canonical_bytes_of(&m).unwrap(),
        bedrock_data_core::canonical::canonical_bytes_of(&m.clone()).unwrap()
    );
    r.put_build(&l, &m).unwrap();
    let sha = m.identity.executable_sha256.clone();
    // Unsigned is explicit in the file.
    let doc: Value = serde_json::from_slice(&std::fs::read(r.build_path(&sha)).unwrap()).unwrap();
    assert_eq!(doc["signature"]["status"], "unsigned");

    let key = RustoneSigningKey::generate();
    r.sign_build(&l, &sha, &key).unwrap();
    // Unknown key until trusted.
    r.rebuild_indexes(&l).unwrap();
    assert!(!r.validate().unwrap().ok());
    let ring = Keyring {
        schema_version: 1,
        keys: vec![key.trusted_key(Some("test".into()))],
    };
    std::fs::write(
        r.root().join("keys/trusted.json"),
        bedrock_data_core::canonical::to_pretty_of(&ring).unwrap(),
    )
    .unwrap();
    let rep = r.validate().unwrap();
    assert!(rep.ok(), "{:?}", rep.errors);
    assert_eq!(rep.signatures_verified, 1);
    // Re-signing is refused.
    assert!(matches!(
        r.sign_build(&l, &sha, &key),
        Err(bedrock_data_core::Error::Conflict(_))
    ));
    // Tampering with a signed manifest is caught by validate.
    let p = r.build_path(&sha);
    let t = std::fs::read_to_string(&p)
        .unwrap()
        .replace("98095547", "98095548");
    std::fs::write(&p, t).unwrap();
    assert!(!r.validate().unwrap().ok());
}

#[test]
fn schema_rejects_malformed_documents() {
    let m = manifest("1.26.66.1", 'b');
    let good = serde_json::to_value(&m).unwrap();
    validate_schema(SchemaKind::Build, &good).unwrap();
    for (path, bad) in [
        ("/identity/executable_sha256", json!("XYZ")),
        ("/identity/version", json!("1.2")),
        ("/identity/platform", json!("macos")),
        ("/schema_version", json!(2)),
        ("/signature", json!({"status": "signed"})),
    ] {
        let mut d = good.clone();
        *d.pointer_mut(path).unwrap() = bad;
        assert!(
            validate_schema(SchemaKind::Build, &d).is_err(),
            "{path} should be rejected"
        );
    }
    let mut extra = good.clone();
    extra["surprise"] = json!(1);
    assert!(validate_schema(SchemaKind::Build, &extra).is_err());
    let mut missing = good;
    missing.as_object_mut().unwrap().remove("inspection");
    assert!(validate_schema(SchemaKind::Build, &missing).is_err());
}

#[test]
fn compatibility_requires_evidence() {
    let (_d, r, l) = reg();
    let sha: Sha256 = "b".repeat(64).parse().unwrap();
    let base = |status| CompatRecord {
        executable_sha256: sha.clone(),
        rustone_version: "0.1.0".into(),
        foundation_version: None,
        status,
        analysis_result: None,
        evidence: vec![],
        dynamic_tests: vec![],
        recorded_at: bedrock_data_core::now(),
    };
    assert!(
        r.add_compat(&l, base(CompatibilityStatus::Unverified))
            .is_ok()
    );
    assert!(
        r.add_compat(&l, base(CompatibilityStatus::StaticCompatible))
            .is_err()
    );
    assert!(
        r.add_compat(&l, base(CompatibilityStatus::Incompatible))
            .is_err()
    );
    let ev = Evidence {
        kind: "symbol-resolution".into(),
        description: "all 412 hooks resolved".into(),
        reference: None,
    };
    let mut s = base(CompatibilityStatus::StaticCompatible);
    s.evidence.push(ev.clone());
    r.add_compat(&l, s).unwrap();
    let mut rt = base(CompatibilityStatus::RuntimeCompatible);
    rt.evidence.push(ev.clone());
    assert!(
        r.add_compat(&l, rt.clone()).is_err(),
        "runtime claim needs a passing dynamic test"
    );
    rt.dynamic_tests.push(DynamicTest {
        name: "boot".into(),
        outcome: TestOutcome::Failed,
        ran_at: bedrock_data_core::now(),
        notes: None,
    });
    assert!(r.add_compat(&l, rt.clone()).is_err());
    rt.dynamic_tests = vec![DynamicTest {
        name: "boot".into(),
        outcome: TestOutcome::Passed,
        ran_at: bedrock_data_core::now(),
        notes: None,
    }];
    r.add_compat(&l, rt).unwrap();
    let f = r.load_compat(&sha).unwrap().unwrap();
    assert_eq!(f.records.len(), 3);
    assert_eq!(f.current_status(), CompatibilityStatus::RuntimeCompatible);
    // Never changes the build manifests directory.
    assert!(r.list_builds().unwrap().is_empty());
}

#[test]
fn concurrent_writers_are_excluded() {
    let (_d, r, _l) = reg();
    assert!(
        r.lock().is_err(),
        "second lock must fail while the first is held"
    );
}

#[test]
fn find_build_by_prefix_and_label() {
    let (_d, r, l) = reg();
    r.put_build(&l, &manifest("1.26.66.1", 'b')).unwrap();
    assert!(r.find_build("bbbbbbbb").is_ok());
    assert!(r.find_build("1.26.66.1:linux").is_ok());
    r.put_build(&l, &manifest("1.26.66.1", 'c')).unwrap();
    assert!(
        r.find_build("1.26.66.1")
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
    assert!(r.find_build("9.9.9.9").is_err());
}
