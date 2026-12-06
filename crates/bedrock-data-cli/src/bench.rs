use std::{path::Path, time::Instant};

use bedrock_data_core::Result;
use bedrock_data_integrity::{Sha256Hasher, hash_file};
use bedrock_data_registry::Registry;
use serde_json::{Value, json};

use crate::output::{bytes, emit};

/// Peak resident set size of this process in KiB (Linux only).
fn peak_rss_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
}

fn dir_stats(dir: &Path) -> Value {
    let mut sizes: Vec<u64> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .collect()
        })
        .unwrap_or_default();
    sizes.sort_unstable();
    json!({"files": sizes.len(), "total_bytes": sizes.iter().sum::<u64>(), "min_bytes": sizes.first(), "max_bytes": sizes.last()})
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

pub fn run(registry: &Registry, binary: Option<&Path>, runs: usize, json: bool) -> Result<()> {
    let runs = runs.max(1);
    let mut out = serde_json::Map::new();
    out.insert("note".into(), json!("measured on this machine, this run; peak_rss is the process high-water mark and only increases"));

    // Hashing throughput.
    let mut hash = vec![];
    let (label, size) = if let Some(b) = binary {
        let mut secs = vec![];
        let mut size = 0;
        for _ in 0..runs {
            let t = Instant::now();
            size = hash_file(b)?.1;
            secs.push(t.elapsed().as_secs_f64());
        }
        hash = secs;
        (format!("file {}", b.display()), size)
    } else {
        let chunk = vec![0xA5u8; 1 << 20];
        let mut secs = vec![];
        for _ in 0..runs {
            let t = Instant::now();
            let mut h = Sha256Hasher::new();
            for _ in 0..256 {
                h.update(&chunk);
            }
            let _ = h.finalize();
            secs.push(t.elapsed().as_secs_f64());
        }
        hash = if hash.is_empty() { secs } else { hash };
        (
            "synthetic 256 MiB buffer (no --binary given)".into(),
            256 << 20,
        )
    };
    let med = median(&mut hash);
    out.insert("sha256_throughput".into(), json!({"input": label, "bytes": size, "runs": runs, "median_seconds": med, "mib_per_second": (size as f64 / 1048576.0) / med, "peak_rss_kib": peak_rss_kib()}));

    // Binary inspection.
    if let Some(b) = binary {
        let mut secs = vec![];
        for _ in 0..runs {
            let t = Instant::now();
            let _ = bedrock_data_inspect::inspect_file(b)?;
            secs.push(t.elapsed().as_secs_f64());
        }
        let min = secs.iter().cloned().fold(f64::MAX, f64::min);
        let med = median(&mut secs);
        out.insert("inspection".into(), json!({"binary": b, "runs": runs, "min_seconds": min, "median_seconds": med, "includes": "full-file SHA-256, header parsing and SHA-256 of every file-backed section", "peak_rss_kib": peak_rss_kib()}));
    }

    // Registry read.
    let t = Instant::now();
    let releases = registry.list_releases()?;
    let builds = registry.list_builds()?;
    let read = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let rep = registry.validate()?;
    let validate = t.elapsed().as_secs_f64();
    out.insert("registry".into(), json!({"releases": releases.len(), "builds": builds.len(), "read_all_seconds": read, "validate_seconds": validate, "validate_ok": rep.ok(),
        "manifest_sizes": {"builds": dir_stats(&registry.builds_dir()), "releases": dir_stats(&registry.releases_dir()), "channels": dir_stats(&registry.channels_dir())}, "peak_rss_kib": peak_rss_kib()}));

    let v = Value::Object(out);
    emit(json, &v, || {
        let h = &v["sha256_throughput"];
        let mut s = format!(
            "SHA-256     {:.0} MiB/s  ({}, median of {} run(s))\n",
            h["mib_per_second"].as_f64().unwrap(),
            h["input"].as_str().unwrap(),
            runs
        );
        if let Some(i) = v.get("inspection") {
            s += &format!(
                "Inspection  median {:.3}s, min {:.3}s\n",
                i["median_seconds"].as_f64().unwrap(),
                i["min_seconds"].as_f64().unwrap()
            );
        }
        let r = &v["registry"];
        s += &format!(
            "Registry    read {} release(s) + {} build(s) in {:.4}s; validate {:.4}s\n",
            r["releases"],
            r["builds"],
            r["read_all_seconds"].as_f64().unwrap(),
            r["validate_seconds"].as_f64().unwrap()
        );
        s += &format!(
            "Manifests   builds {} total in {} file(s)\n",
            bytes(
                r["manifest_sizes"]["builds"]["total_bytes"]
                    .as_u64()
                    .unwrap_or(0)
            ),
            r["manifest_sizes"]["builds"]["files"]
        );
        if let Some(k) = r["peak_rss_kib"].as_u64() {
            s += &format!("Peak RSS    {} MiB", k / 1024);
        } else {
            s += "Peak RSS    n/a on this OS";
        }
        s
    });
    Ok(())
}
