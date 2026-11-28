//! Unit tests for the doctor internals.

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use crate::who;

use super::checks::*;
use super::policy::*;
use super::*;

fn stamp(path: &Path, secs: u64) -> Result<()> {
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    fs::File::options()
        .write(true)
        .open(path)?
        .set_modified(time)?;
    Ok(())
}

fn le_hex(value: u64) -> String {
    value
        .to_le_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Write one classic-layout unit: memo, optional fingerprint JSON with
/// dependency triples, and optionally a stamped artifact.
fn write_unit(
    root: &Path,
    package: &str,
    suffix: &str,
    memo: &str,
    deps: &[(u64, &str)],
    artifact_at: Option<u64>,
) -> Result<()> {
    let dir = root
        .join("debug/.fingerprint")
        .join(format!("{package}-{suffix}"));
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(format!("lib-{package}")), memo)?;
    let deps_json: Vec<String> = deps
        .iter()
        .map(|(hash, name)| format!("[{hash},\"{name}\",false,{hash}]"))
        .collect();
    fs::write(
        dir.join(format!("lib-{package}.json")),
        format!(
            r#"{{"rustc":5244445300240561903,"features":"[]","declared_features":"[]","deps":[{}]}}"#,
            deps_json.join(",")
        ),
    )?;
    if let Some(at) = artifact_at {
        fs::create_dir_all(root.join("debug/deps"))?;
        let artifact = root
            .join("debug/deps")
            .join(format!("lib{package}-{suffix}.rlib"));
        fs::write(&artifact, [1u8; 32])?;
        stamp(&artifact, at)?;
    }
    Ok(())
}

#[test]
fn mtime_violations_count_units_not_dependency_edges() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (first, second) = (1u64, 2u64);
    write_unit(
        root.path(),
        "dep_a",
        "1111111111111111",
        &le_hex(first),
        &[],
        Some(1_700_000_600),
    )?;
    write_unit(
        root.path(),
        "dep_b",
        "2222222222222222",
        &le_hex(second),
        &[],
        Some(1_700_000_700),
    )?;
    write_unit(
        root.path(),
        "top",
        "3333333333333333",
        "3333333333333333",
        &[(first, "dep_a"), (second, "dep_b")],
        Some(1_700_000_000),
    )?;

    let rows = who::collect(root.path())?;
    let checks = check_mtime_ordering(&rows);
    assert!(
        matches!(checks[0].level, Level::Warn),
        "{}",
        checks[0].message
    );
    assert!(
        checks[0].message.contains("1 unit(s)"),
        "two newer deps are still one recompiling unit: {}",
        checks[0].message
    );
    assert!(
        checks[0].message.contains("2 edge(s) checked"),
        "both timestamped edges were inspected: {}",
        checks[0].message
    );
    assert_eq!(checks.len(), 2, "one example for one affected unit");
    Ok(())
}

#[test]
fn mtime_check_ignores_edges_without_timestamps() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dep = 1u64;
    write_unit(
        root.path(),
        "dep_a",
        "1111111111111111",
        &le_hex(dep),
        &[],
        Some(1_700_000_600),
    )?;
    // The dependent has no artifact, so the edge cannot be judged.
    write_unit(
        root.path(),
        "top",
        "3333333333333333",
        "3333333333333333",
        &[(dep, "dep_a")],
        None,
    )?;

    let rows = who::collect(root.path())?;
    let checks = check_mtime_ordering(&rows);
    assert_eq!(checks.len(), 1);
    assert!(
        matches!(checks[0].level, Level::Info),
        "{}",
        checks[0].message
    );
    assert!(
        checks[0].message.contains("not checked"),
        "got: {}",
        checks[0].message
    );
    Ok(())
}

#[test]
fn absolute_wrapper_is_checked_directly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let wrapper = dir.path().join("wrapper-tool");
    fs::write(&wrapper, b"")?;
    assert_eq!(
        wrapper_location(&wrapper.to_string_lossy()),
        Some(wrapper.clone())
    );
    assert!(wrapper_location(&dir.path().join("missing-tool").to_string_lossy()).is_none());
    Ok(())
}

#[test]
fn cargo_jobs_prefers_extensionless_config() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cargo = root.path().join(".cargo");
    fs::create_dir_all(&cargo)?;
    fs::write(cargo.join("config"), "[build]\njobs = 3\n")?;
    fs::write(cargo.join("config.toml"), "[build]\njobs = 9\n")?;
    assert_eq!(cargo_jobs_between(root.path()).as_deref(), Some("3"));
    Ok(())
}

#[test]
fn cargo_jobs_uses_nearest_ancestor() -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join(".cargo"))?;
    fs::write(
        root.path().join(".cargo/config.toml"),
        "[build]\njobs = 4\n",
    )?;
    let nested = root.path().join("crates/app");
    fs::create_dir_all(nested.join(".cargo"))?;
    fs::write(nested.join(".cargo/config.toml"), "[build]\njobs = 5\n")?;
    assert_eq!(cargo_jobs_between(&nested).as_deref(), Some("5"));
    Ok(())
}

#[test]
fn build_dir_env_override_is_judged_against_the_cache() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cache = root.path().join("cache");
    let elsewhere = root.path().join("elsewhere");
    let aligned = check_build_dir_override(&cache, &cache.to_string_lossy());
    assert!(matches!(aligned.level, Level::Pass), "{}", aligned.message);
    let drifting = check_build_dir_override(&cache, &elsewhere.to_string_lossy());
    assert!(
        matches!(drifting.level, Level::Warn),
        "{}",
        drifting.message
    );
    assert!(drifting.message.contains("CARGO_BUILD_BUILD_DIR"));
    Ok(())
}

#[test]
fn wild_is_matched_by_file_name_not_substring() {
    assert!(linker_flags_target_wild(
        "--ld-path=/home/dev/.cargo/bin/wild"
    ));
    assert!(linker_flags_target_wild(
        r#"["--ld-path=C:\tools\wild.exe"]"#
    ));
    assert!(linker_flags_target_wild("--ld-path=wild"));
    assert!(linker_flags_target_wild("-C link-arg=-fuse-ld=wild"));
    assert!(!linker_flags_target_wild(
        "--ld-path=/opt/wild-thing/bin/ld"
    ));
    assert!(!linker_flags_target_wild("--ld-path=/opt/lld/wildly"));
}

#[test]
fn failed_unit_scan_skips_orphan_diagnosis() -> Result<()> {
    let root = tempfile::tempdir()?;
    fs::create_dir_all(root.path().join("debug/incremental/orphan-abc123/session"))?;
    let checks = incremental_checks(root.path(), None);
    assert_eq!(checks.len(), 1);
    assert!(
        matches!(checks[0].level, Level::Info),
        "{}",
        checks[0].message
    );
    assert!(
        checks[0].message.contains("skipped"),
        "{}",
        checks[0].message
    );
    assert!(
        !checks
            .iter()
            .any(|check| check.message.contains("without a live fingerprint")),
        "no orphan claim without a unit scan"
    );
    Ok(())
}
