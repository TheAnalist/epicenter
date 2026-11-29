//! Read-only parser for cargo's `.fingerprint/` state: parses each unit
//! directory into a [`Unit`] (kind, hashes, fingerprint JSON, dep-info) and
//! attaches the artifacts that belong to it.
//!
//! Directory layout as written by cargo:
//! ```text
//! <build>/<profile>/.fingerprint/<package>-<16hex>/
//!   <memo-file>            ← TEXT, 16 hex chars = the authoritative memo hash
//!   <memo-file>.json       ← serialized Fingerprint (schema below)
//!   dep-<memo-file>        ← binary EncodedDepInfo (not parsed here)
//!   invoked.timestamp      ← optional, ignorable
//! ```
//! `<memo-file>` names the target kind: `lib-serde` (lib),
//! `build-script-build` (compile build script), `run-build-script-build`
//! (run build script), or the bin name.
//!
//! Cargo's new build-dir layout (nightly 1.99+ with `-Zbuild-dir-new-layout`,
//! on by default there; stable 1.100+) writes one directory per unit instead:
//! ```text
//! <build>/<profile>/build/<package>/<16hex>/
//!   fingerprint/   ← the same files as the classic `.fingerprint/<pkg>-<hex>/`
//!   out/           ← the artifacts the classic layout kept in `<profile>/deps/`
//!   run/           ← run-build-script state (classic `build/<anchor>/`)
//! ```
//! Both layouts can coexist in one build dir (a stable and a nightly build
//! sharing the cache), so [`read_units`] discovers units by shape. The
//! [`layout_for_cargo`] helper decides which layout a child build will write,
//! which `exec` uses to seed the matching units.
//!
//! JSON schema — mostly opaque HASH NUMBERS plus two human facts:
//! `{rustc, features, declared_features, target, profile, path, deps,
//!  local, rustflags, config, compile_kind}` where `features` /
//! `declared_features` are STRINGS containing serialized JSON arrays.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::metadata_nofollow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    Lib,
    BuildScriptCompile,
    BuildScriptRun,
    Other,
}

impl UnitKind {
    pub fn label(self) -> &'static str {
        match self {
            UnitKind::Lib => "lib",
            UnitKind::BuildScriptCompile => "build.rs",
            UnitKind::BuildScriptRun => "build-run",
            UnitKind::Other => "other",
        }
    }
}

/// Which build-dir layout produced a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnitLayout {
    /// Cargo 1.91–1.99 stable: `<profile>/.fingerprint/<pkg>-<hash>/` +
    /// `<profile>/deps/`.
    Classic,
    /// Cargo nightly 1.99+ / stable 1.100+:
    /// `<profile>/build/<pkg>/<hash>/{fingerprint,out}/`.
    New,
}

impl UnitLayout {
    pub fn label(self) -> &'static str {
        match self {
            UnitLayout::Classic => "classic",
            UnitLayout::New => "new",
        }
    }
}

/// The per-unit directory of the new build-dir layout:
/// ```text
/// <build-dir>/<profile>/build/<package>/<hash>/
///    fingerprint/   ↔ the classic `.fingerprint/<package>-<hash>/` contents
///    out/           ↔ the artifacts classic kept in `deps/`
/// ```
/// `<hash>` is the unit hash — the classic fingerprint-dir suffix.
#[derive(Debug, Clone)]
pub struct NewUnitLayout {
    /// `debug` / `release` …
    profile: String,
    /// `anyhow`, `serde_core`, …
    package: String,
    /// `9709d57b46b8d526`
    hash: String,
}

impl NewUnitLayout {
    pub fn new(profile: &str, package: &str, hash: &str) -> Self {
        Self {
            profile: profile.to_string(),
            package: package.to_string(),
            hash: hash.to_string(),
        }
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// `<build>/<profile>/build/<package>/<hash>`
    pub fn unit_dir(&self, build_root: &Path) -> PathBuf {
        build_root
            .join(&self.profile)
            .join("build")
            .join(&self.package)
            .join(&self.hash)
    }

    /// `<build>/<profile>/build/<package>/<hash>/fingerprint`
    pub fn fingerprint_dir(&self, build_root: &Path) -> PathBuf {
        self.unit_dir(build_root).join("fingerprint")
    }

    /// `<build>/<profile>/build/<package>/<hash>/out`
    pub fn out_dir(&self, build_root: &Path) -> PathBuf {
        self.unit_dir(build_root).join("out")
    }
}

/// Which layout a cargo of this version writes. `version` is the output of
/// `cargo --version` (e.g. `cargo 1.99.0-nightly (7c83d4cc0 …)`); `args` is
/// the child argv, scanned for `-Zbuild-dir-new-layout`.
///
/// Rules (the feature is nightly-first):
/// - stable/beta ≥ 1.100 → new (the new layout ships in 1.100);
/// - nightly ≥ 1.99 → new (nightly 1.99 enables the flag by default);
/// - nightly < 1.99 with `-Zbuild-dir-new-layout` → new;
/// - everything else → classic (covers 1.91 … 1.99 stable).
pub fn layout_for_cargo(version: &str, args: &[String]) -> UnitLayout {
    let Some((major, minor)) = parse_cargo_version(version) else {
        return UnitLayout::Classic;
    };
    let nightly = version.contains("-nightly");
    if major > 1 || (major == 1 && minor >= 100) {
        return UnitLayout::New;
    }
    if nightly && minor >= 99 {
        return UnitLayout::New;
    }
    if nightly && has_new_layout_flag(args) {
        return UnitLayout::New;
    }
    UnitLayout::Classic
}

/// `cargo 1.99.0-nightly (7c83d4cc0 …)` → `(1, 99)`.
pub fn parse_cargo_version(text: &str) -> Option<(u64, u64)> {
    let token = text
        .split_whitespace()
        .find(|part| part.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
    let mut parts = token.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// `-Zbuild-dir-new-layout` or `-Z build-dir-new-layout` in an argv.
pub fn has_new_layout_flag(args: &[String]) -> bool {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "-Z" {
            if let Some(next) = iter.next() {
                if next == "build-dir-new-layout" || next.starts_with("build-dir-new-layout=") {
                    return true;
                }
            }
        } else if let Some(rest) = arg.strip_prefix("-Z") {
            if rest == "build-dir-new-layout" || rest.starts_with("build-dir-new-layout=") {
                return true;
            }
        }
    }
    false
}

/// One file in a unit's fingerprint directory. Captured by the read that
/// parses that directory, so harvest does not have to visit it again.
#[derive(Debug, Clone)]
pub(crate) struct SeenFile {
    pub name: String,
    /// `memo` | `fingerprint` | `dep-info` | `extra`, as the manifest records it.
    pub role: &'static str,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

/// One parsed unit directory, in either build-dir layout.
#[derive(Debug, Clone)]
pub struct Unit {
    /// `serde-102a33f055a8d229`
    pub dir_name: String,
    /// `serde` (dir name minus the 16-hex suffix)
    pub package: String,
    /// `102a33f055a8d229` — == the deps/ filename suffix
    pub dir_suffix: String,
    /// `debug` / `release` …
    pub profile: String,
    pub kind: UnitKind,
    /// Which build-dir layout this unit came from.
    pub layout: UnitLayout,
    /// Directory holding the memo/json/dep files:
    /// classic `.fingerprint/<pkg>-<hash>`, new `build/<pkg>/<hash>/fingerprint`.
    pub fingerprint_dir: PathBuf,
    /// New-layout unit root (`<profile>/build/<pkg>/<hash>`); equal to
    /// `fingerprint_dir` in the classic layout.
    pub unit_dir: PathBuf,
    /// Name of the memo file (`lib-serde`, `build-script-build`, …)
    pub memo_file: String,
    /// Content of the memo file — the authoritative hash
    pub memo_hash: Option<String>,
    pub json: Option<FingerprintJson>,
    pub dep_info: Option<PathBuf>,
    /// Every regular file in the unit dir, with the metadata the parser
    /// already read. Harvest builds its plan from this instead of re-reading.
    pub(crate) files_seen: Vec<SeenFile>,
}

impl Unit {
    /// View-relative directory that holds this unit's fingerprint state.
    pub fn fingerprint_rel(&self) -> String {
        match self.layout {
            UnitLayout::Classic => format!(".fingerprint/{}", self.dir_name),
            UnitLayout::New => {
                format!("build/{}/{}/fingerprint", self.package, self.dir_suffix)
            }
        }
    }
}

/// Typed view of the serialized Fingerprint schema.
#[derive(Debug, Clone, Default)]
pub struct FingerprintJson {
    /// Toolchain identity — the #1 cache-key invalidator.
    pub rustc: String,
    pub features: Vec<String>,
    pub declared_features: Vec<String>,
    /// `[dep-id, dep-name, flag, unit-hash]` triples, simplified.
    pub deps: Vec<DepRef>,
    /// Opaque hashes (reported as-is).
    pub target: String,
    pub profile: String,
    pub path: String,
    pub config: String,
    pub compile_kind: String,
    pub rustflags: Vec<String>,
    /// `local[].CheckDepInfo.dep_info` paths (relative to the build dir).
    pub dep_info_paths: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DepRef {
    pub name: String,
    pub unit_hash: String,
}

impl DepRef {
    /// The dependency's **memo hash** — the join key between a dependency
    /// edge and the unit that owns it.
    ///
    /// Cargo stores a dependency's fingerprint hash as a u64 in the
    /// fingerprint JSON, and writes the same value into the dependency's
    /// memo file as hex of its **little-endian** bytes (cargo's `to_hex`).
    /// Example: serde's `serde_core` entry `9416646317397223793`
    /// resolves to `serde_core-…/lib-serde_core` = `71a9f323efa5ae82`
    /// (the same number, in opposite byte order).
    pub fn memo_hash(&self) -> Option<String> {
        let value: u64 = self.unit_hash.parse().ok()?;
        let mut out = String::with_capacity(16);
        for byte in value.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
        Some(out)
    }
}

/// Parse `<package>-<16hex>` into (package, hex).
fn split_dir_name(dir_name: &str) -> Option<(String, String)> {
    let (pkg, hex) = dir_name.rsplit_once('-')?;
    Some((pkg.to_string(), hex.to_string()))
}

/// The target kind a memo file name implies (`lib-serde`, `build-script-build`, …).
pub fn classify_kind(memo_file: &str) -> UnitKind {
    if memo_file.starts_with("lib") {
        UnitKind::Lib
    } else if memo_file.starts_with("run") {
        UnitKind::BuildScriptRun
    } else if memo_file.contains("build-script") || memo_file.starts_with("build") {
        UnitKind::BuildScriptCompile
    } else {
        UnitKind::Other
    }
}

/// `features`/`declared_features` are strings holding a JSON array — unwrap.
fn parse_string_array(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Value::String(text) => serde_json::from_str::<Vec<String>>(text)
            .unwrap_or_else(|_| text.split_whitespace().map(str::to_string).collect()),
        _ => Vec::new(),
    }
}

fn parse_u64_field(json: &Value, key: &str) -> String {
    match json.get(key) {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) if !other.is_null() => other.to_string(),
        _ => String::new(),
    }
}

fn parse_fingerprint_json(json: &Value) -> FingerprintJson {
    let deps = json
        .get("deps")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let arr = item.as_array()?;
                    let unit_hash = match arr.get(3)? {
                        Value::Number(number) => number.to_string(),
                        Value::String(text) => text.clone(),
                        _ => return None,
                    };
                    Some(DepRef {
                        name: arr.get(1)?.as_str()?.to_string(),
                        unit_hash,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let dep_info_paths = json
        .get("local")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("CheckDepInfo")?
                        .get("dep_info")?
                        .as_str()
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    FingerprintJson {
        rustc: parse_u64_field(json, "rustc"),
        features: json
            .get("features")
            .map(parse_string_array)
            .unwrap_or_default(),
        declared_features: json
            .get("declared_features")
            .map(parse_string_array)
            .unwrap_or_default(),
        deps,
        target: parse_u64_field(json, "target"),
        profile: parse_u64_field(json, "profile"),
        path: parse_u64_field(json, "path"),
        config: parse_u64_field(json, "config"),
        compile_kind: parse_u64_field(json, "compile_kind"),
        rustflags: json
            .get("rustflags")
            .map(parse_string_array)
            .unwrap_or_default(),
        dep_info_paths,
    }
}

/// Parse a serialized `<memo>.json` fingerprint — from a build dir or from
/// the vault's stored copy; both hold the same cargo-written bytes.
pub fn parse_fingerprint(text: &str) -> Option<FingerprintJson> {
    serde_json::from_str::<Value>(text)
        .ok()
        .map(|value| parse_fingerprint_json(&value))
}

/// Read every unit directory in both build-dir layouts:
/// `<profile>/.fingerprint/<pkg>-<hash>/` (classic) and
/// `<profile>/build/<pkg>/<hash>/fingerprint/` (new). Both may coexist in
/// one build dir, so this is shape-based rather than a single global mode.
pub fn read_units(build_root: &Path) -> Result<Vec<Unit>> {
    let mut units = Vec::new();
    let mut budget = crate::util::ScanBudget::new("build units");
    for profile_entry in fs::read_dir(build_root)
        .with_context(|| format!("reading build dir {}", build_root.display()))?
    {
        budget.spend()?;
        let profile_entry = profile_entry?;
        if !metadata_nofollow(&profile_entry.path()).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let profile = profile_entry.file_name().to_string_lossy().into_owned();
        if crate::util::validate_component(&profile, "profile").is_err() {
            continue;
        }
        let profile_dir = profile_entry.path();

        // Classic layout: <profile>/.fingerprint/<pkg>-<hash>/
        let fp_root = profile_dir.join(".fingerprint");
        if metadata_nofollow(&fp_root).is_ok_and(|meta| meta.is_dir()) {
            for unit_entry in
                fs::read_dir(&fp_root).with_context(|| format!("reading {}", fp_root.display()))?
            {
                budget.spend()?;
                let unit_entry = unit_entry?;
                if !metadata_nofollow(&unit_entry.path()).is_ok_and(|meta| meta.is_dir()) {
                    continue;
                }
                if let Some(unit) = read_classic_unit(&profile, &unit_entry.path()) {
                    units.push(unit);
                }
            }
        }

        // New layout: <profile>/build/<pkg>/<hash>/fingerprint/
        let build_dir = profile_dir.join("build");
        if metadata_nofollow(&build_dir).is_ok_and(|meta| meta.is_dir()) {
            for package_entry in fs::read_dir(&build_dir)
                .with_context(|| format!("reading {}", build_dir.display()))?
            {
                budget.spend()?;
                let package_entry = package_entry?;
                if !metadata_nofollow(&package_entry.path()).is_ok_and(|meta| meta.is_dir()) {
                    continue;
                }
                let package = package_entry.file_name().to_string_lossy().into_owned();
                if crate::util::validate_component(&package, "package").is_err() {
                    continue;
                }
                for hash_entry in fs::read_dir(package_entry.path())
                    .with_context(|| format!("reading {}", package_entry.path().display()))?
                {
                    budget.spend()?;
                    let hash_entry = hash_entry?;
                    if !metadata_nofollow(&hash_entry.path()).is_ok_and(|meta| meta.is_dir()) {
                        continue;
                    }
                    let hash = hash_entry.file_name().to_string_lossy().into_owned();
                    if !looks_like_hash(&hash) {
                        continue;
                    }
                    if !metadata_nofollow(&hash_entry.path().join("fingerprint"))
                        .is_ok_and(|meta| meta.is_dir())
                    {
                        continue;
                    }
                    if let Some(unit) = read_new_unit(build_root, &profile, &package, &hash) {
                        units.push(unit);
                    }
                }
            }
        }
    }
    Ok(units)
}

/// Memo hash → index of the unit that owns it. First wins on duplicates.
pub fn memo_index(units: &[Unit]) -> HashMap<String, usize> {
    let mut index = HashMap::new();
    for (position, unit) in units.iter().enumerate() {
        if let Some(hash) = unit.memo_hash.as_deref() {
            index.entry(hash.to_string()).or_insert(position);
        }
    }
    index
}

/// Resolve one dependency edge against a memo index.
pub fn resolve_dep(index: &HashMap<String, usize>, dep: &DepRef) -> Option<usize> {
    index.get(dep.memo_hash()?.as_str()).copied()
}

/// Every unit's dependency edges, resolved to indices in `units`.
///
/// Unresolved edges — a dependency absent from this view, or one recorded
/// against a secondary memo file of a shared dir — are dropped: a partial
/// graph is useful, a wrong edge would be worse than a missing one.
pub fn dep_edges(units: &[Unit]) -> Vec<Vec<usize>> {
    let index = memo_index(units);
    units
        .iter()
        .map(|unit| {
            unit.json
                .as_ref()
                .map(|json| {
                    json.deps
                        .iter()
                        .filter_map(|dep| resolve_dep(&index, dep))
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect()
}

fn read_classic_unit(profile: &str, unit_dir: &Path) -> Option<Unit> {
    let dir_name = unit_dir.file_name()?.to_string_lossy().into_owned();
    if crate::util::validate_component(&dir_name, "unit name").is_err() {
        return None;
    }
    let (package, dir_suffix) = split_dir_name(&dir_name)?;
    let parsed = parse_unit_files(unit_dir)?;
    Some(Unit {
        dir_name,
        package,
        dir_suffix,
        profile: profile.to_string(),
        kind: parsed.kind,
        layout: UnitLayout::Classic,
        fingerprint_dir: unit_dir.to_path_buf(),
        unit_dir: unit_dir.to_path_buf(),
        memo_file: parsed.memo_file,
        memo_hash: Some(parsed.memo_hash),
        json: parsed.json,
        dep_info: parsed.dep_info,
        files_seen: parsed.files,
    })
}

fn read_new_unit(build_root: &Path, profile: &str, package: &str, hash: &str) -> Option<Unit> {
    let layout = NewUnitLayout::new(profile, package, hash);
    let fingerprint_dir = layout.fingerprint_dir(build_root);
    let parsed = parse_unit_files(&fingerprint_dir)?;
    Some(Unit {
        dir_name: format!("{package}-{hash}"),
        package: package.to_string(),
        dir_suffix: hash.to_string(),
        profile: profile.to_string(),
        kind: parsed.kind,
        layout: UnitLayout::New,
        unit_dir: layout.unit_dir(build_root),
        fingerprint_dir,
        memo_file: parsed.memo_file,
        memo_hash: Some(parsed.memo_hash),
        json: parsed.json,
        dep_info: parsed.dep_info,
        files_seen: parsed.files,
    })
}

struct ParsedUnit {
    kind: UnitKind,
    memo_file: String,
    memo_hash: String,
    json: Option<FingerprintJson>,
    dep_info: Option<PathBuf>,
    files: Vec<SeenFile>,
}

/// Parse the contents of a fingerprint directory — identical in both layouts.
fn parse_unit_files(unit_dir: &Path) -> Option<ParsedUnit> {
    let mut candidates: Vec<(String, String)> = Vec::new(); // (name, content)
    let mut dep_info: Option<PathBuf> = None;
    let mut json_paths: Vec<PathBuf> = Vec::new();
    let mut files: Vec<SeenFile> = Vec::new();

    for entry in fs::read_dir(unit_dir).ok()? {
        let entry = entry.ok()?;
        // Only regular files: never read a FIFO/device/symlink planted by a
        // build script (harvest would otherwise hang or copy a secret).
        let entry_meta = match metadata_nofollow(&entry.path()) {
            Ok(meta) => meta,
            // A symlink/reparse entry was skipped before too.
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => continue,
            // A metadata error used to abort parsing this unit.
            Err(_) => return None,
        };
        if !entry_meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let size = entry_meta.len();
        let modified = entry_meta.modified().ok();
        if name.starts_with("dep-") {
            dep_info = Some(entry.path());
            files.push(SeenFile {
                name,
                role: "dep-info",
                size,
                modified,
            });
            continue;
        }
        if name.ends_with(".json") {
            json_paths.push(entry.path());
            files.push(SeenFile {
                name,
                role: "fingerprint",
                size,
                modified,
            });
            continue;
        }
        if name == "invoked.timestamp" {
            continue;
        }
        // Only bounded files are memo candidates. Larger state is still a
        // stored extra (`plan_unit` used to include it).
        if size > 4 * 1024 * 1024 {
            files.push(SeenFile {
                name,
                role: "extra",
                size,
                modified,
            });
            continue;
        }
        let content = crate::util::read_small_text(&entry.path(), 4 * 1024 * 1024)
            .ok()?
            .trim()
            .to_string();
        // Every hash-shaped file is a memo, exactly as the old planning pass
        // classified them (a unit can hold more than one).
        let role = if looks_like_hash(&content) {
            "memo"
        } else {
            "extra"
        };
        files.push(SeenFile {
            name: name.clone(),
            role,
            size,
            modified,
        });
        candidates.push((name, content));
    }

    let (memo_file, memo_hash) = pick_memo(candidates)?;
    let kind = classify_kind(&memo_file);
    // Cargo always names the fingerprint `<memo>.json`. Taking any `.json`
    // would let a hand-written unit pass a stray JSON as provenance.
    let wanted = format!("{memo_file}.json");
    let json = json_paths
        .iter()
        .find(|path| {
            path.file_name()
                .map(|name| name == wanted.as_str())
                .unwrap_or(false)
        })
        .and_then(|path| crate::util::read_small_text(path, 4 * 1024 * 1024).ok())
        .and_then(|text| parse_fingerprint(&text));
    Some(ParsedUnit {
        kind,
        memo_file,
        memo_hash,
        json,
        dep_info,
        files,
    })
}

/// Choose the memo file among a unit dir's remaining files: the one whose
/// content is a 16-hex hash. Cargo also keeps cached diagnostics in the same
/// directory (`output-*`) — those are state, not fingerprints. When nothing
/// looks like a hash the first candidate is used anyway, so a corrupted unit
/// still shows up in forensics instead of disappearing.
fn pick_memo(mut candidates: Vec<(String, String)>) -> Option<(String, String)> {
    if candidates.is_empty() {
        return None;
    }
    let index = candidates
        .iter()
        .position(|(_, content)| looks_like_hash(content))
        .unwrap_or(0);
    Some(candidates.remove(index))
}

/// A fingerprint memo file holds exactly 16 hex characters.
pub(crate) fn looks_like_hash(text: &str) -> bool {
    text.len() == 16 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Directories that back a unit's artifacts (shared by the reader and by
/// `evict`): classic `build/<package>-<hex>/` anchors (dash/underscore and
/// bare-hash candidates), or the new per-unit root `build/<pkg>/<hash>/`.
pub(crate) fn build_anchor_dirs(build_root: &Path, unit: &Unit) -> Vec<PathBuf> {
    if unit.layout == UnitLayout::New {
        return vec![unit.unit_dir.clone()];
    }
    let build_dir = build_root.join(&unit.profile).join("build");
    let pkg_plain = &unit.package;
    let pkg_underscored = unit.package.replace('-', "_");
    let mut candidates = Vec::new();
    candidates.push(build_dir.join(format!("{pkg_underscored}-{}", unit.dir_suffix)));
    if pkg_plain != &pkg_underscored {
        candidates.push(build_dir.join(format!("{pkg_plain}-{}", unit.dir_suffix)));
    }
    candidates.push(build_dir.join(&unit.dir_suffix));
    candidates
}

/// One artifact file: path, size, mtime.
pub type StoredArtifact = (PathBuf, u64, Option<SystemTime>);

/// One pass over a profile's `deps/`, keyed by the suffix Cargo derives from
/// the unit's fingerprint hash. Artifact attach used to rescan the whole
/// directory for every unit (O(units × deps files)); this makes it one
/// directory read per profile.
#[derive(Default)]
pub(crate) struct DepsIndex {
    by_suffix: HashMap<Box<str>, Vec<StoredArtifact>>,
    /// The scan budget ran out before `deps/` was fully read, so a missing
    /// suffix may just not have been indexed yet.
    truncated: bool,
}

impl DepsIndex {
    /// Build the index for one profile. A missing, unreadable or symlinked
    /// `deps/` yields an empty index — the same outcome as the old per-unit
    /// probe. A hostile directory stops at the scan budget instead of walking
    /// forever, and is then marked [`is_truncated`](Self::is_truncated).
    pub(crate) fn load(profile_dir: &Path) -> Self {
        Self::load_with(profile_dir, &mut crate::util::ScanBudget::new("deps index"))
    }

    fn load_with(profile_dir: &Path, budget: &mut crate::util::ScanBudget) -> Self {
        let mut index = Self::default();
        let deps_dir = profile_dir.join("deps");
        // Never read through a symlinked/reparse `deps/` (the old per-unit
        // probe refused it the same way).
        if !metadata_nofollow(&deps_dir).is_ok_and(|meta| meta.is_dir()) {
            return index;
        }
        let Ok(entries) = fs::read_dir(&deps_dir) else {
            return index;
        };
        for entry in entries.flatten() {
            if !budget.take() {
                index.truncated = true;
                break;
            }
            // Regular files only; a symlink/FIFO here must not be copied.
            if !entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let name = entry.file_name();
            let Some(stem) = Path::new(&name).file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let Some((_, key)) = stem.rsplit_once('-') else {
                continue;
            };
            index.by_suffix.entry(key.into()).or_default().push((
                entry.path(),
                meta.len(),
                meta.modified().ok(),
            ));
        }
        index
    }

    /// Did the scan stop at the budget? An empty `matching` result from a
    /// truncated index proves nothing: the file may simply be unread.
    fn is_truncated(&self) -> bool {
        self.truncated
    }

    #[cfg(test)]
    fn load_with_limit(profile_dir: &Path, limit: u64) -> Self {
        Self::load_with(
            profile_dir,
            &mut crate::util::ScanBudget::with_limit(limit, "deps index"),
        )
    }

    /// Entries whose stem ends with `-<dir_suffix>` — the exact matcher the
    /// old linear scan used.
    fn matching(&self, dir_suffix: &str) -> impl Iterator<Item = StoredArtifact> + '_ {
        // A Cargo hash has no dash, so the key is the suffix itself. A suffix
        // that does contain one falls back to the last component plus a full
        // stem comparison, so semantics never change.
        let key = dir_suffix
            .rsplit_once('-')
            .map_or(dir_suffix, |(_, last)| last);
        let suffix = format!("-{dir_suffix}");
        self.by_suffix
            .get(key)
            .into_iter()
            .flatten()
            .filter(move |entry| {
                Path::new(&entry.0)
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| stem.ends_with(&suffix))
            })
            .cloned()
    }
}

/// Artifacts that belong to a unit, found by suffix (fingerprint dir hash
/// == deps filename suffix) — `deps/*-{hex}.rlib|rmeta|so…` and, for build
/// script units, the whole `build/{hex}/` subtree. Registry and workspace
/// units look identical here.
pub struct ArtifactInfo {
    pub paths: Vec<StoredArtifact>,
    pub bytes: u64,
    pub newest: Option<SystemTime>,
    /// A scan budget ran out before the artifact list was complete. An empty
    /// `paths` then proves nothing — the files may simply be unread.
    pub truncated: bool,
}

/// Artifacts for one unit, building a throwaway `deps/` index. Callers that
/// visit many units share one index through [`artifacts_for_indexed`].
pub fn artifacts_for(build_root: &Path, unit: &Unit) -> ArtifactInfo {
    let deps = DepsIndex::load(&build_root.join(&unit.profile));
    artifacts_for_indexed(build_root, unit, &deps)
}

/// [`artifacts_for`] with a profile index the caller built once.
pub(crate) fn artifacts_for_indexed(
    build_root: &Path,
    unit: &Unit,
    deps: &DepsIndex,
) -> ArtifactInfo {
    let mut paths = Vec::new();
    // A hostile view can hold millions of files. Stop collecting at the
    // budget: a truncated list leaves artifacts behind instead of walking
    // forever, and eviction never removes more than it saw.
    let mut budget = crate::util::ScanBudget::new("artifact scan");
    let truncated = match unit.layout {
        UnitLayout::Classic => {
            collect_classic_artifacts(build_root, unit, deps, &mut paths, &mut budget)
        }
        UnitLayout::New => collect_new_artifacts(unit, &mut paths, &mut budget),
    };

    let mut bytes = 0u64;
    let mut newest: Option<SystemTime> = None;
    for (_, size, mtime) in &paths {
        bytes = bytes.saturating_add(*size);
        if let Some(m) = mtime {
            if newest.map_or(true, |n| *m > n) {
                newest = Some(*m);
            }
        }
    }
    ArtifactInfo {
        paths,
        bytes,
        newest,
        truncated,
    }
}

/// Collect the classic layout's artifacts. Returns whether the list may be
/// incomplete because a scan budget ran out.
fn collect_classic_artifacts(
    build_root: &Path,
    unit: &Unit,
    deps: &DepsIndex,
    paths: &mut Vec<StoredArtifact>,
    budget: &mut crate::util::ScanBudget,
) -> bool {
    paths.extend(deps.matching(&unit.dir_suffix));

    if unit.kind != UnitKind::Lib {
        for candidate in build_anchor_dirs(build_root, unit) {
            if !metadata_nofollow(&candidate).is_ok_and(|meta| meta.is_dir()) {
                continue;
            }
            let mut walk = crate::util::SafeWalk::new(&candidate).walk_with(budget);
            for entry in walk.by_ref() {
                let Ok(entry) = entry else { continue };
                if !entry.file_type().is_file() {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    paths.push((entry.path().to_path_buf(), meta.len(), meta.modified().ok()));
                }
            }
            if walk.truncated() {
                return true;
            }
        }
    }
    deps.is_truncated()
}

/// New layout: artifacts live in the unit's `out/` (rustc link outputs,
/// build-script binaries), `run/` (run-build-script state) and at the unit
/// root (`output`, `stderr`, `stdout`, `root-output`, …). `fingerprint/` is
/// handled separately by the vault.
/// Collect the new layout's artifacts. Returns whether the list may be
/// incomplete because a scan budget ran out.
fn collect_new_artifacts(
    unit: &Unit,
    paths: &mut Vec<(PathBuf, u64, Option<SystemTime>)>,
    budget: &mut crate::util::ScanBudget,
) -> bool {
    for sub in ["out", "run"] {
        let dir = unit.unit_dir.join(sub);
        if !metadata_nofollow(&dir).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let mut walk = crate::util::SafeWalk::new(&dir).walk_with(budget);
        for entry in walk.by_ref() {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_file() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                paths.push((entry.path().to_path_buf(), meta.len(), meta.modified().ok()));
            }
        }
        if walk.truncated() {
            return true;
        }
    }
    let Ok(entries) = fs::read_dir(&unit.unit_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if !budget.take() {
            return true;
        }
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            paths.push((entry.path(), meta.len(), meta.modified().ok()));
        }
    }
    false
}

/// Read every unit's artifact list. One `deps/` index is built per profile
/// and shared read-only with the per-unit scan, so artifact attach is a hash
/// lookup instead of a directory rescan per unit.
pub(crate) fn read_rows(
    build_root: &Path,
    pool: Option<&rayon::ThreadPool>,
) -> Result<Vec<(Unit, ArtifactInfo)>> {
    let units = read_units(build_root)?;
    let mut deps: HashMap<String, DepsIndex> = HashMap::new();
    for unit in &units {
        if !deps.contains_key(&unit.profile) {
            let index = DepsIndex::load(&build_root.join(&unit.profile));
            deps.insert(unit.profile.clone(), index);
        }
    }
    let scan = |unit: Unit| {
        let index = &deps[&unit.profile];
        let arts = artifacts_for_indexed(build_root, &unit, index);
        (unit, arts)
    };
    Ok(match pool {
        Some(pool) if units.len() > 1 => pool.install(|| units.into_par_iter().map(scan).collect()),
        _ => units.into_iter().map(scan).collect(),
    })
}

/// The rustc identity a unit was built with.
pub(crate) fn rustc_of(unit: &Unit) -> String {
    unit.json
        .as_ref()
        .map(|json| json.rustc.clone())
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim sample from the live shared cache (1.97.1 generation).
    const SAMPLE_JSON: &str = r#"{"rustc":12019306335353385202,"features":"[\"default\", \"derive\", \"serde_derive\", \"std\"]","declared_features":"[\"alloc\", \"default\", \"derive\", \"rc\", \"serde_derive\", \"std\", \"unstable\"]","target":11327258112168116673,"profile":15657897354478470176,"path":14081935628356765094,"deps":[[6557439603276904804,"build_script_build",false,14091436140065671243],[11029742160753049355,"serde_core",false,8824494307375987869],[13312204359551525516,"serde_derive",false,16721730783038555939]],"local":[{"CheckDepInfo":{"dep_info":"debug\\.fingerprint\\serde-102a33f055a8d229\\dep-lib-serde","checksum":false}}],"rustflags":[],"config":9396254390672932401,"compile_kind":0}"#;

    #[test]
    fn reads_and_parses_synthetic_unit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let unit_dir = root
            .path()
            .join("debug/.fingerprint/serde-102a33f055a8d229");
        fs::create_dir_all(&unit_dir)?;
        // memo file: 16 hex chars, no trailing newline (verbatim format)
        fs::write(unit_dir.join("lib-serde"), "5d82713a7f2d05e2")?;
        fs::write(unit_dir.join("lib-serde.json"), SAMPLE_JSON)?;
        fs::write(unit_dir.join("dep-lib-serde"), [0u8; 69])?;
        fs::write(unit_dir.join("invoked.timestamp"), "")?;
        fs::create_dir_all(root.path().join("debug/deps"))?;
        fs::write(
            root.path()
                .join("debug/deps/libserde-102a33f055a8d229.rlib"),
            [0u8; 10],
        )?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 1);

        let unit = &units[0];
        assert_eq!(unit.package, "serde");
        assert_eq!(unit.dir_suffix, "102a33f055a8d229");
        assert_eq!(unit.profile, "debug");
        assert_eq!(unit.kind, UnitKind::Lib);
        assert_eq!(unit.memo_hash.as_deref(), Some("5d82713a7f2d05e2"));
        assert!(unit.dep_info.is_some());

        let json = unit.json.as_ref().expect("sample json must parse");
        assert_eq!(json.rustc, "12019306335353385202");
        assert!(json.features.contains(&"derive".to_string()));
        assert!(json.declared_features.contains(&"unstable".to_string()));
        assert_eq!(json.deps.len(), 3);
        assert_eq!(json.deps[1].name, "serde_core");
        assert_eq!(json.dep_info_paths.len(), 1);

        // Suffix-matching artifact attach.
        let arts = artifacts_for(root.path(), unit);
        assert_eq!(arts.paths.len(), 1);
        assert_eq!(arts.bytes, 10);
        assert!(arts.newest.is_some());
        Ok(())
    }

    #[test]
    fn reads_new_layout_units() -> Result<()> {
        let root = tempfile::tempdir()?;
        let unit_dir = root.path().join("debug/build/anyhow/9709d57b46b8d526");
        fs::create_dir_all(unit_dir.join("fingerprint"))?;
        fs::create_dir_all(unit_dir.join("out"))?;
        fs::write(unit_dir.join("fingerprint/lib-anyhow"), "5d82713a7f2d05e2")?;
        fs::write(unit_dir.join("fingerprint/lib-anyhow.json"), SAMPLE_JSON)?;
        fs::write(unit_dir.join("fingerprint/dep-lib-anyhow"), [0u8; 69])?;
        fs::write(unit_dir.join("fingerprint/invoked.timestamp"), "")?;
        fs::write(
            unit_dir.join("out/libanyhow-9709d57b46b8d526.rlib"),
            [0u8; 10],
        )?;
        fs::write(
            unit_dir.join("out/libanyhow-9709d57b46b8d526.rmeta"),
            [0u8; 5],
        )?;
        fs::write(unit_dir.join("out/anyhow-9709d57b46b8d526.d"), [0u8; 3])?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 1);
        let unit = &units[0];
        assert_eq!(unit.layout, UnitLayout::New);
        assert_eq!(unit.package, "anyhow");
        assert_eq!(unit.dir_suffix, "9709d57b46b8d526");
        assert_eq!(unit.dir_name, "anyhow-9709d57b46b8d526");
        assert_eq!(unit.memo_hash.as_deref(), Some("5d82713a7f2d05e2"));
        assert_eq!(unit.fingerprint_dir, unit_dir.join("fingerprint"));
        assert_eq!(unit.unit_dir, unit_dir);
        assert_eq!(
            unit.fingerprint_rel(),
            "build/anyhow/9709d57b46b8d526/fingerprint"
        );

        let arts = artifacts_for(root.path(), unit);
        assert_eq!(arts.paths.len(), 3, "rlib + rmeta + d");
        assert_eq!(arts.bytes, 18);
        Ok(())
    }

    #[test]
    fn reads_mixed_layouts_in_one_build_dir() -> Result<()> {
        let root = tempfile::tempdir()?;
        let classic = root
            .path()
            .join("debug/.fingerprint/serde-102a33f055a8d229");
        fs::create_dir_all(&classic)?;
        fs::write(classic.join("lib-serde"), "5d82713a7f2d05e2")?;
        fs::create_dir_all(root.path().join("debug/deps"))?;
        fs::write(
            root.path()
                .join("debug/deps/libserde-102a33f055a8d229.rlib"),
            [0u8; 4],
        )?;

        let new = root.path().join("release/build/anyhow/9709d57b46b8d526");
        fs::create_dir_all(new.join("fingerprint"))?;
        fs::create_dir_all(new.join("out"))?;
        fs::write(new.join("fingerprint/lib-anyhow"), "aaaaaaaaaaaaaaaa")?;
        fs::write(new.join("out/libanyhow-9709d57b46b8d526.rlib"), [0u8; 4])?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 2);
        assert!(
            units
                .iter()
                .any(|unit| unit.layout == UnitLayout::Classic && unit.profile == "debug")
        );
        assert!(
            units
                .iter()
                .any(|unit| unit.layout == UnitLayout::New && unit.profile == "release")
        );
        Ok(())
    }

    #[test]
    fn layout_decision_follows_cargo_version_and_flags() {
        let none: Vec<String> = Vec::new();
        let new_flag = vec!["-Zbuild-dir-new-layout".to_string()];
        let split_flag = vec!["-Z".to_string(), "build-dir-new-layout".to_string()];

        assert_eq!(
            layout_for_cargo("cargo 1.91.0 (000000000 2026-01-01)", &none),
            UnitLayout::Classic
        );
        assert_eq!(
            layout_for_cargo("cargo 1.99.0 (000000000 2026-01-01)", &none),
            UnitLayout::Classic
        );
        assert_eq!(
            layout_for_cargo("cargo 1.99.0-nightly (7c83d4cc0 2026-07-29)", &none),
            UnitLayout::New
        );
        assert_eq!(
            layout_for_cargo("cargo 1.98.0-nightly (000000000 2026-01-01)", &none),
            UnitLayout::Classic
        );
        assert_eq!(
            layout_for_cargo("cargo 1.98.0-nightly (000000000 2026-01-01)", &new_flag),
            UnitLayout::New
        );
        assert_eq!(
            layout_for_cargo("cargo 1.98.0-nightly (000000000 2026-01-01)", &split_flag),
            UnitLayout::New
        );
        assert_eq!(
            layout_for_cargo("cargo 1.100.0 (000000000 2026-01-01)", &none),
            UnitLayout::New
        );
        assert_eq!(layout_for_cargo("garbage", &none), UnitLayout::Classic);
    }

    #[test]
    fn run_units_attach_their_build_tree() -> Result<()> {
        let root = tempfile::tempdir()?;
        let unit_dir = root.path().join("debug/.fingerprint/x-1122334455667788");
        fs::create_dir_all(&unit_dir)?;
        fs::write(unit_dir.join("build-script-build"), "aaaabbbbccccdddd")?;
        fs::create_dir_all(root.path().join("debug/build/1122334455667788"))?;
        fs::write(
            root.path().join("debug/build/1122334455667788/output"),
            [0u8; 4],
        )?;
        fs::write(
            root.path().join("debug/build/1122334455667788/stderr"),
            [0u8; 6],
        )?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 1);
        let unit = &units[0];
        assert_eq!(unit.kind, UnitKind::BuildScriptCompile);
        let arts = artifacts_for(root.path(), unit);
        assert_eq!(arts.paths.len(), 2, "output + stderr attached");
        assert_eq!(arts.bytes, 10);
        assert!(arts.newest.is_some());
        Ok(())
    }

    #[test]
    fn cached_diagnostics_are_not_mistaken_for_the_memo() -> Result<()> {
        let root = tempfile::tempdir()?;
        let unit_dir = root
            .path()
            .join("debug/.fingerprint/serde-102a33f055a8d229");
        fs::create_dir_all(&unit_dir)?;
        fs::write(unit_dir.join("lib-serde"), "5d82713a7f2d05e2")?;
        fs::write(unit_dir.join("dep-lib-serde"), [0u8; 8])?;
        // Cargo's message cache: rendered diagnostics live in the same dir.
        fs::write(
            unit_dir.join("output-lib-serde"),
            r#"{"$message_type":"diagnostic","message":"unused import"}"#,
        )?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 1);
        let unit = &units[0];
        assert_eq!(unit.memo_file, "lib-serde", "the hash file wins");
        assert_eq!(unit.memo_hash.as_deref(), Some("5d82713a7f2d05e2"));
        let roles: Vec<(&str, &str)> = unit
            .files_seen
            .iter()
            .map(|file| (file.name.as_str(), file.role))
            .collect();
        assert!(roles.contains(&("lib-serde", "memo")), "{roles:?}");
        assert!(roles.contains(&("output-lib-serde", "extra")), "{roles:?}");
        Ok(())
    }

    #[test]
    fn dep_hashes_resolve_to_memo_hashes_little_endian() {
        // Example: serde's fingerprint lists serde_core as 9416646317397223793,
        // and serde_core-b468be6fa8c1f936/lib-serde_core contains 71a9f323efa5ae82.
        let dep = DepRef {
            name: "serde_core".into(),
            unit_hash: "9416646317397223793".into(),
        };
        assert_eq!(dep.memo_hash().as_deref(), Some("71a9f323efa5ae82"));

        let junk = DepRef {
            name: "x".into(),
            unit_hash: "not-a-number".into(),
        };
        assert!(junk.memo_hash().is_none());
    }

    #[test]
    fn dep_edges_join_the_graph_by_memo_hash() -> Result<()> {
        let root = tempfile::tempdir()?;
        let core = root
            .path()
            .join("debug/.fingerprint/serde_core-b468be6fa8c1f936");
        fs::create_dir_all(&core)?;
        fs::write(core.join("lib-serde_core"), "71a9f323efa5ae82")?;
        fs::create_dir_all(root.path().join("debug/deps"))?;
        fs::write(
            root.path()
                .join("debug/deps/libserde_core-b468be6fa8c1f936.rlib"),
            [0u8; 4],
        )?;

        let serde = root
            .path()
            .join("debug/.fingerprint/serde-746d173581f1a314");
        fs::create_dir_all(&serde)?;
        fs::write(serde.join("lib-serde"), "5d82713a7f2d05e2")?;
        fs::write(
            serde.join("lib-serde.json"),
            r#"{"deps":[[11029742160753049355,"serde_core",false,9416646317397223793]]}"#,
        )?;
        fs::write(
            root.path()
                .join("debug/deps/libserde-746d173581f1a314.rlib"),
            [0u8; 4],
        )?;

        let units = read_units(root.path())?;
        assert_eq!(units.len(), 2);
        let edges = dep_edges(&units);
        let serde_at = units.iter().position(|u| u.package == "serde").unwrap();
        let core_at = units
            .iter()
            .position(|u| u.package == "serde_core")
            .unwrap();
        assert_eq!(edges[serde_at], vec![core_at]);
        assert!(edges[core_at].is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_units_skips_a_symlinked_profile() -> Result<()> {
        let build = tempfile::tempdir()?;
        let victim = tempfile::tempdir()?;
        let unit_dir = victim.path().join(".fingerprint/pkg-1111222233334444");
        fs::create_dir_all(&unit_dir)?;
        // A real memo: without it `pick_memo` returns `None` and the test
        // would pass even if discovery followed the link.
        fs::write(unit_dir.join("lib-pkg"), "1111222233334444")?;
        let unit = read_classic_unit("debug", &unit_dir).expect("a valid memo parses");
        assert_eq!(unit.memo_hash.as_deref(), Some("1111222233334444"));

        std::os::unix::fs::symlink(victim.path(), build.path().join("debug"))?;
        assert!(read_units(build.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn pick_memo_prefers_hash_content_and_falls_back() {
        let candidates = vec![
            (
                "output-lib-x".to_string(),
                r#"{"message":"warning"}"#.to_string(),
            ),
            ("lib-x".to_string(), "5d82713a7f2d05e2".to_string()),
        ];
        let (name, hash) = pick_memo(candidates).expect("a memo exists");
        assert_eq!(name, "lib-x");
        assert_eq!(hash, "5d82713a7f2d05e2");

        // Nothing hash-shaped: the first candidate is the fallback, so a
        // corrupted unit still shows up in forensics instead of vanishing.
        let candidates = vec![("weird".to_string(), "not a hash".to_string())];
        let (name, _) = pick_memo(candidates).expect("fallback");
        assert_eq!(name, "weird");

        assert!(pick_memo(Vec::new()).is_none());
    }

    #[test]
    fn deps_index_matches_the_linear_suffix_scan() -> Result<()> {
        let root = tempfile::tempdir()?;
        let deps = root.path().join("debug/deps");
        fs::create_dir_all(&deps)?;
        for name in [
            "libfoo-1122334455667788.rlib",
            "libfoo-1122334455667788.rmeta",
            "libbar-8877665544332211.rlib",
            "weird-abc-def.rlib",
            "nohash.rlib",
        ] {
            fs::write(deps.join(name), [0u8; 4])?;
        }
        // A directory must never be indexed as an artifact.
        fs::create_dir(deps.join("dir-1122334455667788.rlib"))?;

        let index = DepsIndex::load(&root.path().join("debug"));
        let found: Vec<_> = index
            .matching("1122334455667788")
            .map(|(path, _, _)| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.contains(&"libfoo-1122334455667788.rlib".to_string()));

        assert_eq!(index.matching("8877665544332211").count(), 1);
        // The fallback path: a suffix that itself contains a dash.
        assert_eq!(index.matching("abc-def").count(), 1);
        // `-abc` is not the tail of `weird-abc-def`, exactly like `ends_with`.
        assert_eq!(index.matching("abc").count(), 0);
        assert_eq!(index.matching("0000000000000000").count(), 0);
        Ok(())
    }

    #[test]
    fn truncated_deps_index_never_reports_a_library_as_artifact_less() -> Result<()> {
        let root = tempfile::tempdir()?;
        let deps = root.path().join("debug/deps");
        fs::create_dir_all(&deps)?;
        for name in [
            "libfoo-1122334455667788.rlib",
            "libfoo-1122334455667788.rmeta",
            "libbar-8877665544332211.rlib",
        ] {
            fs::write(deps.join(name), [0u8; 4])?;
        }
        let full = DepsIndex::load(&root.path().join("debug"));
        assert!(!full.is_truncated());
        assert_eq!(full.matching("1122334455667788").count(), 2);

        let unit = Unit {
            dir_name: "foo-1122334455667788".into(),
            package: "foo".into(),
            dir_suffix: "1122334455667788".into(),
            profile: "debug".into(),
            kind: UnitKind::Lib,
            layout: UnitLayout::Classic,
            fingerprint_dir: root.path().join("debug/.fingerprint/foo-1122334455667788"),
            unit_dir: root.path().join("debug/.fingerprint/foo-1122334455667788"),
            memo_file: "lib-foo".into(),
            memo_hash: Some("1122334455667788".into()),
            json: None,
            dep_info: None,
            files_seen: Vec::new(),
        };

        let complete = artifacts_for_indexed(root.path(), &unit, &full);
        assert!(!complete.truncated);
        assert_eq!(
            complete.paths.len(),
            2,
            "the classic `.rlib` and `.rmeta` must attach"
        );

        let cut = DepsIndex::load_with_limit(&root.path().join("debug"), 1);
        assert!(
            cut.is_truncated(),
            "an exhausted budget must mark the index"
        );
        let partial = artifacts_for_indexed(root.path(), &unit, &cut);
        assert!(
            partial.truncated,
            "a truncated index must mark the artifact list incomplete"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn deps_index_refuses_a_symlinked_deps_dir() -> Result<()> {
        let root = tempfile::tempdir()?;
        let victim = tempfile::tempdir()?;
        fs::write(victim.path().join("libfoo-1122334455667788.rlib"), [0u8; 4])?;
        fs::create_dir_all(root.path().join("debug"))?;
        std::os::unix::fs::symlink(victim.path(), root.path().join("debug/deps"))?;
        let index = DepsIndex::load(&root.path().join("debug"));
        assert_eq!(index.matching("1122334455667788").count(), 0);
        Ok(())
    }
}
