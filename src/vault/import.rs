//! Install verified remote unit groups into a local generation.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::fingerprint;
use crate::util::{self, metadata_nofollow, now_secs};

use super::harvest::{make_read_only, set_stamp, sweep_staging};
use super::layout::{
    GENERATION_MARKER, ensure_store_root, lock_generation, units_dir, write_marker,
};
use super::manifest::{
    FileEntry, Manifest, SupersededFile, UnitEntry, UnitOrigin, canonical_rel, load_manifest,
    save_manifest,
};

// ── remote import ───────────────────────────────────────────────────────────

/// Where a remote file's verified bytes live locally.
pub enum ImportSource {
    /// Already decoded bytes (the cache blob for a `none` compression).
    Raw(PathBuf),
    /// Stored gzip bytes; the decoded size/hash are in the index.
    Gzip(PathBuf),
}

/// One verified file to install into a vault generation.
pub struct ImportFile {
    pub path: String,
    pub dest: String,
    pub size: u64,
    pub sha256: String,
    pub role: String,
    pub source: ImportSource,
}

/// One verified unit group to install into a vault generation.
pub struct ImportUnit {
    pub name: String,
    pub profile: String,
    pub memo: String,
    pub hash: String,
    pub version: Option<String>,
    pub stamp: u64,
    pub layout: fingerprint::UnitLayout,
    pub files: Vec<ImportFile>,
}

/// What one import did.
#[derive(Debug, Default)]
pub struct ImportReport {
    pub stored: usize,
    pub skipped: usize,
    pub files: usize,
    pub bytes: u64,
}

/// Install verified remote units into one generation.
///
/// The caller has already verified the signed index and every file hash. This
/// writer is the only step that touches the local vault: it stages complete
/// unit groups under hidden names, stamps raw files to the unit stamp, keeps
/// the store read-only, preserves gzip objects under the local decoded-hash
/// path, merges the manifest once and re-signs it with the local key.
///
/// An existing identical unit keeps its files; a conflicting local unit or a
/// destination already owned by another unit keeps the local copy and is
/// reported as skipped. Import never overwrites a local unit. `origin` is the
/// publisher that signed the index these units came from; it is recorded so a
/// later key revocation can refuse to seed them locally.
pub fn import_units(
    store_root: &Path,
    generation: &str,
    toolchain: &str,
    units: &[ImportUnit],
    origin: Option<&UnitOrigin>,
) -> Result<ImportReport> {
    util::validate_component(generation, "generation")?;
    if units.is_empty() {
        return Ok(ImportReport::default());
    }
    ensure_store_root(store_root)?;
    let generation_root = store_root.join(generation);
    util::create_private_dir_all(&generation_root)?;
    write_marker(&generation_root.join(GENERATION_MARKER))?;
    let units_root = units_dir(store_root, generation);
    util::create_private_dir_all(&units_root)?;
    let _lock = lock_generation(store_root, generation)?;
    sweep_staging(&units_root)?;

    let loaded = load_manifest(store_root, generation)?;
    let had_manifest = loaded.is_some();
    let mut manifest = loaded.unwrap_or_else(|| Manifest {
        parity_key: generation.to_string(),
        toolchain: toolchain.to_string(),
        created: now_secs(),
        updated: 0,
        units: Vec::new(),
        mac: String::new(),
        signature: String::new(),
    });
    if manifest.toolchain.is_empty() {
        manifest.toolchain = toolchain.to_string();
    }

    // Match the manifest's case-insensitive identity: a differently-cased
    // name is the same unit on the filesystems the store targets.
    let mut index: std::collections::HashMap<String, usize> = manifest
        .units
        .iter()
        .enumerate()
        .map(|(at, entry)| (unit_identity(&entry.name), at))
        .collect();
    let mut owners: std::collections::HashMap<String, String> = manifest
        .units
        .iter()
        .flat_map(|entry| {
            entry.files.iter().map(move |file| {
                (
                    import_dest_key(&entry.profile, &file.dest),
                    unit_identity(&entry.name),
                )
            })
        })
        .collect();
    let mut report = ImportReport::default();
    let mut renamed: Vec<PathBuf> = Vec::new();
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut provenance_changed = false;

    let result = (|| -> Result<()> {
        for unit in units {
            let mut entry = import_entry(unit, origin)?;

            let replace_slot = match index.get(&unit_identity(&unit.name)) {
                Some(&slot) if same_import_unit(&manifest.units[slot], &entry) => {
                    // Identical bytes signed by the current publisher: refresh
                    // a stale remote origin without rewriting any file. A
                    // locally harvested entry (origin `None`) keeps the
                    // stronger local provenance.
                    let existing = &mut manifest.units[slot];
                    if existing.origin.is_some() && existing.origin != entry.origin {
                        existing.origin = entry.origin.clone();
                        provenance_changed = true;
                    }
                    report.skipped += 1;
                    continue;
                }
                // A verified index from the current publisher replaces a unit
                // that was imported under a revoked key, even when its bytes
                // differ. Local harvests (no origin) are never replaced.
                Some(&slot)
                    if matches!(
                        (&manifest.units[slot].origin, origin),
                        (Some(old), Some(new)) if old.key_id != new.key_id
                    ) =>
                {
                    // The old entry leaves the manifest, so restore would no
                    // longer see its files as revoked. Carry the old file
                    // fingerprints with the replacement so a reused view can
                    // drop those bytes.
                    let old = &manifest.units[slot];
                    entry.superseded = old.superseded.clone();
                    entry.superseded.extend(
                        old.files
                            .iter()
                            .filter(|file| !file.sha256.is_empty())
                            .map(|file| SupersededFile {
                                dest: file.dest.clone(),
                                size: file.size,
                                sha256: file.sha256.clone(),
                            }),
                    );
                    entry
                        .superseded
                        .sort_by(|a, b| a.dest.cmp(&b.dest).then(a.sha256.cmp(&b.sha256)));
                    entry.superseded.dedup();
                    Some(slot)
                }
                Some(_) => {
                    eprintln!(
                        "import: keeping local unit {} (remote copy differs)",
                        unit.name
                    );
                    report.skipped += 1;
                    continue;
                }
                None => None,
            };
            if entry.files.iter().any(|file| {
                owners
                    .get(&import_dest_key(&entry.profile, &file.dest))
                    .is_some_and(|owner| owner != &unit_identity(&entry.name))
            }) {
                eprintln!(
                    "import: skipping unit {} (destination already owned by another unit)",
                    unit.name
                );
                report.skipped += 1;
                continue;
            }

            let stage = units_root.join(format!(
                ".{}.import.tmp-{}-{}",
                unit.name,
                std::process::id(),
                util::temp_nonce()
            ));
            util::create_private_dir_all(&stage)?;
            let final_dir = units_root.join(&unit.name);
            let backup = replace_slot.map(|_| {
                units_root.join(format!(
                    ".{}.import.old-{}-{}",
                    unit.name,
                    std::process::id(),
                    util::temp_nonce()
                ))
            });
            let installed = (|| -> Result<()> {
                for file in &unit.files {
                    let rel = util::validate_rel(&file.path, "import file path")?;
                    let dst = stage.join(&rel);
                    if let Some(parent) = dst.parent() {
                        util::create_private_dir_all(parent)?;
                    }
                    match &file.source {
                        ImportSource::Raw(src) => {
                            install_import_raw(&dst, src, file.size, &file.sha256, unit.stamp)?;
                        }
                        ImportSource::Gzip(src) => {
                            let object = install_import_blob(
                                &generation_root,
                                &file.sha256,
                                file.size,
                                src,
                            )?;
                            let src_object = generation_root.join(&object);
                            match fs::hard_link(&src_object, &dst) {
                                Ok(()) => {}
                                Err(_) => {
                                    fs::copy(&src_object, &dst).with_context(|| {
                                        format!(
                                            "linking {} -> {}",
                                            src_object.display(),
                                            dst.display()
                                        )
                                    })?;
                                    make_read_only(&dst)?;
                                }
                            }
                        }
                    }
                }

                match metadata_nofollow(&final_dir) {
                    Ok(meta) if meta.is_dir() => match &backup {
                        // Keep the revoked copy until the manifest commits so a
                        // failed replacement can be rolled back.
                        Some(backup) => {
                            fs::rename(&final_dir, backup).with_context(|| {
                                format!("retiring {} for replacement", final_dir.display())
                            })?;
                            backups.push((final_dir.clone(), backup.clone()));
                        }
                        None => util::remove_tree(store_root, &final_dir)?,
                    },
                    Ok(_) => anyhow::bail!(
                        "import target {} is not a real directory",
                        final_dir.display()
                    ),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("inspecting {}", final_dir.display()));
                    }
                }
                fs::rename(&stage, &final_dir)
                    .with_context(|| format!("installing imported unit {}", final_dir.display()))?;
                Ok(())
            })();
            if let Err(err) = installed {
                let _ = util::remove_tree(store_root, &stage);
                return Err(err).with_context(|| format!("importing unit {}", unit.name));
            }
            renamed.push(final_dir);

            let identity = unit_identity(&entry.name);
            owners.retain(|_, owner| owner != &identity);
            for file in &entry.files {
                owners.insert(
                    import_dest_key(&entry.profile, &file.dest),
                    identity.clone(),
                );
            }
            report.files += entry.files.len();
            report.bytes = report
                .bytes
                .saturating_add(entry.files.iter().map(|file| file.size).sum::<u64>());
            report.stored += 1;
            match replace_slot {
                Some(slot) => manifest.units[slot] = entry,
                None => {
                    index.insert(unit_identity(&entry.name), manifest.units.len());
                    manifest.units.push(entry);
                }
            }
        }

        if report.stored > 0 || provenance_changed {
            manifest.units.sort_by(|a, b| {
                (a.profile.as_str(), a.name.as_str()).cmp(&(b.profile.as_str(), b.name.as_str()))
            });
            manifest.updated = now_secs();
            save_manifest(store_root, generation, &manifest)?;
        }
        Ok(())
    })();

    if let Err(err) = result {
        for dir in renamed.iter().rev() {
            let _ = util::remove_tree(store_root, dir);
        }
        for (final_dir, backup) in backups.iter().rev() {
            let _ = fs::rename(backup, final_dir);
        }
        if !had_manifest {
            // Keep the generation lock through cleanup: a concurrent import
            // must not save a manifest this failed import then deletes.
            let _ = util::remove_tree(store_root, &generation_root);
        }
        return Err(err);
    }
    for (_, backup) in &backups {
        let _ = util::remove_tree(store_root, backup);
    }
    if !had_manifest && report.stored == 0 {
        let _ = util::remove_tree(store_root, &generation_root);
    }
    Ok(report)
}

/// Units that are not in the target generation yet. A same-name entry counts
/// as present even when its content differs: import keeps the local copy, so
/// there is nothing to fetch for it. An entry imported under another publisher
/// key counts as missing even when its content matches, so import can
/// re-endorse it under the current key; restore never seeds it otherwise.
pub fn missing_import_units(
    store_root: &Path,
    generation: &str,
    units: &[ImportUnit],
    origin: Option<&UnitOrigin>,
) -> Result<Vec<usize>> {
    if units.is_empty() || !store_root.exists() {
        return Ok((0..units.len()).collect());
    }
    let Some(manifest) = load_manifest(store_root, generation)? else {
        return Ok((0..units.len()).collect());
    };
    let present: std::collections::HashSet<&str> = manifest
        .units
        .iter()
        .filter(|entry| match (&entry.origin, origin) {
            (Some(existing), Some(incoming)) => {
                existing.key_id == incoming.key_id
                    && (incoming.fingerprint.is_none()
                        || existing.fingerprint == incoming.fingerprint)
            }
            // Local harvest has no origin; the local unit is authoritative.
            (None, _) | (_, None) => true,
        })
        .map(|entry| entry.name.as_str())
        .collect();
    Ok(units
        .iter()
        .enumerate()
        .filter(|(_, unit)| !present.contains(unit.name.as_str()))
        .map(|(at, _)| at)
        .collect())
}

fn import_entry(unit: &ImportUnit, origin: Option<&UnitOrigin>) -> Result<UnitEntry> {
    let mut entry = UnitEntry {
        name: unit.name.clone(),
        profile: unit.profile.clone(),
        memo: unit.memo.clone(),
        hash: unit.hash.clone(),
        version: unit.version.clone(),
        stamp: unit.stamp,
        layout: Some(unit.layout),
        origin: origin.cloned(),
        superseded: Vec::new(),
        files: Vec::with_capacity(unit.files.len()),
    };
    for file in &unit.files {
        anyhow::ensure!(
            file.sha256.len() == 64 && file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "import file {} has an invalid SHA-256",
            file.path
        );
        entry.files.push(FileEntry {
            // Store the canonical spelling the file was staged under, so the
            // recorded path and the store agree byte for byte.
            path: canonical_rel(&file.path, "import file path")?,
            dest: canonical_rel(&file.dest, "import destination path")?,
            size: file.size,
            sha256: file.sha256.clone(),
            role: file.role.clone(),
            object: match file.source {
                ImportSource::Gzip(_) => {
                    Some(format!("blobs/{}/{}.gz", &file.sha256[..2], file.sha256))
                }
                ImportSource::Raw(_) => None,
            },
        });
    }
    entry.validate()?;
    Ok(entry)
}

fn unit_identity(name: &str) -> String {
    name.to_lowercase()
}

fn import_dest_key(profile: &str, dest: &str) -> String {
    format!(
        "{}/{}",
        profile.to_ascii_lowercase(),
        dest.to_ascii_lowercase()
    )
}

fn same_import_unit(left: &UnitEntry, right: &UnitEntry) -> bool {
    if left.hash != right.hash
        || left.profile != right.profile
        || left.memo != right.memo
        || left.stamp != right.stamp
    {
        return false;
    }
    let files = |entry: &UnitEntry| {
        let mut files: Vec<_> = entry
            .files
            .iter()
            .map(|file| {
                (
                    file.path.clone(),
                    file.dest.clone(),
                    file.size,
                    file.sha256.clone(),
                    file.role.clone(),
                )
            })
            .collect();
        files.sort();
        files
    };
    files(left) == files(right)
}

fn install_import_raw(dst: &Path, src: &Path, size: u64, sha256: &str, stamp: u64) -> Result<()> {
    let parent = dst.parent().context("import destination has no parent")?;
    let mut input = util::open_regular(src, false)
        .with_context(|| format!("opening imported file {}", src.display()))?;
    let (tmp, ()) = util::with_temp_file(parent, "import", "", 0o600, |output| {
        util::copy_verified(&mut input, output, size, sha256, src)?;
        output.flush()?;
        output.sync_all()?;
        Ok(())
    })?;
    if let Err(err) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("installing {}", dst.display()));
    }
    set_stamp(dst, stamp)?;
    make_read_only(dst)?;
    Ok(())
}

fn install_import_blob(
    generation_root: &Path,
    sha256: &str,
    size: u64,
    src: &Path,
) -> Result<String> {
    let object = format!("blobs/{}/{}.gz", &sha256[..2], sha256);
    let final_path = generation_root.join(&object);
    if metadata_nofollow(&final_path).is_ok() {
        verify_import_blob(&final_path, size, sha256)?;
        return Ok(object);
    }
    let parent = final_path
        .parent()
        .context("import blob path has no parent")?;
    util::create_private_dir_all(parent)?;
    let mut input = util::open_regular(src, false)
        .with_context(|| format!("opening imported blob {}", src.display()))?;
    let (tmp, ()) = util::with_temp_file(parent, "import-blob", ".gz", 0o600, |output| {
        util::copy_capped(&mut input, output, util::MAX_FILE_BYTES, src)?;
        output.flush()?;
        output.sync_all()?;
        Ok(())
    })?;
    if let Err(err) = verify_import_blob(&tmp, size, sha256) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match fs::hard_link(&tmp, &final_path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            verify_import_blob(&final_path, size, sha256)?;
        }
        Err(_) => {
            if final_path.exists() {
                let _ = fs::remove_file(&tmp);
                verify_import_blob(&final_path, size, sha256)?;
            } else if let Err(err) = fs::rename(&tmp, &final_path) {
                let _ = fs::remove_file(&tmp);
                return Err(err)
                    .with_context(|| format!("installing imported blob {}", final_path.display()));
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = util::open_regular(&final_path, false)?;
        file.set_permissions(fs::Permissions::from_mode(0o444))?;
    }
    Ok(object)
}

fn verify_import_blob(path: &Path, size: u64, sha256: &str) -> Result<()> {
    let (found_size, found_hash) = util::decompress_file_hashed(path, true, size)?;
    anyhow::ensure!(
        found_size == size && found_hash == sha256,
        "imported blob {} does not match its signed size/SHA-256",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn origin(key_id: &str) -> UnitOrigin {
        UnitOrigin {
            endpoint: "https://cache.example/root".into(),
            key_id: key_id.into(),
            fingerprint: None,
        }
    }

    pub(super) fn raw_unit(
        name: &str,
        memo: &str,
        dest: &str,
        body: &[u8],
        source: &Path,
    ) -> Result<ImportUnit> {
        let file = source.join(memo);
        fs::write(&file, body)?;
        Ok(ImportUnit {
            name: name.into(),
            profile: "debug".into(),
            memo: memo.into(),
            hash: "aabbccddeeff0011".into(),
            version: None,
            stamp: now_secs(),
            layout: fingerprint::UnitLayout::Classic,
            files: vec![ImportFile {
                path: memo.into(),
                dest: dest.into(),
                size: body.len() as u64,
                sha256: crate::vault::hex_encode(&Sha256::digest(body)),
                role: "memo".into(),
                source: ImportSource::Raw(file),
            }],
        })
    }

    #[test]
    fn failed_final_install_removes_the_staged_unit() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let first = raw_unit(
            "first-0000000000000001",
            "lib-first",
            "deps/libfirst",
            b"first",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[first], None)?;

        let units_root = units_dir(store.path(), "generation");
        fs::write(units_root.join("second-0000000000000002"), b"occupied")?;
        let second = raw_unit(
            "second-0000000000000002",
            "lib-second",
            "deps/libsecond",
            b"second",
            source.path(),
        )?;
        assert!(import_units(store.path(), "generation", "test", &[second], None).is_err());

        let leftovers: Vec<_> = fs::read_dir(&units_root)?
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".import.tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover staging: {leftovers:?}");
        Ok(())
    }

    #[test]
    fn case_variant_unit_is_kept_before_replacement() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let local = raw_unit(
            "Demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"local",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[local], None)?;

        let remote = raw_unit(
            "demo-0000000000000001",
            "lib-demo-other",
            "deps/libdemo-other",
            b"remote",
            source.path(),
        )?;
        let report = import_units(store.path(), "generation", "test", &[remote], None)?;
        assert_eq!(report.stored, 0);
        assert_eq!(report.skipped, 1);

        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(manifest.units.len(), 1);
        assert_eq!(manifest.units[0].name, "Demo-0000000000000001");
        Ok(())
    }

    #[test]
    fn imported_paths_are_stored_in_canonical_form() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let body = b"demo";
        let file = source.path().join("lib-demo");
        fs::write(&file, body)?;
        let unit = ImportUnit {
            name: "demo-0000000000000001".into(),
            profile: "debug".into(),
            memo: "lib-demo".into(),
            hash: "aabbccddeeff0011".into(),
            version: None,
            stamp: now_secs(),
            layout: fingerprint::UnitLayout::Classic,
            files: vec![ImportFile {
                path: "deps\\lib-demo.rlib".into(),
                dest: ".fingerprint\\demo-0000000000000001\\lib-demo".into(),
                size: body.len() as u64,
                sha256: crate::vault::hex_encode(&Sha256::digest(body)),
                role: "artifact".into(),
                source: ImportSource::Raw(file),
            }],
        };
        import_units(store.path(), "generation", "test", &[unit], None)?;

        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        let unit = &manifest.units[0];
        let entry = &unit.files[0];
        assert_eq!(entry.path, "deps/lib-demo.rlib");
        assert_eq!(entry.dest, ".fingerprint/demo-0000000000000001/lib-demo");
        assert!(
            units_dir(store.path(), "generation")
                .join(&unit.name)
                .join(&entry.path)
                .is_file(),
            "the stored file must live at the recorded path"
        );
        Ok(())
    }

    #[test]
    fn import_records_the_signing_publisher() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        let signed_by = origin("ed25519:0123456789abcdef");
        import_units(
            store.path(),
            "generation",
            "test",
            &[unit],
            Some(&signed_by),
        )?;

        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(manifest.units[0].origin.as_ref(), Some(&signed_by));
        Ok(())
    }

    #[test]
    fn identical_content_is_reendorsed_under_a_new_key() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        let old = origin("ed25519:0123456789abcdef");
        let new = origin("ed25519:fedcba9876543210");
        import_units(store.path(), "generation", "test", &[unit], Some(&old))?;
        let before = load_manifest(store.path(), "generation")?.expect("manifest");

        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        // `raw_unit` derives the stamp from the clock; reuse the stored unit so
        // the content comparison sees identical metadata.
        let unit = ImportUnit {
            stamp: before.units[0].stamp,
            ..unit
        };
        let report = import_units(store.path(), "generation", "test", &[unit], Some(&new))?;
        assert_eq!(report.stored, 0, "identical bytes are not rewritten");
        assert_eq!(report.skipped, 1);
        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(
            manifest.units[0].origin.as_ref(),
            Some(&new),
            "the current publisher re-endorses the same content"
        );
        Ok(())
    }

    #[test]
    fn local_origin_survives_a_remote_import() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[unit], None)?;

        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        let before = load_manifest(store.path(), "generation")?.expect("manifest");
        let unit = ImportUnit {
            stamp: before.units[0].stamp,
            ..unit
        };
        import_units(
            store.path(),
            "generation",
            "test",
            &[unit],
            Some(&origin("ed25519:0123456789abcdef")),
        )?;
        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(
            manifest.units[0].origin, None,
            "a locally harvested unit keeps its stronger provenance"
        );
        Ok(())
    }

    #[test]
    fn current_publisher_replaces_a_revoked_unit() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let old = origin("ed25519:0123456789abcdef");
        let new = origin("ed25519:fedcba9876543210");
        let first = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"old",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[first], Some(&old))?;

        let replacement = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"new",
            source.path(),
        )?;
        let report = import_units(
            store.path(),
            "generation",
            "test",
            &[replacement],
            Some(&new),
        )?;
        assert_eq!(report.stored, 1, "the revoked unit is replaced");
        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(manifest.units.len(), 1);
        assert_eq!(manifest.units[0].origin.as_ref(), Some(&new));
        let stored = units_dir(store.path(), "generation")
            .join(&manifest.units[0].name)
            .join(&manifest.units[0].files[0].path);
        assert_eq!(fs::read(&stored)?, b"new");
        let leftovers: Vec<_> = fs::read_dir(units_dir(store.path(), "generation"))?
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".import.old-"))
            .collect();
        assert!(leftovers.is_empty(), "backup left behind: {leftovers:?}");
        Ok(())
    }

    #[test]
    fn local_unit_is_not_replaced_by_a_remote_copy() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let local = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"local",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[local], None)?;

        let remote = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"remote",
            source.path(),
        )?;
        let report = import_units(
            store.path(),
            "generation",
            "test",
            &[remote],
            Some(&origin("ed25519:0123456789abcdef")),
        )?;
        assert_eq!(report.stored, 0);
        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(manifest.units[0].origin, None, "local provenance is kept");
        let stored = units_dir(store.path(), "generation")
            .join(&manifest.units[0].name)
            .join(&manifest.units[0].files[0].path);
        assert_eq!(fs::read(&stored)?, b"local");
        Ok(())
    }

    #[test]
    fn foreign_origin_counts_as_missing_for_reimport() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        let old = origin("ed25519:0123456789abcdef");
        let new = origin("ed25519:fedcba9876543210");
        import_units(store.path(), "generation", "test", &[unit], Some(&old))?;

        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        assert_eq!(
            missing_import_units(store.path(), "generation", &[unit], Some(&new))?,
            vec![0],
            "re-import is needed to re-endorse under the current pin"
        );

        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        assert!(
            missing_import_units(store.path(), "generation", &[unit], Some(&old))?.is_empty(),
            "the same publisher already supplied this unit"
        );
        Ok(())
    }
}

#[cfg(test)]
mod fingerprint_provenance_tests {
    use super::tests::raw_unit;
    use super::*;

    #[test]
    fn missing_fingerprint_provenance_is_reimported() -> Result<()> {
        let store = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let old = UnitOrigin {
            endpoint: "https://cache.example/root".into(),
            key_id: "ed25519:0123456789abcdef".into(),
            fingerprint: None,
        };
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        import_units(store.path(), "generation", "test", &[unit], Some(&old))?;
        let stored = load_manifest(store.path(), "generation")?.expect("manifest");

        let new = UnitOrigin {
            fingerprint: Some("ed25519:00112233445566778899aabbccddeeff".into()),
            ..old
        };
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        assert_eq!(
            missing_import_units(store.path(), "generation", &[unit], Some(&new))?,
            vec![0],
            "a fingerprint pin re-imports a unit without fingerprint provenance"
        );
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        // `raw_unit` derives the stamp from the clock; reuse the stored unit so
        // the reimport sees identical metadata and only refreshes provenance.
        let unit = ImportUnit {
            stamp: stored.units[0].stamp,
            ..unit
        };
        let report = import_units(store.path(), "generation", "test", &[unit], Some(&new))?;
        assert_eq!(report.stored, 0, "identical bytes are not rewritten");
        let manifest = load_manifest(store.path(), "generation")?.expect("manifest");
        assert_eq!(
            manifest.units[0].origin.as_ref(),
            Some(&new),
            "the reimport records the fingerprint provenance"
        );
        let unit = raw_unit(
            "demo-0000000000000001",
            "lib-demo",
            "deps/libdemo",
            b"demo",
            source.path(),
        )?;
        assert!(
            missing_import_units(store.path(), "generation", &[unit], Some(&new))?.is_empty(),
            "the refreshed origin proves the fingerprint"
        );
        Ok(())
    }
}
