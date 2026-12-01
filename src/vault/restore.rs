//! Restore: link or copy stored unit groups into a working dir.

use std::fs;
#[cfg(not(unix))]
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rayon::prelude::*;

use crate::fingerprint;
use crate::settings::LinkPolicy;
use crate::util;

#[cfg(not(unix))]
use super::harvest::set_stamp;
use super::identity::parity_key_of;
#[cfg(windows)]
use super::layout::require_private_windows_acl;
use super::layout::{
    check_store_trust, prepare_view_root, store_access, store_is_private, store_is_shared_mount,
    unit_name_matches, unit_package, units_dir,
};
use super::manifest::{FileEntry, UnitEntry, load_manifest};

/// Extensionless build-tree files are build-script binaries and helper
/// executables. They are copied/decompressed (never linked), so setting 0700
/// on the private view copy cannot mutate the read-only store. Out archives
/// and proc-macro objects keep their normal extension and link policy.
#[cfg(unix)]
fn needs_exec(file: &FileEntry) -> bool {
    if file.role != "build-tree" {
        return false;
    }
    let name = file.path.rsplit('/').next().unwrap_or(&file.path);
    !name.contains('.')
}

// ── restore ─────────────────────────────────────────────────────────────────

/// What one restore did.
#[derive(Debug, Default)]
pub struct RestoreReport {
    pub parity: String,
    pub target: PathBuf,
    pub units_linked: usize,
    pub units_already: usize,
    pub files_linked: usize,
    pub files_copied: usize,
    pub files_existing: usize,
    pub files_missing: usize,
    /// Units imported under a publisher key that is no longer pinned; restore
    /// deliberately leaves them out so revoked content is not seeded.
    pub units_revoked: usize,
    pub bytes: u64,
    pub errors: usize,
    /// Integrity failures (hash/size/owner/symlink). These abort `exec` and
    /// make `restore` exit non-zero; a merely missing unit stays fail-open.
    pub fatal_errors: usize,
    pub note: Option<String>,
}

impl RestoreReport {
    /// Merge an overlay store's restore into the primary report. Files the
    /// primary store already installed are not counted as "existing" twice.
    pub fn merge_secondary(&mut self, other: RestoreReport) {
        self.units_linked += other.units_linked;
        self.files_linked += other.files_linked;
        self.files_copied += other.files_copied;
        self.files_missing += other.files_missing;
        self.units_revoked += other.units_revoked;
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.errors += other.errors;
        self.fatal_errors += other.fatal_errors;
        if self.note.is_none() {
            self.note = other.note;
        }
    }
}

pub(crate) enum RestoreOutcome {
    Existing,
    Missing,
    Linked,
    Copied,
}

/// fd-relative restore on Unix: destination parents are opened with
/// openat(O_NOFOLLOW), the source inode is opened once, and the final name is
/// installed with linkat. No path component can be swapped for a symlink
/// after the check.
#[cfg(unix)]
fn restore_compressed_at(
    view_root: &Path,
    dest_rel: &Path,
    blob: &Path,
    stamp: u64,
    file: &FileEntry,
) -> Result<RestoreOutcome> {
    use flate2::read::GzDecoder;
    let parent_rel = dest_rel.parent().unwrap_or_else(|| Path::new(""));
    let dst_name = dest_rel
        .file_name()
        .with_context(|| format!("destination {} has no file name", dest_rel.display()))?;
    let parent = util::open_dir_chain_at(view_root, parent_rel)?;
    if parent.exists(dst_name)? {
        return Ok(RestoreOutcome::Existing);
    }
    let input = match util::open_file_nofollow(blob) {
        Ok(file) => file,
        Err(err) if util::is_not_found(&err) => {
            return Ok(RestoreOutcome::Missing);
        }
        Err(err) => return Err(err),
    };
    let mut tmp = parent.create_excl(dst_name, 0o600)?;
    let result = (|| -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let mut decoder = GzDecoder::new(input);
        util::copy_verified(
            &mut decoder,
            &mut tmp,
            file.size,
            &file.sha256,
            Path::new(&file.path),
        )?;
        if needs_exec(file) {
            tmp.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        util::set_stamp_fd(&tmp, stamp)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = parent.unlink(dst_name);
        return Err(err);
    }
    Ok(RestoreOutcome::Copied)
}

#[cfg(not(unix))]
pub(crate) fn install_compressed_copy(
    blob: &Path,
    dst: &Path,
    stamp: u64,
    file: &FileEntry,
) -> Result<RestoreOutcome> {
    // Decompress into a private temp in the destination directory. Only this
    // operation ever removes that temp; `dst` is installed with a no-overwrite
    // link/copy, so a racing restore cannot lose its file here.
    let parent = dst.parent().unwrap_or_else(|| Path::new(""));
    let nonce = util::temp_nonce();
    let mut temp = None;
    for attempt in 0..100u32 {
        let candidate = parent.join(format!(
            ".epicenter-tmp-{}-{nonce:016x}-{attempt}",
            std::process::id()
        ));
        match util::decompress_file_verified(blob, &candidate, file.size, &file.sha256) {
            Ok(()) => {
                temp = Some(candidate);
                break;
            }
            Err(err)
                if util::io_error(&err)
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
            {
                continue;
            }
            Err(err) if util::is_not_found(&err) => {
                // A partial vault is fail-open: Cargo rebuilds the unit.
                return Ok(RestoreOutcome::Missing);
            }
            Err(err) => return Err(err),
        }
    }
    let Some(temp) = temp else {
        anyhow::bail!(
            "could not create a temporary file next to {}",
            dst.display()
        );
    };

    if let Err(err) = set_stamp(&temp, stamp) {
        let _ = fs::remove_file(&temp);
        return Err(err);
    }

    // A hard link is an atomic no-overwrite install on every platform that
    // supports it. Fall back to an exclusive copy where links are unavailable
    // (for example FAT/exFAT).
    match fs::hard_link(&temp, dst) {
        Ok(()) => {
            let _ = fs::remove_file(&temp);
            return Ok(RestoreOutcome::Copied);
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temp);
            return existing_destination(dst);
        }
        Err(_) => {}
    }

    let mut output = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temp);
            return existing_destination(dst);
        }
        Err(err) => {
            let _ = fs::remove_file(&temp);
            return Err(err).with_context(|| format!("creating {}", dst.display()));
        }
    };
    let mut input = match fs::File::open(&temp) {
        Ok(file) => file,
        Err(err) => {
            drop(output);
            let _ = fs::remove_file(dst);
            let _ = fs::remove_file(&temp);
            return Err(err).with_context(|| format!("opening {}", temp.display()));
        }
    };
    let copied = std::io::copy(&mut input, &mut output)
        .with_context(|| format!("copying verified temporary file to {}", dst.display()));
    let flushed = copied.and_then(|_| {
        output
            .flush()
            .with_context(|| format!("flushing {}", dst.display()))
    });
    drop(input);
    drop(output);
    let result = flushed.and_then(|_| set_stamp(dst, stamp));
    if let Err(err) = result {
        let _ = fs::remove_file(dst);
        let _ = fs::remove_file(&temp);
        return Err(err);
    }
    let _ = fs::remove_file(&temp);
    Ok(RestoreOutcome::Copied)
}

#[cfg(not(unix))]
fn existing_destination(dst: &Path) -> Result<RestoreOutcome> {
    let meta = match util::metadata_nofollow(dst) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
            anyhow::bail!("destination {} is not a regular file", dst.display());
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting raced destination {}", dst.display()));
        }
    };
    if !meta.is_file() {
        anyhow::bail!("destination {} is not a regular file", dst.display());
    }
    Ok(RestoreOutcome::Existing)
}

#[cfg(unix)]
fn restore_file_at(
    view_root: &Path,
    dest_rel: &Path,
    src: &Path,
    stamp: u64,
    file: &FileEntry,
    linkable: bool,
    link: LinkPlan,
) -> Result<RestoreOutcome> {
    let parent_rel = dest_rel.parent().unwrap_or_else(|| Path::new(""));
    let dst_name = dest_rel
        .file_name()
        .with_context(|| format!("destination {} has no file name", dest_rel.display()))?;
    let parent = util::open_dir_chain_at(view_root, parent_rel)?;
    if parent.exists(dst_name)? {
        return Ok(RestoreOutcome::Existing);
    }
    let mut source = match util::open_file_nofollow(src) {
        Ok(file) => file,
        Err(err) if util::is_not_found(&err) => {
            return Ok(RestoreOutcome::Missing);
        }
        Err(err) => return Err(err),
    };
    let meta = source.metadata()?;
    if !meta.is_file() || (!util::owned_by_us(src, &meta) && !link.read_only) {
        anyhow::bail!(
            "stored file {} is not a regular file owned by this user",
            src.display()
        );
    }
    // A writable store file must not be writable by another principal, even
    // when the unit group is private (an inherited ACE can outlive the group
    // fix). A read-only foreign store is signature-verified instead.
    #[cfg(windows)]
    if !link.read_only && util::windows_acl_is_private(src) != Some(true) {
        anyhow::bail!(
            "stored file {} DACL grants write access to another principal",
            src.display()
        );
    }
    if meta.len() != file.size {
        anyhow::bail!(
            "stored file {} size drift (recorded {}, found {})",
            src.display(),
            file.size,
            meta.len()
        );
    }
    // A hard link is only safe when the view cannot mutate the store inode:
    // the store is on a read-only mount, or the source inode is foreign and
    // carries no write bits at all.
    #[cfg(unix)]
    let foreign_immutable = {
        use std::os::unix::fs::PermissionsExt;
        !util::owned_by_us(src, &meta) && meta.permissions().mode() & 0o222 == 0
    };
    #[cfg(not(unix))]
    let foreign_immutable = false;
    let may_link = linkable && !needs_exec(file) && link.may_link(foreign_immutable);
    if may_link {
        if file.sha256.is_empty() {
            anyhow::bail!("{} has no recorded SHA-256", src.display());
        }
        let found = util::sha256_file_fd(&mut source)?;
        if found != file.sha256 {
            anyhow::bail!("{} failed its SHA-256 check", src.display());
        }
        match parent.link_fd(&source, dst_name) {
            Ok(()) => return Ok(RestoreOutcome::Linked),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Ok(RestoreOutcome::Existing);
            }
            Err(err)
                if util::link_fallback(&err) || err.kind() == std::io::ErrorKind::Unsupported =>
            {
                // Cross-device or a filesystem without hard links: fall
                // through to a verified private copy.
            }
            Err(err) => {
                return Err(err).with_context(|| format!("linking {:?}", dst_name));
            }
        }
    }
    // Write the private copy directly at the final name with O_EXCL. The
    // destination name is created once, at the held parent fd; on any
    // integrity/stamp failure the partial file is removed. No temp-path
    // lookup is needed, which keeps this portable on non-Linux Unix.
    let mut tmp = match parent.create_excl(dst_name, 0o600) {
        Ok(tmp) => tmp,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .map_or(false, |io| io.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            return Ok(RestoreOutcome::Existing);
        }
        Err(err) => return Err(err),
    };
    let result = (|| -> Result<()> {
        util::copy_fd_verified(&mut source, &mut tmp, file.size, &file.sha256)?;
        if needs_exec(file) {
            use std::os::unix::fs::PermissionsExt;
            tmp.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        util::set_stamp_fd(&tmp, stamp)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = parent.unlink(dst_name);
        return Err(err);
    }
    Ok(RestoreOutcome::Copied)
}

/// Immutable rustc outputs that may be shared by inode. Build-script
/// executables, `.rmeta`, `.d`, `.o` and other deps files are mutable.
///
/// `auto` links the large archive outputs (`.rlib`, `.a`); proc-macro
/// `.so`/`.dylib` stay private writable copies because Cargo may rewrite
/// them in place during a rebuild. The explicit `link` policy links all four.
fn is_linkable_artifact(path: &str, policy: LinkPolicy) -> bool {
    if !(path.starts_with("deps/") || path.contains("/out/")) {
        return false;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let extension = name.rsplit_once('.').map(|(_, extension)| extension);
    match policy {
        LinkPolicy::Copy => false,
        LinkPolicy::Link => matches!(extension, Some("rlib" | "a" | "so" | "dylib")),
        LinkPolicy::Auto => matches!(extension, Some("rlib" | "a")),
    }
}

#[derive(Clone, Copy)]
struct LinkPlan {
    policy: LinkPolicy,
    read_only: bool,
    mount_read_only: bool,
    shared_mount: bool,
    private_store: bool,
}

impl LinkPlan {
    #[cfg(unix)]
    fn may_link(self, foreign_immutable: bool) -> bool {
        match self.policy {
            LinkPolicy::Copy => false,
            LinkPolicy::Link => true,
            LinkPolicy::Auto => {
                self.mount_read_only
                    || foreign_immutable
                    || (self.private_store && !self.shared_mount)
            }
        }
    }

    /// Dry-run prediction: a foreign immutable source cannot be known before
    /// opening it, so only the mount/store facts are used.
    fn predicts_link(self) -> bool {
        match self.policy {
            LinkPolicy::Copy => false,
            LinkPolicy::Link => {
                #[cfg(windows)]
                {
                    self.read_only || self.private_store
                }
                #[cfg(not(windows))]
                {
                    true
                }
            }
            LinkPolicy::Auto => self.mount_read_only || (self.private_store && !self.shared_mount),
        }
    }

    #[cfg(windows)]
    fn windows_link(self) -> bool {
        match self.policy {
            LinkPolicy::Copy => false,
            // An immutable mount is safe to link even when it is foreign.
            LinkPolicy::Link => self.read_only || self.private_store,
            LinkPolicy::Auto => self.mount_read_only || (self.private_store && !self.shared_mount),
        }
    }
}

/// Link matching unit groups from the vault into a working dir.
///
/// `deps/` link outputs (`.rlib`, proc-macro `.so`) are hard-linked — rustc
/// only ever replaces those atomically. Fingerprint state, build-script
/// trees and `deps/*.rmeta` become private writable copies: rustc writes
/// `.rmeta` in place, so a read-only link turns any rebuild of that unit
/// into `output file … .rmeta is not writeable`. Hard links share the
/// store's canonical stamp; private copies are stamped after copying. Never
/// overwrites a file that already exists, never touches sources, and a
/// partial vault is fine: Cargo recompiles whatever is missing.
///
/// `unit_filter` narrows by substring (`restore --unit`); `packages` narrows
/// to the project's `Cargo.lock` (`exec` passes the index it already parsed,
/// so a job never inherits every other project's units and a unit only lands
/// where the lock resolves its exact package version). `profile` narrows to
/// one build-dir profile (`exec` passes the child's profile so a debug job
/// never seeds release units). Unit names that cannot be split into package +
/// hash are kept rather than dropped (fail-open).
pub fn restore(
    view_root: &Path,
    store_root: &Path,
    unit_filter: Option<&str>,
    packages: Option<&crate::lockfile::LockIndex>,
    dry_run: bool,
) -> Result<RestoreReport> {
    restore_with(
        view_root,
        store_root,
        unit_filter,
        packages,
        None,
        None,
        None,
        dry_run,
        LinkPolicy::Auto,
        None,
        &[],
    )
}

/// Restore with an explicit link policy (`epicenter.toml`).
pub fn restore_policy(
    view_root: &Path,
    store_root: &Path,
    unit_filter: Option<&str>,
    dry_run: bool,
    link: LinkPolicy,
) -> Result<RestoreReport> {
    restore_with(
        view_root,
        store_root,
        unit_filter,
        None,
        None,
        None,
        None,
        dry_run,
        link,
        None,
        &[],
    )
}

/// Restore for a specific toolchain/layout (`exec` with a `+toolchain` or a
/// new-layout child). `layout` skips units stored in the other build-dir
/// layout; `profile` skips units stored for another Cargo profile; the plain
/// [`restore`] accepts every stored unit. `pinned_key_id` and
/// `pinned_fingerprints` are the currently configured remote trust anchors: a
/// unit imported under another key or fingerprint is skipped, so revoking a
/// pin also revokes the bytes it supplied. A fingerprint pin cannot trust an
/// entry that predates fingerprint provenance.
pub fn restore_with(
    view_root: &Path,
    store_root: &Path,
    unit_filter: Option<&str>,
    packages: Option<&crate::lockfile::LockIndex>,
    layout: Option<fingerprint::UnitLayout>,
    profile: Option<&str>,
    selector: Option<&str>,
    dry_run: bool,
    link: LinkPolicy,
    pinned_key_id: Option<&str>,
    pinned_fingerprints: &[String],
) -> Result<RestoreReport> {
    let parity = parity_key_of(selector)?;
    let mut report = RestoreReport {
        parity: parity.clone(),
        target: view_root.to_path_buf(),
        ..Default::default()
    };
    // Verify store ownership/mode before parsing its manifest. A fresh store
    // is allowed to be absent (cold start); a present-but-unsafe one is not.
    // Already checked its not a symlink in main (cmd_restore)
    let access = store_access(store_root);
    if store_root.exists() {
        check_store_trust(store_root)?;
    }
    let link_plan = LinkPlan {
        policy: link,
        mount_read_only: access.mount_read_only,
        read_only: access.read_only,
        shared_mount: store_is_shared_mount(store_root),
        private_store: store_is_private(store_root),
    };
    let Some(manifest) = load_manifest(store_root, &parity)? else {
        report.note = Some(
            "the vault holds no units for this generation yet — run `epicenter harvest` after a build"
                .into(),
        );
        return Ok(report);
    };
    if !dry_run {
        prepare_view_root(view_root)?;
    }

    let units = units_dir(store_root, &parity);
    let generation_root = store_root.join(&parity);

    // Select units once. `already` is a pure read of the view, so it is safe
    // to decide before any worker starts.
    let mut jobs: Vec<(usize, &UnitEntry)> = Vec::new();
    // Every destination a trusted entry can supply and the hashes it records.
    // A revoked file is only safe to keep when its bytes match one of those.
    let mut protected: std::collections::HashMap<String, std::collections::HashSet<String>> =
        std::collections::HashMap::new();
    // Revoked entries are never seeded. A reused view may still hold their
    // files, so remove the exact recorded bytes below.
    let mut revoked: Vec<&UnitEntry> = Vec::new();
    let mut eligible: Vec<(usize, &UnitEntry)> = Vec::new();
    for (at, entry) in manifest.units.iter().enumerate() {
        let key_revoked = pinned_key_id.is_some_and(|pin| {
            entry
                .origin
                .as_ref()
                .is_some_and(|origin| origin.key_id != pin)
        });
        // A full-key pin is the stronger anchor; a redundant fingerprint
        // entry must not revoke units that predate fingerprint provenance.
        let fingerprint_revoked = pinned_key_id.is_none()
            && !pinned_fingerprints.is_empty()
            && entry.origin.as_ref().is_some_and(|origin| {
                origin.fingerprint.as_deref().is_none_or(|fingerprint| {
                    !pinned_fingerprints.iter().any(|pin| pin == fingerprint)
                })
            });
        if key_revoked || fingerprint_revoked {
            report.units_revoked += 1;
            revoked.push(entry);
            continue;
        }
        for file in &entry.files {
            protected
                .entry(dest_key(entry, file))
                .or_default()
                .insert(file.sha256.clone());
        }
        if let Some(query) = unit_filter {
            if !unit_name_matches(&entry.name, query) {
                continue;
            }
        }
        if let Some(packages) = packages {
            if let Some(package) = unit_package(&entry.name) {
                // The lock must resolve this exact version from a registry or
                // git source. Path/workspace units are project-local and are
                // never seeded from the shared vault.
                if !packages.seedable(package, entry.version.as_deref()) {
                    continue;
                }
            }
        }
        if let Some(layout) = layout {
            if entry.layout() != layout {
                continue;
            }
        }
        if let Some(profile) = profile {
            if entry.profile != profile {
                continue;
            }
        }
        eligible.push((at, entry));
    }

    // Cleanup first so a re-trusted provider whose destination lost revoked
    // bytes is restored below instead of being reported as already fresh.
    let mut removed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Dry runs perform the same content checks but record what a real run
    // would remove instead of unlinking.
    {
        for entry in &revoked {
            for file in &entry.files {
                remove_revoked_artifact(
                    view_root,
                    entry,
                    RecordedFile {
                        dest: &file.dest,
                        size: file.size,
                        sha256: &file.sha256,
                    },
                    &protected,
                    &mut removed,
                    dry_run,
                    &mut report,
                );
            }
            // A replaced unit keeps the previous key's fingerprints. They are
            // revoked too, even when the current entry names another key.
            for old in &entry.superseded {
                remove_revoked_artifact(
                    view_root,
                    entry,
                    RecordedFile {
                        dest: &old.dest,
                        size: old.size,
                        sha256: &old.sha256,
                    },
                    &protected,
                    &mut removed,
                    dry_run,
                    &mut report,
                );
            }
        }
        for (_, entry) in &eligible {
            remove_superseded_artifacts(
                view_root,
                entry,
                &protected,
                &mut removed,
                dry_run,
                &mut report,
            );
        }
    }

    for (at, entry) in eligible {
        // A destination that lost revoked bytes must be reinstalled even when
        // the memo looks fresh.
        let stale = entry
            .files
            .iter()
            .any(|file| removed.contains(&dest_key(entry, file)));
        // A fresh memo only proves the files already present in the view. If
        // the vault lost one of the recorded sources, restoring the unit must
        // still happen so the missing files are reported and the rest landed.
        if !stale && memo_can_skip(view_root, &units, &generation_root, entry) {
            report.units_already += 1;
            continue;
        }
        jobs.push((at, entry));
    }

    let workers = crate::settings::copy_workers();
    let parallel = !dry_run && jobs.len() > 1 && workers > 1;
    // Two units can share fingerprint files (and a manifest is not required
    // to prove uniqueness). Give every destination to the first selected unit
    // that can actually supply it, so a missing provider never reserves a
    // path that a later, present provider would have installed.
    let owners = if parallel {
        destination_owners(&jobs, |entry, file| {
            source_available(&units, &generation_root, entry, file)
                && source_matches(&units, &generation_root, entry, file)
        })
    } else {
        std::collections::HashMap::new()
    };

    let mut installed = std::collections::HashSet::new();
    let outcomes: Vec<RestoreUnitResult> = if !parallel {
        jobs.iter()
            .map(|(at, entry)| {
                restore_unit(
                    view_root,
                    &units,
                    &generation_root,
                    *at,
                    entry,
                    None,
                    &removed,
                    &mut installed,
                    dry_run,
                    link_plan,
                )
            })
            .collect()
    } else {
        crate::settings::copy_pool().install(|| {
            jobs.par_iter()
                .map(|(at, entry)| {
                    restore_unit(
                        view_root,
                        &units,
                        &generation_root,
                        *at,
                        entry,
                        Some(&owners),
                        &removed,
                        &mut std::collections::HashSet::new(),
                        false,
                        link_plan,
                    )
                })
                .collect()
        })
    };

    for outcome in outcomes {
        report.files_existing += outcome.files_existing;
        report.files_missing += outcome.files_missing;
        report.files_linked += outcome.files_linked;
        report.files_copied += outcome.files_copied;
        report.bytes = report.bytes.saturating_add(outcome.bytes);
        report.errors += outcome.errors;
        report.fatal_errors += outcome.fatal_errors;
        if outcome.touched {
            report.units_linked += 1;
        }
        for message in outcome.messages {
            eprintln!("{message}");
        }
    }
    Ok(report)
}

/// Remove a revoked unit's file from a reused view when it is still exactly
/// the bytes the manifest recorded. A local rebuild may have replaced it; those
/// bytes stay. Failures are reported but do not abort the restore.
/// The fields cleanup needs from either a current file or a superseded one.
struct RecordedFile<'a> {
    dest: &'a str,
    size: u64,
    sha256: &'a str,
}

fn remove_revoked_artifact(
    view_root: &Path,
    entry: &UnitEntry,
    file: RecordedFile<'_>,
    protected: &std::collections::HashMap<String, std::collections::HashSet<String>>,
    removed: &mut std::collections::HashSet<String>,
    dry_run: bool,
    report: &mut RestoreReport,
) {
    let key = dest_key_with(&entry.profile, file.dest, cfg!(windows));
    // A trusted provider may record the same bytes for a shared destination.
    if protected
        .get(&key)
        .is_some_and(|hashes| hashes.contains(file.sha256))
    {
        return;
    }
    let dst = view_root.join(&entry.profile).join(file.dest);
    let Ok(meta) = util::metadata_nofollow(&dst) else {
        return;
    };
    if !meta.is_file() || meta.len() != file.size {
        return;
    }
    if !util::sha256_file(&dst).is_ok_and(|found| found == file.sha256) {
        return;
    }
    if dry_run {
        removed.insert(key);
        return;
    }
    match util::remove_file(view_root, &dst) {
        Ok(()) => {
            removed.insert(key);
        }
        // A concurrent restore may have removed it already.
        Err(err) if util::is_not_found(&err) => {}
        Err(err) => {
            // Known revoked bytes that cannot be removed stay usable, so
            // refuse to run the child over this view.
            report.fatal_errors += 1;
            eprintln!(
                "restore: removing revoked artifact {}: {err:#}",
                dst.display()
            );
        }
    }
}

/// Remove bytes a replaced publisher key left at the same destination. The
/// caller restores any unit whose destination was removed, even when its memo
/// looks fresh.
fn remove_superseded_artifacts(
    view_root: &Path,
    entry: &UnitEntry,
    protected: &std::collections::HashMap<String, std::collections::HashSet<String>>,
    removed: &mut std::collections::HashSet<String>,
    dry_run: bool,
    report: &mut RestoreReport,
) {
    for old in &entry.superseded {
        let key = dest_key_with(&entry.profile, &old.dest, cfg!(windows));
        // The same bytes may still be valid for another trusted provider.
        if protected
            .get(&key)
            .is_some_and(|hashes| hashes.contains(&old.sha256))
        {
            continue;
        }
        let dst = view_root.join(&entry.profile).join(&old.dest);
        let Ok(meta) = util::metadata_nofollow(&dst) else {
            continue;
        };
        if !meta.is_file() || meta.len() != old.size {
            continue;
        }
        if !util::sha256_file(&dst).is_ok_and(|found| found == old.sha256) {
            continue;
        }
        if dry_run {
            removed.insert(key);
            continue;
        }
        match util::remove_file(view_root, &dst) {
            Ok(()) => {
                removed.insert(key);
            }
            Err(err) if util::is_not_found(&err) => {}
            Err(err) => {
                report.fatal_errors += 1;
                eprintln!(
                    "restore: removing superseded artifact {}: {err:#}",
                    dst.display()
                );
            }
        }
    }
}

/// Windows view paths compare case-insensitively, so two units must reserve
/// the same destination under either spelling there. Unix keys stay exact.
fn dest_key(entry: &UnitEntry, file: &FileEntry) -> String {
    dest_key_with(&entry.profile, &file.dest, cfg!(windows))
}

fn dest_key_with(profile: &str, dest: &str, case_insensitive: bool) -> String {
    if case_insensitive {
        // Windows treats `\` and `/` as the same separator and paths
        // case-insensitively; the owner map must do the same or two units can
        // race for one destination.
        format!(
            "{}/{}",
            profile.to_lowercase(),
            dest.replace('\\', "/").to_lowercase()
        )
    } else {
        format!("{profile}/{dest}")
    }
}

/// A unit may be skipped as already fresh only when its memo matches and every
/// recorded source is still present. A partial vault must restore what remains
/// instead of hiding the missing files behind a fresh memo.
fn memo_can_skip(
    view_root: &Path,
    units: &Path,
    generation_root: &Path,
    entry: &UnitEntry,
) -> bool {
    let memo_fresh = entry
        .files
        .iter()
        .find(|file| file.path == entry.memo)
        .and_then(|file| read_small_regular(&view_root.join(&entry.profile).join(&file.dest)))
        .map(|text| text.trim() == entry.hash)
        .unwrap_or(false);
    memo_fresh
        && entry
            .files
            .iter()
            .all(|file| source_available(units, generation_root, entry, file))
}

/// True when the recorded bytes for a file are still in the vault. Only a
/// definitive absence makes a provider unavailable; a present-but-unsafe
/// source stays with the restoring worker so its integrity check can fail.
fn source_available(
    units: &Path,
    generation_root: &Path,
    entry: &UnitEntry,
    file: &FileEntry,
) -> bool {
    let src = match &file.object {
        Some(object) => generation_root.join(object),
        None => units.join(&entry.name).join(&file.path),
    };
    match util::metadata_nofollow(&src) {
        Ok(_) => true,
        Err(err) => err.kind() != std::io::ErrorKind::NotFound,
    }
}

/// True when the recorded bytes still match the signed size/hash. A shared
/// destination must not be reserved by a provider whose source is corrupt:
/// the parallel walk would skip every later provider and leave the path
/// absent. The check runs only for destinations claimed by more than one
/// selected unit.
fn source_matches(
    units: &Path,
    generation_root: &Path,
    entry: &UnitEntry,
    file: &FileEntry,
) -> bool {
    match &file.object {
        Some(object) => {
            let src = generation_root.join(object);
            // The installer verifies the decoded bytes and does not require
            // local ownership (a read-only foreign store is signature-verified
            // instead), so the provider probe must not require it either.
            crate::util::decompress_file_hashed(&src, false, file.size)
                .is_ok_and(|(size, hash)| size == file.size && hash == file.sha256)
        }
        None => {
            let src = units.join(&entry.name).join(&file.path);
            crate::util::verify_file_hash(&src, file.size, &file.sha256, "restore source").is_ok()
        }
    }
}

/// Resolve shared destinations in manifest order. Only destinations claimed
/// by more than one selected unit need a provider probe; a uniquely owned
/// destination is left to its unit, which reports its own outcome. A unit
/// whose source is absent or corrupt never owns the path, so a later provider
/// can land.
fn destination_owners<F>(
    jobs: &[(usize, &UnitEntry)],
    available: F,
) -> std::collections::HashMap<String, usize>
where
    F: Fn(&UnitEntry, &FileEntry) -> bool,
{
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (_, entry) in jobs {
        for file in &entry.files {
            *counts.entry(dest_key(entry, file)).or_default() += 1;
        }
    }
    let mut owners = std::collections::HashMap::with_capacity(counts.len());
    for (at, entry) in jobs {
        for file in &entry.files {
            let key = dest_key(entry, file);
            if counts.get(&key).copied().unwrap_or(0) < 2 || owners.contains_key(&key) {
                continue;
            }
            if available(entry, file) {
                owners.insert(key, *at);
            }
        }
    }
    owners
}

/// Classification of a view path found before installing an artifact.
enum DestinationState {
    /// A regular file is an artifact a previous restore already left here.
    Artifact,
    Missing,
    /// A directory or special file occupies the destination; it is not an
    /// already-restored artifact and must not be reported as one.
    Conflict,
    /// A symlink or reparse point in the destination chain.
    Refused,
    Failed(std::io::Error),
}

fn inspect_destination(dst: &Path) -> DestinationState {
    match util::metadata_nofollow(dst) {
        Ok(meta) if meta.is_file() => DestinationState::Artifact,
        Ok(_) => DestinationState::Conflict,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => DestinationState::Refused,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => DestinationState::Missing,
        Err(err) => DestinationState::Failed(err),
    }
}

#[derive(Default)]
struct RestoreUnitResult {
    files_existing: usize,
    files_missing: usize,
    files_linked: usize,
    files_copied: usize,
    bytes: u64,
    errors: usize,
    fatal_errors: usize,
    touched: bool,
    messages: Vec<String>,
}

/// Restore one unit group. Runs on a worker; every mutable report is local
/// and merged in manifest order by the caller.
fn restore_unit(
    view_root: &Path,
    units: &Path,
    generation_root: &Path,
    at: usize,
    entry: &UnitEntry,
    owners: Option<&std::collections::HashMap<String, usize>>,
    removed: &std::collections::HashSet<String>,
    installed: &mut std::collections::HashSet<String>,
    dry_run: bool,
    link: LinkPlan,
) -> RestoreUnitResult {
    let mut out = RestoreUnitResult::default();

    // A writable store's unit group must be owner-only too: a private root with
    // a permissive child would let another principal replace the artifacts the
    // manifest is about to install. A read-only foreign store is signature-
    // verified instead.
    #[cfg(windows)]
    if !link.read_only {
        if let Err(err) = require_private_windows_acl(&units.join(&entry.name), "unit group") {
            out.fatal_errors += 1;
            out.messages.push(format!("restore: {err:#}"));
            return out;
        }
    }

    for file in &entry.files {
        if let Some(owners) = owners {
            if owners
                .get(&dest_key(entry, file))
                .is_some_and(|owner| *owner != at)
            {
                // Another selected unit owns this destination; it will land
                // there exactly once, in manifest order, just as the serial
                // walk would have left it.
                out.files_existing += 1;
                continue;
            }
        }
        // Both components were validated by Manifest::validate; keep the
        // join explicit and reject any symlink in the destination chain.
        let dest_rel = Path::new(&entry.profile).join(&file.dest);
        let dst = view_root.join(&dest_rel);
        // A dry run simulates the cleanup that a real run performs first, so a
        // destination it would remove must be planned as a copy, not existing.
        // Once one provider plans that copy, later providers seen it as
        // existing, matching the serial real run.
        let key = dest_key(entry, file);
        let simulated_missing = dry_run && removed.contains(&key) && !installed.contains(&key);
        match inspect_destination(&dst) {
            _ if simulated_missing => {}
            DestinationState::Artifact => {
                out.files_existing += 1;
                continue;
            }
            DestinationState::Conflict => {
                out.errors += 1;
                out.messages.push(format!(
                    "restore: destination {} is not a regular file",
                    dst.display()
                ));
                continue;
            }
            DestinationState::Refused => {
                out.errors += 1;
                out.fatal_errors += 1;
                out.messages.push(format!(
                    "restore: refusing symlink/reparse destination {}",
                    dst.display()
                ));
                continue;
            }
            DestinationState::Missing => {}
            DestinationState::Failed(err) => {
                out.errors += 1;
                out.messages
                    .push(format!("restore: inspecting {}: {err}", dst.display()));
                continue;
            }
        }
        // Only immutable rustc outputs may share the store inode. Everything
        // else (`.rmeta`, build-script executables, `.d`, object files) is a
        // private verified copy: rustc/cargo/build scripts write those in
        // place, and a read-only link would break the rebuild.
        let linkable = is_linkable_artifact(&file.path, link.policy);
        let shared = linkable;
        if dry_run {
            // A missing source plans a miss, not a copy, and leaves the
            // destination available to a later provider that has the bytes.
            if !source_available(units, generation_root, entry, file) {
                out.files_missing += 1;
                continue;
            }
            installed.insert(key);
            out.touched = true;
            if shared && link.predicts_link() && file.object.is_none() {
                out.files_linked += 1;
            } else {
                out.files_copied += 1;
            }
            out.bytes = out.bytes.saturating_add(file.size);
            continue;
        }
        // The Windows restore path is path-based, so create and hold every
        // destination parent before either the compressed or the uncompressed
        // installer opens the final name. The guard stays alive through the
        // whole loop iteration, including decompression.
        #[cfg(not(unix))]
        let _dir_guard = match dest_rel.parent() {
            Some(parent) => match util::create_dir_chain_nofollow(view_root, parent) {
                Ok(guard) => guard,
                Err(err) => {
                    out.errors += 1;
                    out.fatal_errors += 1;
                    out.messages
                        .push(format!("restore: creating {}: {err}", parent.display()));
                    continue;
                }
            },
            None => util::DirChainGuard::default(),
        };
        if let Some(object) = &file.object {
            let blob = generation_root.join(object);
            #[cfg(unix)]
            let result = restore_compressed_at(view_root, &dest_rel, &blob, entry.stamp, file);
            #[cfg(not(unix))]
            let result = install_compressed_copy(&blob, &dst, entry.stamp, file);
            match result {
                Ok(RestoreOutcome::Existing) => out.files_existing += 1,
                Ok(RestoreOutcome::Missing) => out.files_missing += 1,
                Ok(RestoreOutcome::Copied) => {
                    out.files_copied += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Ok(RestoreOutcome::Linked) => {
                    out.files_linked += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Err(err) => {
                    out.errors += 1;
                    out.fatal_errors += 1;
                    out.messages
                        .push(format!("restore: writing {}: {err:#}", dst.display()));
                }
            }
            continue;
        }
        let src = units.join(&entry.name).join(&file.path);
        let rel = Path::new(&entry.name).join(&file.path);
        #[cfg(unix)]
        {
            if let Err(err) = util::check_regular_chain(&units, &rel) {
                if util::is_not_found(&err) {
                    // The vault lost this recorded source: a partial vault is
                    // fail-open and Cargo rebuilds the unit.
                    out.files_missing += 1;
                } else {
                    out.errors += 1;
                    out.fatal_errors += 1;
                    out.messages
                        .push(format!("restore: writing {}: {err:#}", dst.display()));
                }
                continue;
            }
            match restore_file_at(
                view_root,
                &dest_rel,
                &src,
                entry.stamp,
                file,
                linkable,
                link,
            ) {
                Ok(RestoreOutcome::Existing) => {
                    out.files_existing += 1;
                }
                Ok(RestoreOutcome::Missing) => {
                    out.files_missing += 1;
                }
                Ok(RestoreOutcome::Linked) => {
                    out.files_linked += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Ok(RestoreOutcome::Copied) => {
                    out.files_copied += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Err(err) => {
                    out.errors += 1;
                    out.fatal_errors += 1;
                    out.messages
                        .push(format!("restore: writing {}: {err:#}", dst.display()));
                }
            }
            continue;
        }
        #[cfg(not(unix))]
        {
            match util::metadata_nofollow(&src) {
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    // Fail-open: a partial vault means Cargo rebuilds it.
                    out.files_missing += 1;
                    continue;
                }
                Err(err) => {
                    out.errors += 1;
                    if refused_source(&err) {
                        out.fatal_errors += 1;
                    }
                    out.messages
                        .push(format!("restore: inspecting {}: {err}", src.display()));
                    continue;
                }
            }
            // The hard-link-to-copy fallback needs a cross-volume view to
            // exercise; count the operation that actually ran, never the
            // planned one.
            let result: Result<bool> = if shared && link.windows_link() {
                util::check_regular_chain(&units, &rel)
                    .and_then(|_| verify_store_file(&src, file, link.read_only))
                    .and_then(|_| match fs::hard_link(&src, &dst) {
                        Ok(()) => Ok(true),
                        // Cross-volume or a filesystem without links: a
                        // verified private copy is the fallback.
                        Err(_) => {
                            install_private_copy(&src, &dst, entry.stamp, file, link.read_only)
                                .map(|()| false)
                        }
                    })
            } else {
                util::check_regular_chain(&units, &rel)
                    .and_then(|_| {
                        install_private_copy(&src, &dst, entry.stamp, file, link.read_only)
                    })
                    .map(|()| false)
            };
            match result {
                Ok(true) => {
                    out.files_linked += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Ok(false) => {
                    out.files_copied += 1;
                    out.bytes = out.bytes.saturating_add(file.size);
                    out.touched = true;
                }
                Err(err) => {
                    out.errors += 1;
                    out.fatal_errors += 1;
                    out.messages
                        .push(format!("restore: writing {}: {err:#}", dst.display()));
                }
            }
        }
    }

    out
}

/// A refused reparse point in a stored source is an integrity failure, not a
/// warning: the recorded bytes cannot be verified without following the link.
#[cfg(not(unix))]
fn refused_source(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::InvalidInput
}

#[cfg(not(unix))]
fn verify_store_file(src: &Path, file: &FileEntry, allow_foreign: bool) -> Result<()> {
    let meta = match util::metadata_nofollow(src) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
            anyhow::bail!("{} is not a regular file", src.display());
        }
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting stored file {}", src.display()));
        }
    };
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", src.display());
    }
    if !util::owned_by_us(src, &meta) && !allow_foreign {
        anyhow::bail!("{} is owned by another user", src.display());
    }
    if meta.len() != file.size {
        anyhow::bail!(
            "{} size drift (recorded {}, found {})",
            src.display(),
            file.size,
            meta.len()
        );
    }
    if file.sha256.is_empty() {
        anyhow::bail!("{} has no recorded SHA-256", src.display());
    }
    let found = util::sha256_file(src)?;
    if found != file.sha256 {
        anyhow::bail!("{} failed its SHA-256 check", src.display());
    }
    Ok(())
}

#[cfg(not(unix))]
fn install_private_copy(
    src: &Path,
    dst: &Path,
    stamp: u64,
    file: &FileEntry,
    allow_foreign: bool,
) -> Result<()> {
    // Create the destination directly (O_EXCL semantics). A temp file plus
    // hard_link fails on volumes/filesystems without links, including
    // cross-device and read-only vaults.
    let copy = if allow_foreign {
        util::copy_file_verified_unowned
    } else {
        util::copy_file_verified
    };
    copy(src, dst, file.size, &file.sha256)?;
    set_stamp(dst, stamp)?;
    // Private copies stay writable: rustc/cargo rewrite .rmeta and
    // fingerprint state in place. Only shared `deps/` artifacts are 0444.
    Ok(())
}

/// Read a small regular file without following a symlink.
pub(crate) fn read_small_regular(path: &Path) -> Option<String> {
    util::read_small_text(path, 4 * 1024 * 1024).ok()
}

#[cfg(test)]
mod tests {
    use super::super::manifest::SupersededFile;
    use super::*;

    fn file_entry(path: &str, dest: &str) -> FileEntry {
        FileEntry {
            path: path.into(),
            dest: dest.into(),
            size: 0,
            sha256: String::new(),
            role: "artifact".into(),
            object: None,
        }
    }

    fn unit(name: &str, files: Vec<FileEntry>) -> UnitEntry {
        UnitEntry {
            origin: None,
            name: name.into(),
            profile: "debug".into(),
            memo: "lib-crate".into(),
            hash: "0000000000000000".into(),
            version: None,
            stamp: 0,
            layout: None,
            superseded: Vec::new(),
            files,
        }
    }

    fn copy_plan() -> LinkPlan {
        LinkPlan {
            policy: LinkPolicy::Copy,
            read_only: true,
            mount_read_only: false,
            shared_mount: false,
            private_store: true,
        }
    }

    #[test]
    fn superseded_bytes_are_removed_and_force_a_restore() -> Result<()> {
        let view = tempfile::tempdir()?;
        let dst = view.path().join("debug").join("deps").join("demo.rlib");
        std::fs::create_dir_all(dst.parent().unwrap())?;
        let old_bytes = b"old publisher bytes";
        std::fs::write(&dst, old_bytes)?;
        let old_hash = util::sha256_file(&dst)?;

        let mut entry = unit(
            "demo-0000000000000001",
            vec![FileEntry {
                path: "deps/demo.rlib".into(),
                dest: "deps/demo.rlib".into(),
                size: 4,
                sha256: "11".repeat(32),
                role: "artifact".into(),
                object: None,
            }],
        );
        entry.superseded.push(SupersededFile {
            dest: "deps/demo.rlib".into(),
            size: old_bytes.len() as u64,
            sha256: old_hash,
        });

        let mut protected: std::collections::HashMap<String, std::collections::HashSet<String>> =
            std::collections::HashMap::new();
        for file in &entry.files {
            protected
                .entry(dest_key(&entry, file))
                .or_default()
                .insert(file.sha256.clone());
        }
        let mut removed = std::collections::HashSet::new();
        let mut report = RestoreReport::default();
        remove_superseded_artifacts(
            view.path(),
            &entry,
            &protected,
            &mut removed,
            false,
            &mut report,
        );
        assert!(removed.contains(&dest_key(&entry, &entry.files[0])));
        assert!(!dst.exists(), "the replaced key's bytes are gone");
        assert_eq!(report.fatal_errors, 0);
        Ok(())
    }

    #[test]
    fn revoked_bytes_are_removed_even_when_another_unit_owns_the_destination() -> Result<()> {
        let view = tempfile::tempdir()?;
        let dst = view.path().join("debug").join("deps").join("shared.rlib");
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::write(&dst, b"revoked bytes")?;
        let revoked_hash = util::sha256_file(&dst)?;
        let entry = unit("demo-0000000000000001", Vec::new());

        let key = dest_key_with("debug", "deps/shared.rlib", cfg!(windows));
        let mut protected = std::collections::HashMap::new();
        protected.insert(
            key.clone(),
            std::collections::HashSet::from(["22".repeat(32)]),
        );
        let mut removed = std::collections::HashSet::new();
        let mut report = RestoreReport::default();
        remove_revoked_artifact(
            view.path(),
            &entry,
            RecordedFile {
                dest: "deps/shared.rlib",
                size: 13,
                sha256: &revoked_hash,
            },
            &protected,
            &mut removed,
            false,
            &mut report,
        );
        assert!(removed.contains(&key));
        assert!(!dst.exists(), "revoked bytes do not survive protection");
        assert_eq!(report.fatal_errors, 0);

        // Identical bytes recorded by a trusted provider are not revoked.
        std::fs::write(&dst, b"revoked bytes")?;
        protected.insert(
            key.clone(),
            std::collections::HashSet::from([revoked_hash.clone()]),
        );
        let mut removed = std::collections::HashSet::new();
        remove_revoked_artifact(
            view.path(),
            &entry,
            RecordedFile {
                dest: "deps/shared.rlib",
                size: 13,
                sha256: &revoked_hash,
            },
            &protected,
            &mut removed,
            false,
            &mut report,
        );
        assert!(removed.is_empty());
        assert!(dst.exists());
        Ok(())
    }

    #[test]
    fn dry_run_records_revoked_bytes_without_deleting() -> Result<()> {
        let view = tempfile::tempdir()?;
        let dst = view.path().join("debug").join("deps").join("demo.rlib");
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::write(&dst, b"revoked bytes")?;
        let hash = util::sha256_file(&dst)?;
        let entry = unit("demo-0000000000000001", Vec::new());
        let key = dest_key_with("debug", "deps/demo.rlib", cfg!(windows));
        let mut removed = std::collections::HashSet::new();
        let mut report = RestoreReport::default();
        remove_revoked_artifact(
            view.path(),
            &entry,
            RecordedFile {
                dest: "deps/demo.rlib",
                size: 13,
                sha256: &hash,
            },
            &std::collections::HashMap::new(),
            &mut removed,
            true,
            &mut report,
        );
        assert!(removed.contains(&key));
        assert!(dst.exists(), "a dry run does not unlink");
        assert_eq!(report.fatal_errors, 0);
        Ok(())
    }

    #[test]
    fn dry_run_plans_a_simulated_removal_as_a_copy() -> Result<()> {
        let view = tempfile::tempdir()?;
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let mut file = file_entry("deps/libcrate.rlib", "deps/libcrate.rlib");
        file.size = 4;
        file.sha256 = "00".repeat(32);
        let entry = unit("crate-0000000000000000", vec![file]);
        let src = units.path().join(&entry.name).join("deps/libcrate.rlib");
        std::fs::create_dir_all(src.parent().unwrap())?;
        std::fs::write(&src, b"data")?;
        let dst = view.path().join("debug/deps/libcrate.rlib");
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::write(&dst, b"revoked")?;

        let mut removed = std::collections::HashSet::new();
        removed.insert(dest_key(&entry, &entry.files[0]));
        let mut installed = std::collections::HashSet::new();
        let out = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &entry,
            None,
            &removed,
            &mut installed,
            true,
            copy_plan(),
        );
        assert_eq!(out.files_existing, 0);
        assert_eq!(out.files_copied + out.files_linked, 1);
        assert_eq!(out.fatal_errors, 0);

        // A second provider sharing the destination sees the first planned
        // installation, matching the serial real run.
        let second = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &entry,
            None,
            &removed,
            &mut installed,
            true,
            copy_plan(),
        );
        assert_eq!(second.files_existing, 1);
        assert_eq!(second.files_copied + second.files_linked, 0);
        Ok(())
    }

    #[test]
    fn dry_run_keeps_a_missing_source_destination_for_the_next_provider() -> Result<()> {
        let view = tempfile::tempdir()?;
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let dest = "deps/shared.rlib";

        let mut missing = file_entry("deps/a.rlib", dest);
        missing.size = 100;
        missing.sha256 = "00".repeat(32);
        let first = unit("crate-0000000000000001", vec![missing]);

        let mut present = file_entry("deps/b.rlib", dest);
        present.size = 4;
        present.sha256 = "11".repeat(32);
        let second = unit("crate-0000000000000002", vec![present]);
        let src = units.path().join(&second.name).join("deps/b.rlib");
        std::fs::create_dir_all(src.parent().unwrap())?;
        std::fs::write(&src, b"data")?;

        let dst = view.path().join("debug").join(dest);
        std::fs::create_dir_all(dst.parent().unwrap())?;
        std::fs::write(&dst, b"revoked")?;

        let key = dest_key(&first, &first.files[0]);
        let removed = std::collections::HashSet::from([key.clone()]);
        let mut installed = std::collections::HashSet::new();
        let miss = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &first,
            None,
            &removed,
            &mut installed,
            true,
            copy_plan(),
        );
        assert_eq!(miss.files_missing, 1);
        assert!(
            installed.is_empty(),
            "a miss must not reserve the destination"
        );

        let hit = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            1,
            &second,
            None,
            &removed,
            &mut installed,
            true,
            copy_plan(),
        );
        assert_eq!(hit.files_copied + hit.files_linked, 1);
        assert_eq!(hit.bytes, 4);
        Ok(())
    }

    #[test]
    fn destination_key_folds_case_for_windows_identity() {
        assert_eq!(
            dest_key_with("debug", "deps/Foo.rlib", true),
            dest_key_with("DEBUG", "deps/foo.rlib", true)
        );
        assert_ne!(
            dest_key_with("debug", "deps/Foo.rlib", false),
            dest_key_with("debug", "deps/foo.rlib", false)
        );
        assert_eq!(
            dest_key_with("debug", "deps\\Foo.rlib", true),
            dest_key_with("debug", "deps/foo.rlib", true),
            "both separators name one Windows destination"
        );
    }

    #[test]
    fn destination_owner_skips_an_unavailable_provider() {
        let missing = unit(
            "a-0000000000000000",
            vec![file_entry("lib-a", "deps/libx.rlib")],
        );
        let present = unit(
            "b-1111111111111111",
            vec![file_entry("lib-b", "deps/libx.rlib")],
        );
        let jobs = [(0usize, &missing), (1usize, &present)];
        let owners = destination_owners(&jobs, |entry, _| entry.name.starts_with('b'));
        assert_eq!(
            owners.get(&dest_key(&missing, &missing.files[0])),
            Some(&1),
            "the provider that can supply the file owns the destination"
        );
    }

    #[test]
    fn corrupt_shared_source_is_not_an_owner() -> Result<()> {
        let store = tempfile::tempdir()?;
        let units = store.path().join("gen/units");
        let name = "a-0000000000000000";
        let dir = units.join(name).join("deps");
        fs::create_dir_all(&dir)?;
        let source = dir.join("libx.rlib");
        fs::write(&source, b"good")?;
        let hash = util::sha256_file(&source)?;
        let entry = unit(
            name,
            vec![FileEntry {
                path: "deps/libx.rlib".into(),
                dest: "deps/libx.rlib".into(),
                size: 4,
                sha256: hash,
                role: "artifact".into(),
                object: None,
            }],
        );
        let generation = store.path().join("gen");
        assert!(source_matches(&units, &generation, &entry, &entry.files[0]));
        fs::write(&source, b"evil")?;
        assert!(
            !source_matches(&units, &generation, &entry, &entry.files[0]),
            "a corrupt provider must not reserve a shared destination"
        );
        Ok(())
    }

    #[test]
    fn destination_owner_keeps_manifest_order() {
        let first = unit(
            "a-0000000000000000",
            vec![file_entry("lib-a", "deps/libx.rlib")],
        );
        let second = unit(
            "b-1111111111111111",
            vec![file_entry("lib-b", "deps/libx.rlib")],
        );
        let jobs = [(0usize, &first), (1usize, &second)];
        let owners = destination_owners(&jobs, |_, _| true);
        assert_eq!(
            owners.get(&dest_key(&first, &first.files[0])),
            Some(&0),
            "the first available provider keeps the destination"
        );
    }

    #[test]
    fn unique_destinations_need_no_provider_probe() {
        let left = unit(
            "a-0000000000000000",
            vec![file_entry("lib-a", "deps/left.rlib")],
        );
        let right = unit(
            "b-1111111111111111",
            vec![file_entry("lib-b", "deps/right.rlib")],
        );
        let jobs = [(0usize, &left), (1usize, &right)];
        let probes = std::cell::Cell::new(0);
        let owners = destination_owners(&jobs, |_, _| {
            probes.set(probes.get() + 1);
            true
        });
        assert!(owners.is_empty());
        assert_eq!(probes.get(), 0, "an unshared destination needs no probe");
    }

    #[test]
    fn memo_skip_requires_every_recorded_source() -> Result<()> {
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let view = tempfile::tempdir()?;
        let entry = unit(
            "crate-0000000000000000",
            vec![
                file_entry("lib-crate", ".fingerprint/crate-0000000000000000/lib-crate"),
                file_entry("deps/libcrate.rlib", "deps/libcrate.rlib"),
            ],
        );
        let memo = view.path().join("debug").join(&entry.files[0].dest);
        fs::create_dir_all(memo.parent().unwrap())?;
        fs::write(&memo, &entry.hash)?;
        for file in &entry.files {
            let src = units.path().join(&entry.name).join(&file.path);
            fs::create_dir_all(src.parent().unwrap())?;
            fs::write(&src, b"x")?;
        }
        assert!(memo_can_skip(
            view.path(),
            units.path(),
            generation.path(),
            &entry
        ));
        fs::remove_file(units.path().join(&entry.name).join("deps/libcrate.rlib"))?;
        assert!(
            !memo_can_skip(view.path(), units.path(), generation.path(), &entry),
            "a missing recorded source must force a restore even with a fresh memo"
        );
        Ok(())
    }

    #[test]
    fn restore_unit_treats_a_missing_source_as_a_miss() -> Result<()> {
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let view = tempfile::tempdir()?;
        let entry = unit(
            "crate-0000000000000000",
            vec![file_entry("deps/libcrate.rlib", "deps/libcrate.rlib")],
        );
        fs::create_dir_all(units.path().join(&entry.name))?;
        let out = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &entry,
            None,
            &std::collections::HashSet::new(),
            &mut std::collections::HashSet::new(),
            false,
            copy_plan(),
        );
        assert_eq!(out.files_missing, 1);
        assert_eq!(out.errors, 0);
        assert_eq!(out.fatal_errors, 0);
        Ok(())
    }

    #[test]
    fn restore_unit_does_not_count_a_directory_as_an_artifact() -> Result<()> {
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let view = tempfile::tempdir()?;
        let entry = unit(
            "crate-0000000000000000",
            vec![file_entry("deps/libcrate.rlib", "deps/libcrate.rlib")],
        );
        fs::create_dir_all(view.path().join("debug/deps/libcrate.rlib"))?;
        let out = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &entry,
            None,
            &std::collections::HashSet::new(),
            &mut std::collections::HashSet::new(),
            false,
            copy_plan(),
        );
        assert_eq!(out.files_existing, 0, "a directory is not an artifact");
        assert_eq!(out.errors, 1);
        Ok(())
    }

    #[test]
    fn restore_unit_counts_a_regular_file_as_existing() -> Result<()> {
        let units = tempfile::tempdir()?;
        let generation = tempfile::tempdir()?;
        let view = tempfile::tempdir()?;
        let entry = unit(
            "crate-0000000000000000",
            vec![file_entry("deps/libcrate.rlib", "deps/libcrate.rlib")],
        );
        let dst = view.path().join("debug/deps/libcrate.rlib");
        fs::create_dir_all(dst.parent().unwrap())?;
        fs::write(&dst, b"already here")?;
        let out = restore_unit(
            view.path(),
            units.path(),
            generation.path(),
            0,
            &entry,
            None,
            &std::collections::HashSet::new(),
            &mut std::collections::HashSet::new(),
            false,
            copy_plan(),
        );
        assert_eq!(out.files_existing, 1);
        assert_eq!(out.errors, 0);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_destination_identity_has_one_owner() {
        let upper = unit(
            "a-0000000000000000",
            vec![file_entry("deps/Foo.rlib", "deps/Foo.rlib")],
        );
        let lower = unit(
            "b-1111111111111111",
            vec![file_entry("deps/foo.rlib", "deps/foo.rlib")],
        );
        let jobs = [(0usize, &upper), (1usize, &lower)];
        let owners = destination_owners(&jobs, |_, _| true);
        assert_eq!(owners.len(), 1, "one destination, one owner");
    }

    #[cfg(windows)]
    #[test]
    fn refused_source_reparse_is_fatal() {
        assert!(refused_source(&std::io::Error::from(
            std::io::ErrorKind::InvalidInput
        )));
        assert!(!refused_source(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }
}
