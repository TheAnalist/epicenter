//! Build-environment checks: the shared cache dir, cargo configuration,
//! wrapper discovery, filesystem layout, and unit-graph freshness.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::fingerprint::{ArtifactInfo, Unit};
use crate::paths;
use crate::util::{human_age, human_bytes, human_duration, metadata_nofollow};
use crate::who;

use super::{Check, Level, SEC_CACHE, SEC_CONFIG, SEC_FS, SEC_MTIME, SEC_TC, SEC_WRAPPER, check};

/// Template cleanliness + drift: the global [build] build-dir value must be
/// templated and must resolve to the dir cargo actually builds into.
pub(super) fn check_build_dir(root: &Path) -> Check {
    let section: &'static str = SEC_CONFIG;
    // Cargo lets the environment win over every config file. When the
    // override is present, the config template says nothing about the
    // effective build-dir, so judge the value cargo will actually use.
    if let Some(raw) = std::env::var_os("CARGO_BUILD_BUILD_DIR") {
        return check_build_dir_override(root, &raw.to_string_lossy());
    }
    let value = match crate::paths::cargo_build_dir() {
        Ok(Some(value)) => value,
        Ok(None) => {
            return check(
                section,
                Level::Warn,
                "no build-dir in the global cargo config — run `epicenter setup`",
            );
        }
        Err(e) => {
            return check(
                section,
                Level::Warn,
                format!("could not read the cargo config: {e:#}"),
            );
        }
    };

    let has_braces = value.contains('{') && value.contains('}');
    if !has_braces {
        // A literal path from another OS (a C:\ value read by WSL cargo) is
        // joined into LD_LIBRARY_PATH and breaks every build: reject it.
        if value.contains("C:\\") || value.contains("/mnt/") {
            return check(
                section,
                Level::Fail,
                String::from(concat!(
                    "build-dir value is a literal other-OS path — the cross-OS-safe form is ",
                    "'{cargo-cache-home}\\epicenter\\build'; run `epicenter setup`"
                )),
            );
        }
        return check(
            section,
            Level::Warn,
            format!(
                "build-dir = '{value}' is a literal path (no template) — fine locally, \
                 fragile when configs are shared across OSes; `epicenter setup` writes the template form"
            ),
        );
    }

    match paths::resolve_template(&value) {
        Ok(resolved) if resolved == root => check(
            section,
            Level::Pass,
            format!(
                "build-dir template resolves to the shared cache: {}",
                root.display()
            ),
        ),
        Ok(resolved) => check(
            section,
            Level::Warn,
            format!(
                "config drift: the global build-dir resolves to {}, but cargo's effective \
                 build-dir is {} — an ancestor config may be winning; run `epicenter setup`",
                resolved.display(),
                root.display()
            ),
        ),
        Err(e) => check(
            section,
            Level::Warn,
            format!(
                "could not expand the build-dir template locally ({e:#}) — cargo still \
                 expands it at build time; only epicenter's local view failed"
            ),
        ),
    }
}

/// Judge the effective build-dir when `CARGO_BUILD_BUILD_DIR` overrides the
/// config file; the resolved path is compared against the shared cache.
pub(super) fn check_build_dir_override(root: &Path, value: &str) -> Check {
    let section: &'static str = SEC_CONFIG;
    match paths::resolve_template(value) {
        Ok(resolved) if resolved == root => check(
            section,
            Level::Pass,
            format!(
                "CARGO_BUILD_BUILD_DIR resolves to the shared cache: {}",
                root.display()
            ),
        ),
        Ok(resolved) => check(
            section,
            Level::Warn,
            format!(
                "CARGO_BUILD_BUILD_DIR={value} overrides the config build-dir and resolves to \
                 {} — cargo builds outside the shared cache {}; unset it or restore the \
                 build-dir template",
                resolved.display(),
                root.display()
            ),
        ),
        Err(e) => check(
            section,
            Level::Info,
            format!(
                "CARGO_BUILD_BUILD_DIR={value} is set but could not be expanded locally ({e:#}) \
                 — cargo expands it at build time"
            ),
        ),
    }
}

/// Cache root ownership/mode: a shared, foreign-owned, or group/world-
/// writable cache is a poisoning/secret-leak vector.
pub(super) fn check_cache_permissions(root: &Path) -> Check {
    let section: &'static str = SEC_CACHE;
    let meta = match metadata_nofollow(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return check(section, Level::Fail, "cache root does not exist");
        }
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
            return check(
                section,
                Level::Fail,
                "cache root is a symlink/reparse point",
            );
        }
        Err(err) => {
            return check(
                section,
                Level::Fail,
                format!("could not inspect cache root: {err}"),
            );
        }
    };
    if !meta.is_dir() {
        return check(section, Level::Fail, "cache root is not a directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !crate::util::owned_by_us(root, &meta) {
            return check(
                section,
                Level::Fail,
                format!(
                    "cache root owned by uid {} (not uid {}) — never share a mutable vault between users",
                    meta.uid(),
                    crate::util::euid()
                ),
            );
        }
        if meta.mode() & 0o077 != 0 {
            return check(
                section,
                Level::Fail,
                format!(
                    "cache root mode {:o} is accessible by other users — run `chmod 700 {}`",
                    meta.mode() & 0o777,
                    root.display()
                ),
            );
        }
    }
    #[cfg(windows)]
    {
        if let Err(err) = crate::util::ensure_windows_user_path(root, "cache root") {
            return check(section, Level::Fail, format!("{err:#}"));
        }
        if !crate::util::owned_by_us(root, &meta) {
            return check(
                section,
                Level::Fail,
                "cache root is owned by another user — never share a mutable vault between principals",
            );
        }
        return match crate::util::windows_acl_is_private(root) {
            Some(true) => check(
                section,
                Level::Pass,
                "cache root is private (write access is owner/SYSTEM/Administrators only)",
            ),
            Some(false) => check(
                section,
                Level::Fail,
                "cache root DACL grants write access to another principal — use `icacls` to make it owner-only or choose a private local directory",
            ),
            None => check(
                section,
                Level::Fail,
                "cache root DACL could not be inspected — choose a private local directory with an owner-only ACL",
            ),
        };
    }
    #[cfg(not(windows))]
    check(section, Level::Pass, "cache root is private (owner-only)")
}

/// Ancestor scan: from the CWD upward, any `.cargo/config.toml` that sets a
/// key DIFFERENTLY from the global one wins silently (deep config wins
/// per-key) — how a Windows literal once bricked WSL builds.
pub(super) fn check_ancestor_configs() -> Vec<Check> {
    let section: &'static str = SEC_CONFIG;
    let mut out = Vec::new();
    let home_cfg = crate::config::cargo_config_path().ok();
    let mut dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(_) => return out,
    };

    let mut found = false;
    loop {
        for name in ["config.toml", "config"] {
            let candidate = dir.join(".cargo").join(name);
            let is_home = home_cfg.as_ref().map_or(false, |h| *h == candidate)
                || home_cfg
                    .as_ref()
                    .and_then(|h| h.parent())
                    .map(|p| p.join("config") == candidate)
                    .unwrap_or(false);
            if !candidate.exists() || is_home {
                continue;
            }
            found = true;
            for key in ["build-dir", "rustc-wrapper"] {
                let Some(ancestor) = crate::config::read_build_table_key(&candidate, key) else {
                    continue; // key absent there — nothing to shadow
                };
                let home_value = crate::config::cargo_configured_in("build", key)
                    .ok()
                    .flatten();
                if home_value.as_deref() != Some(ancestor.as_str()) {
                    out.push(check(
                        section,
                        Level::Warn,
                        format!(
                            "{} sets {key} = '{ancestor}' differently from the global config \
                             (cargo applies it to builds) — epicenter ignores it for its own state",
                            candidate.display()
                        ),
                    ));
                } else {
                    out.push(check(
                        section,
                        Level::Pass,
                        format!(
                            "{} sets {key} = '{ancestor}', matching the global config",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
    }

    if !found {
        out.push(check(
            section,
            Level::Pass,
            "no ancestor .cargo/config(.toml) shadows the global config",
        ));
    }
    out
}

/// Wrapper checks, merged across env + config:
/// where it is configured (env wins over config files), whether it is
/// discoverable (PATH or $CARGO_HOME/bin), and whether PATH is actually set
/// (cargo spawns the wrapper by NAME at build time).
pub(super) fn check_rustc_wrapper() -> Vec<Check> {
    let section: &'static str = SEC_WRAPPER;
    let mut out = Vec::new();

    for var in ["RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"] {
        if let Some(value) = std::env::var_os(var) {
            out.push(check(
                section,
                Level::Warn,
                format!(
                    "{var}={} — environment wins over config files",
                    value.to_string_lossy()
                ),
            ));
        }
    }

    let configured = crate::config::cargo_configured_in("build", "rustc-wrapper");
    match configured {
        Err(e) => out.push(check(section, Level::Warn, format!("could not read the cargo config: {e:#}"))),
        Ok(None) => out.push(check(section,
            Level::Info,
            "no rustc-wrapper configured — kache/sccache are optional layers (`epicenter setup --with-wrapper kache`)",
        )),
        Ok(Some(name)) => match wrapper_location(&name) {
            None => out.push(check(section,
                Level::Warn,
                format!(
                    "rustc-wrapper '{name}' is configured but not found in PATH or $CARGO_HOME/bin — \
                     builds fail until it is installed or removed (`epicenter setup --without-wrapper`)"
                ),
            )),
            Some(path) => {
                out.push(check(section,
                    Level::Pass,
                    format!("rustc-wrapper '{name}' discovered: {}", path.display()),
                ));
                // A wrapper configured as an absolute path is invoked directly;
                // only a bare name is spawned through PATH.
                if !Path::new(&name).is_absolute() && !crate::util::on_path(&name) {
                    out.push(check(section,
                        Level::Warn,
                        format!(
                            "'{name}' lives in the cargo bin dir but NOT on PATH — cargo spawns \
                             the wrapper by NAME at build time, so add the bin dir to PATH"
                        ),
                    ));
                }
            }
        },
    }
    out
}

/// Locate the configured wrapper: an absolute path is checked as-is (Cargo
/// invokes it directly), a bare name is resolved through PATH and the cargo
/// bin dir.
pub(super) fn wrapper_location(name: &str) -> Option<PathBuf> {
    let path = Path::new(name);
    if path.is_absolute() {
        return path.is_file().then(|| path.to_path_buf());
    }
    crate::util::which_path(name)
}

/// EXDEV class: cache on a different filesystem than this project's
/// target/ — finals then always copy, never hardlink.
pub(super) fn check_exdev(root: &Path) -> Option<Check> {
    let section: &'static str = SEC_FS;
    let target = std::env::current_dir().ok()?.join("target");
    if !target.is_dir() {
        return Some(check(
            section,
            Level::Info,
            "no ./target next to this invocation — filesystem-match check skipped",
        ));
    }
    match (device_id(&target), device_id(root)) {
        (Some(target_dev), Some(root_dev)) if target_dev != root_dev => Some(check(
            section,
            Level::Warn,
            format!(
                "cache filesystem differs from ./target/ ({} vs {}) — final artifacts are \
                 copied per project, never hardlinked (expected when projects live on /mnt)",
                root.display(),
                target.display()
            ),
        )),
        (Some(_), Some(_)) => Some(check(
            section,
            Level::Pass,
            "cache and ./target/ share one filesystem — hardlink reuse is possible",
        )),
        _ => Some(check(
            section,
            Level::Info,
            "filesystem identity not measurable on this platform",
        )),
    }
}

#[cfg(unix)]
fn device_id(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()
        .map(|meta| std::os::unix::fs::MetadataExt::dev(&meta))
}

#[cfg(not(unix))]
fn device_id(path: &Path) -> Option<u64> {
    // Windows std exposes no volume serial; the std-only proxy is the
    // canonical path's volume prefix (`\\?\C:\…` → `C:`, `\\?\UNC\server\share…`
    // → `\\server\share`) — enough to distinguish local drives, WSL mounts
    // (`\\wsl$…`) and network shares. A true volume serial requires Win32
    // FFI (`GetFileInformationByHandle`), which is deliberately avoided to
    // keep the dependency tree std-only.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_string_lossy();
    let key = strip_volume_prefix(&text)?;
    // Hashing only needs determinism WITHIN one doctor run (two ids compared).
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    Some(hasher.finish())
}

/// `\\?\C:\Users\…` → `C:`; `\\?\UNC\server\share\…` → `\\server\share`.
#[cfg(not(unix))]
fn strip_volume_prefix(canonical: &str) -> Option<String> {
    let rest = canonical.strip_prefix(r"\\?\")?;
    let mut chars = rest.chars();
    let (_first, second) = (chars.next()?, chars.next()?);
    if second == ':' {
        Some(rest[..2].to_string()) // drive letter
    } else if rest.starts_with("UNC\\") {
        let unc = &rest["UNC\\".len()..];
        let mut segments = unc.split('\\');
        let server = segments.next()?;
        let share = segments.next()?;
        Some(format!(r"\\{server}\{share}"))
    } else {
        None
    }
}

/// rustc version + the upgrade-prune hint.
pub(super) fn check_rustc() -> Check {
    let section: &'static str = SEC_TC;
    let output = crate::util::command_for("rustc")
        .and_then(|mut command| Ok(command.arg("--version").output()?));
    match output {
        Ok(out) if out.status.success() => {
            let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
            check(
                section,
                Level::Info,
                format!(
                    "{version} — after toolchain upgrades, run `epicenter prune` to drop old artifacts"
                ),
            )
        }
        _ => check(section, Level::Warn, "could not run `rustc --version`"),
    }
}

/// Cache freshness relative to the installed toolchain, plus reclaimable
/// older generations.
///
/// The `rustc` fingerprint field changes with every toolchain update, which
/// re-keys every unit. Two distinct consequences, kept separate on purpose:
/// - **staleness (fail)** when the installed toolchain is newer than the
///   newest cached unit — the next build recompiles everything;
/// - **dead weight (warning)** when older generations still occupy space —
///   nothing is broken, they can be reclaimed deliberately.
pub(super) fn check_toolchain_generation(rows: &[(Unit, ArtifactInfo)]) -> Vec<Check> {
    if rows.is_empty() {
        return vec![check(
            SEC_TC,
            Level::Info,
            "shared cache holds no fingerprint units yet",
        )];
    }

    let newest_art = rows.iter().filter_map(|(_, arts)| arts.newest).max();
    // The generation of the most recently built unit is the active one.
    let active_gen = rows
        .iter()
        .filter(|(_, arts)| arts.newest == newest_art)
        .find_map(|(unit, _)| unit.json.as_ref().map(|json| json.rustc.clone()))
        .unwrap_or_else(|| "unknown".into());

    let mut checks = Vec::new();

    match (newest_art, toolchain_mtime()) {
        (Some(newest), Some(toolchain)) if newest < toolchain => checks.push(check(
            SEC_TC,
            Level::Fail,
            format!(
                "installed toolchain is newer than the newest cached unit ({}): the cache is \
                 stale — the next build recompiles it; outdated units can be reclaimed below",
                human_age(newest)
            ),
        )),
        (Some(newest), Some(_)) => checks.push(check(
            SEC_TC,
            Level::Pass,
            format!(
                "cache is aligned with the installed toolchain (newest unit {})",
                human_age(newest)
            ),
        )),
        _ => checks.push(check(
            SEC_TC,
            Level::Info,
            "toolchain install time could not be read (`rustc --print sysroot` failed)",
        )),
    }

    let stale: Vec<&(crate::fingerprint::Unit, crate::fingerprint::ArtifactInfo)> = rows
        .iter()
        .filter(|(unit, _)| who::rustc_of(unit) != active_gen)
        .collect();
    if !stale.is_empty() {
        let stale_bytes: u64 = stale.iter().map(|(_, arts)| arts.bytes).sum();
        checks.push(check(
            SEC_TC,
            Level::Warn,
            format!(
                "{} unit(s) on older toolchain generations ({}) — reclaim with `epicenter evict --stale`",
                stale.len(),
                human_bytes(stale_bytes)
            ),
        ));
    }
    checks
}

/// Stale vault generations occupy space even when the build view is aligned
/// with the installed toolchain. They are safe to remove as whole generations.
pub(super) fn check_store_generations(store: &Path) -> Vec<Check> {
    if let Ok(meta) = metadata_nofollow(store)
        && !meta.is_dir()
    {
        return Vec::new();
    }
    match crate::vault::generations(store) {
        Ok(generations) => {
            let stale: Vec<_> = generations
                .iter()
                .filter(|generation| !generation.active)
                .collect();
            if stale.is_empty() {
                return Vec::new();
            }
            let units: usize = stale.iter().map(|generation| generation.units).sum();
            let bytes: u64 = stale.iter().map(|generation| generation.bytes).sum();
            vec![check(
                SEC_TC,
                Level::Warn,
                format!(
                    "{} stale vault generation(s) hold {} unit(s) · {} — reclaim with `epicenter store evict --generation <key>`",
                    stale.len(),
                    units,
                    human_bytes(bytes)
                ),
            )]
        }
        Err(err) => vec![check(
            SEC_TC,
            Level::Warn,
            format!("could not inspect vault generations: {err:#}"),
        )],
    }
}

/// Incremental directories are not fingerprinted by the vault. Older rustc
/// session directories can outlive the unit that created them; wrapper
/// `incremental.*` state is opaque but reclaimable as a family.
///
/// Liveness comes from the unit scan: when it failed there are no rows, so a
/// missing row cannot be read as an orphan. Say the check was skipped instead
/// of warning about every session.
pub(super) fn incremental_checks(root: &Path, rows: Option<&[(Unit, ArtifactInfo)]>) -> Vec<Check> {
    match rows {
        Some(rows) => check_incremental_state(root, rows),
        None => vec![check(
            SEC_CACHE,
            Level::Info,
            "incremental orphan check skipped — the unit scan failed, so session liveness is unknown",
        )],
    }
}

pub(super) fn check_incremental_state(root: &Path, rows: &[(Unit, ArtifactInfo)]) -> Vec<Check> {
    let live: std::collections::HashSet<String> = rows
        .iter()
        .map(|(unit, _)| unit.package.replace('-', "_"))
        .collect();
    let mut orphan_dirs = 0usize;
    let mut orphan_bytes = 0u64;
    let mut wrapper_dirs = 0usize;
    let mut checks = Vec::new();

    let Ok(profiles) = fs::read_dir(root) else {
        return checks;
    };
    for profile in profiles.flatten() {
        if !profile
            .file_type()
            .map(|kind| kind.is_dir())
            .unwrap_or(false)
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(profile.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "incremental" {
                let Ok(sessions) = fs::read_dir(entry.path()) else {
                    continue;
                };
                for session in sessions.flatten() {
                    if !session
                        .file_type()
                        .map(|kind| kind.is_dir())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    let cookie = session.file_name().to_string_lossy().into_owned();
                    let package = cookie
                        .rsplit_once('-')
                        .map(|(package, _)| package.replace('-', "_"))
                        .unwrap_or(cookie);
                    if !live.contains(&package) {
                        orphan_dirs += 1;
                        orphan_bytes += directory_bytes(&session.path());
                    }
                }
            } else if name.starts_with("incremental") {
                wrapper_dirs += 1;
            }
        }
    }

    if orphan_dirs > 0 {
        checks.push(check(
            SEC_CACHE,
            Level::Warn,
            format!(
                "{orphan_dirs} incremental session(s) without a live fingerprint ({}): reclaim with `epicenter prune --incremental`",
                human_bytes(orphan_bytes)
            ),
        ));
    }
    if wrapper_dirs > 0 {
        checks.push(check(
            SEC_CACHE,
            Level::Info,
            format!(
                "{wrapper_dirs} wrapper incremental tree(s) present (`incremental.*`) — `epicenter prune --incremental` handles them by age or keep-latest"
            ),
        ));
    }
    checks
}

fn directory_bytes(root: &Path) -> u64 {
    let mut budget = crate::util::ScanBudget::new("doctor");
    crate::util::SafeWalk::new(root)
        .walk_with(&mut budget)
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.metadata().ok())
        .filter(|meta| meta.is_file())
        .fold(0u64, |total, meta| total.saturating_add(meta.len()))
}

/// Mtime discipline across the unit graph: cargo re-runs a unit when a
/// dependency's artifact is newer than the unit's own outputs ("the
/// dependency `X` was rebuilt"). Restored views preserve the stored order,
/// but a view that mixed restored and locally rebuilt units can break it —
/// each violation costs exactly one recompile, so this warns.
pub(super) fn check_mtime_ordering(rows: &[(Unit, ArtifactInfo)]) -> Vec<Check> {
    if rows.is_empty() {
        return Vec::new();
    }
    let units: Vec<Unit> = rows.iter().map(|(unit, _)| unit.clone()).collect();
    let edges = crate::fingerprint::dep_edges(&units);

    let mut checked = 0usize;
    let mut violations: Vec<(usize, usize)> = Vec::new();
    let mut flagged = std::collections::HashSet::new();
    for (dependent, deps) in edges.iter().enumerate() {
        let own = rows[dependent].1.newest;
        for &dep in deps {
            // An edge is only evidence when both ends carry a timestamp.
            let (Some(own), Some(dep_newest)) = (own, rows[dep].1.newest) else {
                continue;
            };
            checked += 1;
            // One unit recompiles once per build, however many of its
            // dependencies are newer, so report each dependent once.
            if dep_newest > own && flagged.insert(dependent) {
                violations.push((dependent, dep));
            }
        }
    }

    if checked == 0 {
        return vec![check(
            SEC_MTIME,
            Level::Info,
            "mtime ordering not checked — no dependency edge has timestamps for both units",
        )];
    }

    if violations.is_empty() {
        return vec![check(
            SEC_MTIME,
            Level::Pass,
            format!(
                "every unit is at least as new as its dependencies ({checked} edge(s) checked)"
            ),
        )];
    }

    let mut checks = vec![check(
        SEC_MTIME,
        Level::Warn,
        format!(
            "{} unit(s) recompile once — a dependency is newer ({} edge(s) checked)",
            violations.len(),
            checked
        ),
    )];
    for (dependent, dep) in violations.iter().take(3) {
        let own = rows[*dependent].1.newest.expect("violation has timestamps");
        let dep_newest = rows[*dep].1.newest.expect("violation has timestamps");
        checks.push(check(
            SEC_MTIME,
            Level::Info,
            format!(
                "{} ← {} is {} newer (cargo: \"the dependency was rebuilt\")",
                units[*dependent].dir_name,
                units[*dep].dir_name,
                human_duration(dep_newest.duration_since(own).unwrap_or_default())
            ),
        ));
    }
    if violations.len() > 3 {
        checks.push(check(
            SEC_MTIME,
            Level::Info,
            format!("… and {} more", violations.len() - 3),
        ));
    }
    checks
}

/// Build concurrency: is fine-grain locking enabled, and is it even available?
pub(super) fn check_locking() -> Check {
    let env_on = std::env::var("CARGO_UNSTABLE_FINE_GRAIN_LOCKING")
        .map(|value| is_truthy(&value))
        .unwrap_or(false);
    let config_on = crate::config::cargo_configured_in("unstable", "fine-grain-locking")
        .ok()
        .flatten()
        .map(|value| is_truthy(&value))
        .unwrap_or(false);

    if env_on || config_on {
        return check(
            SEC_TC,
            Level::Pass,
            "fine-grain locking enabled — concurrent builds on the shared build-dir overlap \
             instead of serializing",
        );
    }
    if toolchain_is_nightly() {
        check(
            SEC_TC,
            Level::Warn,
            "fine-grain locking is available but OFF — concurrent builds serialize on the \
             shared build-dir; enable with `[unstable] fine-grain-locking = true` in \
             ~/.cargo/config.toml",
        )
    } else {
        check(
            SEC_TC,
            Level::Info,
            "one file lock guards the shared build-dir: concurrent builds serialize; \
             fine-grain locking (`-Z fine-grain-locking`) is nightly-only",
        )
    }
}

pub(super) fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Install time of the active toolchain (the real `rustc` binary, falling
/// back to the sysroot directory). The vault owns toolchain identity; this
/// is the same reference its harvest freshness gate uses.
fn toolchain_mtime() -> Option<SystemTime> {
    crate::vault::toolchain_install_time()
}

fn toolchain_is_nightly() -> bool {
    crate::util::command_for("rustc")
        .and_then(|mut command| Ok(command.arg("--version").output()?))
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).contains("nightly"))
        .unwrap_or(false)
}
