//! `epicenter doctor`: one check per known failure mode of a shared
//! build-dir setup. Each check emits one line with a severity icon; the
//! checks are grouped into sections for printing.

use anyhow::Result;

use crate::paths;
use crate::who;

mod checks;
mod policy;

pub(crate) use policy::workspace_root;
pub use policy::{ProfileSummary, ProfileValues, policy_checks, profile};

use checks::{
    check_ancestor_configs, check_build_dir, check_cache_permissions, check_exdev, check_locking,
    check_mtime_ordering, check_rustc, check_rustc_wrapper, check_toolchain_generation,
    incremental_checks,
};

/// Severity of one check.
#[derive(Debug, Clone, Copy)]
pub enum Level {
    Pass,
    Info,
    Warn,
    Fail,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Pass => "pass",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Fail => "fail",
        }
    }

    pub fn icon(&self) -> &'static str {
        match self {
            Level::Pass => crate::util::GLYPH_PASS,
            Level::Info => crate::util::GLYPH_INFO,
            Level::Warn => crate::util::GLYPH_WARN,
            Level::Fail => crate::util::GLYPH_FAIL,
        }
    }
}

/// One doctor check result, tagged with its section for grouped printing.
pub struct Check {
    pub section: &'static str,
    pub level: Level,
    pub message: String,
}

pub const SEC_CACHE: &str = "shared cache";
pub const SEC_CONFIG: &str = "configuration";
pub const SEC_WRAPPER: &str = "wrapper";
pub const SEC_FS: &str = "filesystem";
pub const SEC_TC: &str = "toolchain";
pub const SEC_MTIME: &str = "mtime discipline";
pub const SEC_POLICY: &str = "policy";
pub const SEC_PROFILE: &str = "profile";
pub const SEC_SYSTEM: &str = "system";
pub const SEC_NIGHTLY: &str = "nightly hints";

fn check(section: &'static str, level: Level, message: impl Into<String>) -> Check {
    Check {
        section,
        level,
        message: message.into(),
    }
}

/// The full checklist.
pub fn run() -> Result<Vec<Check>> {
    let mut checks = Vec::new();

    // Everything hangs on resolving the cache dir; if it fails, say so in
    // check language instead of crashing the whole report.
    let root = match crate::config::trusted_cache_root() {
        Ok(root) => root,
        Err(e) => {
            return Ok(vec![check(
                SEC_CACHE,
                Level::Fail,
                format!("could not resolve the shared cache dir ({e:#}) — run `epicenter setup`"),
            )]);
        }
    };

    let work_root = crate::exec::work_root(&root);
    checks.push(check(
        SEC_CACHE,
        Level::Info,
        format!("work root: {}", work_root.display()),
    ));
    #[cfg(target_os = "linux")]
    if work_root.to_string_lossy().starts_with("/mnt/") {
        checks.push(check(
            SEC_CACHE,
            Level::Warn,
            format!(
                "work root {} is on a Windows-mounted WSL path — keep job dirs on ext4/local disk",
                work_root.display()
            ),
        ));
    }
    if work_root.starts_with(&root) || root.starts_with(&work_root) {
        checks.push(check(
            SEC_CACHE,
            Level::Warn,
            format!(
                "work root {} overlaps the shared cache root {} — choose a separate local directory",
                work_root.display(),
                root.display()
            ),
        ));
    }

    let store_root = crate::vault::store_root(&root);
    if store_root.is_dir() {
        let pubkey = store_root.join(crate::vault::PUBKEY_FILE);
        checks.push(if pubkey.is_file() {
            check(
                SEC_CACHE,
                Level::Info,
                format!("vault public key: {}", pubkey.display()),
            )
        } else {
            check(
                SEC_CACHE,
                Level::Warn,
                format!(
                    "vault has no Ed25519 public key at {} — re-harvest on the writer for multi-VM sharing",
                    pubkey.display()
                ),
            )
        });
    }

    // Shared cache dir exists.
    checks.push(if root.is_dir() {
        check(
            SEC_CACHE,
            Level::Pass,
            format!("shared cache exists at {}", root.display()),
        )
    } else {
        check(
            SEC_CACHE,
            Level::Fail,
            format!(
                "shared cache missing at {} — run `epicenter setup`",
                root.display()
            ),
        )
    });

    // Template cleanliness + drift (global build-dir vs cargo's answer).
    checks.push(check_build_dir(&root));
    checks.push(check_cache_permissions(&root));

    // Ancestor configs shadowing keys per-key.
    checks.extend(check_ancestor_configs());

    // rustc-wrapper in env AND config, plus discoverability.
    checks.extend(check_rustc_wrapper());

    // Cache root on a slow filesystem.
    if root.starts_with("/mnt/") {
        checks.push(check(
            SEC_FS,
            Level::Warn,
            String::from(concat!(
                "shared cache on a Windows-mounted drive — very slow I/O under WSL; ",
                "prefer the default {cargo-cache-home} location"
            )),
        ));
    } else {
        checks.push(check(
            SEC_FS,
            Level::Pass,
            format!("cache root on the local filesystem: {}", root.display()),
        ));
    }

    // Cache vs this project's target/ on different mounts (EXDEV).
    if let Some(cross) = check_exdev(&root) {
        checks.push(cross);
    }

    // Migration note: the former ~/.epicenter/config.toml state file is no
    // longer used (~/.cargo/config.toml is the single source of truth).
    if let Ok(home) = paths::home() {
        let legacy = home.join(".epicenter").join("config.toml");
        if legacy.exists() {
            checks.push(check(
                SEC_CONFIG,
                Level::Info,
                "legacy ~/.epicenter/config.toml found — no longer used; safe to delete",
            ));
        }
    }

    // Unit-graph facts, one scan: toolchain generations, then mtime ordering.
    // Toolchain identity is part of every unit's fingerprint, so a rustc
    // upgrade re-keys the whole cache; ordering decides what recompiles.
    let rows = match who::collect(&root) {
        Ok(rows) => {
            checks.extend(check_toolchain_generation(&rows));
            Some(rows)
        }
        Err(e) => {
            checks.push(check(
                SEC_TC,
                Level::Warn,
                format!("could not read the shared cache: {e:#}"),
            ));
            None
        }
    };
    checks.push(check_rustc());
    checks.push(check_locking());
    checks.extend(incremental_checks(&root, rows.as_deref()));
    if let Some(rows) = &rows {
        checks.extend(check_mtime_ordering(rows));
    }

    Ok(checks)
}

#[cfg(test)]
mod inline_tests;

#[cfg(test)]
mod tests;
