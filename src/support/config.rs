//! Editing epicenter's **global** state: Cargo's `config.toml` and the
//! machine-level `epicenter.toml`.
//!
//! The shared-cache decision lives in `$CARGO_HOME/config.toml` as the
//! `[build] build-dir` key, where cargo (and any other tool) can read it.
//! Policy intent (preset/linker) lives in the OS config path, independent of
//! `CARGO_HOME`; project `epicenter.toml` files are read-only inputs.
//!
//! - `cargo`: locating Cargo's config and editing its TOML in place;
//! - `setup`: resolving policy and committing both config files;
//! - `revert`: setup backups and restoring them.

use anyhow::Result;
use std::path::PathBuf;

use crate::paths::{self, DEFAULT_BUILD_DIR};

mod cargo;
mod revert;
mod setup;

pub use cargo::{
    CargoEdit, cargo_build_dir, cargo_config_path, cargo_configured_in, read_build_table_key,
    read_table_key,
};
pub(crate) use revert::backup_file;
pub use revert::{RevertReport, revert_backups, revert_config};
pub use setup::{
    CargoHomeAction, LinkerSetupReport, LinkerTargetReport, PolicyReport, SetupOptions,
    SetupReport, WrapperAction, normalize_root_input, setup,
};

/// The effective shared-cache root: **only** the global
/// `$CARGO_HOME/config.toml` (or the canonical default). Project configs are
/// never consulted for state; `cargo metadata` is deliberately not executed.
pub fn cache_root() -> Result<PathBuf> {
    let root = trusted_cache_root()?;
    if root.exists() {
        return crate::util::validate_state_root(&root, "cache root");
    }
    crate::util::ensure_windows_user_path(&root, "cache root")?;
    Ok(root)
}

/// The trusted root: the global `$CARGO_HOME/config.toml` `build-dir` value,
/// or the canonical default template. Never reads a project config and never
/// executes `cargo metadata`.
pub fn trusted_cache_root() -> Result<PathBuf> {
    let value = cargo_build_dir()?.unwrap_or_else(|| DEFAULT_BUILD_DIR.to_string());
    paths::resolve_template(&value)
}
