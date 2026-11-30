//! Setup: resolve the policy, edit both global config files, and report.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Item, Table, value};

use super::cargo::{
    CargoEdit, cargo_build_dir_in, cargo_config_path_in, code_lines, key_matches, managed_targets,
    read_build_key, remove_build_key, remove_target_rustflags, set_build_key, set_incremental,
    set_target_rustflags, table_header, validate_config_value,
};
use super::revert::backup_file;
use crate::paths::{self, DEFAULT_BUILD_DIR};
use crate::settings::{self, LinkerChoice, Preset, RemoteTier, Settings, Source};

pub struct SetupReport {
    /// Where the shared cache now lives.
    pub root: PathBuf,
    /// What happened to the `build-dir` setting.
    pub build_dir_edit: CargoEdit,
    /// What happened to the `rustc-wrapper` (kache/sccache) setting, if touched.
    pub wrapper_edit: Option<CargoEdit>,
    /// What happened to `[build] jobs`, if touched.
    pub jobs_edit: Option<CargoEdit>,
    /// What happened to `[build] incremental`, if touched.
    pub incremental_edit: Option<CargoEdit>,
    /// What happened to the linker flags, if touched.
    pub linker: Option<LinkerSetupReport>,
    /// Backup of the previous cargo config, if it was modified.
    pub backup: Option<PathBuf>,
    /// Backup of the previous global epicenter.toml, if it was modified.
    pub settings_backup: Option<PathBuf>,
    /// Is the override mode active (vs the canonical template)?
    pub using_override: bool,
    /// Effective policy, explained by `doctor` and printed by `--dry-run`.
    pub policy: PolicyReport,
    pub dry_run: bool,
    /// Cargo config before/after; `before` is None for a new file.
    pub cargo_before: Option<String>,
    pub cargo_after: String,
    /// Global epicenter.toml before/after, when a policy key was written.
    pub settings_before: Option<String>,
    pub settings_after: Option<String>,
    pub settings_path: PathBuf,
}

/// The resolved policy behind one setup/doctor run.
pub struct PolicyReport {
    pub preset: Preset,
    pub effective_preset: settings::EffectivePreset,
    pub preset_source: Source,
    pub memory: Option<u64>,
    pub memory_source: Source,
    pub cores: usize,
    pub jobs: usize,
    pub incremental: Option<bool>,
    pub check_tier: bool,
    pub compression: bool,
    pub restore: bool,
    pub linker: LinkerChoice,
    pub linker_source: Source,
    pub wrapper: Option<String>,
    /// Effective Cargo home and where it came from.
    pub cargo_home: PathBuf,
    pub cargo_home_source: Source,
    pub store: Option<PathBuf>,
    pub work_root: PathBuf,
    pub work_root_source: Source,
}

/// The linker outcome: bundled LLD, Wild, or removal of managed flags.
pub struct LinkerSetupReport {
    pub choice: LinkerChoice,
    /// `ld.lld` / `rust-lld.exe` / `wild`.
    pub binary: PathBuf,
    pub targets: Vec<LinkerTargetReport>,
    /// At least one target had competing custom rustflags.
    pub conflict: bool,
}

pub struct LinkerTargetReport {
    pub target: String,
    pub flags: Vec<String>,
    pub edit: CargoEdit,
}

/// What `--wrapper` asked for.
#[derive(Debug, Clone, Copy)]
pub enum WrapperAction<'a> {
    Set(&'a str),
    Remove,
}

/// What `--cargo-home` asked for. `Keep` leaves the policy file untouched.
#[derive(Debug, Clone, Copy)]
pub enum CargoHomeAction<'a> {
    Keep,
    Set(&'a Path),
    Clear,
}

/// Inputs that come from the CLI; file values are layered underneath.
pub struct SetupOptions<'a> {
    pub root_arg: Option<&'a str>,
    pub use_default: bool,
    pub preset: Option<Preset>,
    pub linker: Option<LinkerChoice>,
    pub wrapper: Option<WrapperAction<'a>>,
    /// CLI memory budget in bytes, and its original text for persistence.
    pub memory: Option<u64>,
    pub memory_text: Option<&'a str>,
    pub work_root_arg: Option<&'a str>,
    pub cargo_home: CargoHomeAction<'a>,
    /// Resolved, normalized remote values; `None` leaves each field alone.
    pub remote_url: Option<&'a str>,
    pub remote_key: Option<&'a str>,
    pub remote_key_fingerprint: Option<&'a str>,
    pub remote_tier: Option<RemoteTier>,
    pub remote_off: bool,
    pub dry_run: bool,
}

/// Normalize a user-provided `--cache-root` value.
///
/// - cargo template strings (`{…}`) pass through untouched — they resolve at
///   build time via cargo, exactly like the default template;
/// - `~` expands to the home directory;
/// - relative paths resolve against the current directory;
/// - absolute paths stay as-is.
fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

pub fn normalize_root_input(raw: &str) -> Result<PathBuf> {
    let raw = raw.trim();
    anyhow::ensure!(!raw.is_empty(), "--cache-root must not be empty");
    if raw.contains('{') && raw.contains('}') {
        return Ok(PathBuf::from(raw)); // template passthrough
    }
    let path = crate::util::expand_tilde(raw)?;
    if path.is_absolute() {
        return Ok(path);
    }
    let cwd = std::env::current_dir().context("resolving a relative --cache-root")?;
    Ok(cwd.join(path))
}

/// Expand `{cargo-cache-home}` with an explicit home. Setup resolves the
/// effective home for the run and must not install it process-wide.
fn resolve_template_in(value: &str, cargo_home: &Path) -> Result<PathBuf> {
    let expanded = value.replace("{cargo-cache-home}", &cargo_home.to_string_lossy());
    paths::resolve_template(&expanded)
}
/// Apply one setup decision to the **global** Cargo config, and persist the
/// explicit policy keys in the global epicenter.toml.
///
/// The filesystem side effects are skipped under `dry_run`, but every edit is
/// still computed so the caller can print the exact diff.
pub fn setup(opts: &SetupOptions<'_>, settings: &Settings) -> Result<SetupReport> {
    let (file_preset, file_preset_source) = settings.preset();
    let preset = opts.preset.unwrap_or(file_preset);
    let preset_source = if opts.preset.is_some() {
        Source::Cli
    } else {
        file_preset_source
    };
    let effective_preset = settings::resolve_preset(preset, settings::ci_environment());

    let (linker, linker_source) = match opts.linker {
        Some(value) => (value, Source::Cli),
        None => settings.linker(),
    };
    let (memory, memory_source) = match opts.memory {
        Some(bytes) => (Some(bytes), Source::Cli),
        None => settings.memory_bytes(),
    };
    let (cargo_home, cargo_home_source) = match opts.cargo_home {
        CargoHomeAction::Set(path) => (path.to_path_buf(), Source::Cli),
        CargoHomeAction::Clear => (paths::ambient_cargo_home()?, Source::Cli),
        CargoHomeAction::Keep => settings.cargo_home()?,
    };
    let cores = settings::available_cores();
    let jobs = settings::job_cap(cores, memory);
    let store = settings.store()?.map(|(path, _)| path);
    let (work_root, work_root_source) = match opts.work_root_arg {
        Some("default") => (crate::paths::default_work_root()?, Source::Auto),
        Some(raw) => {
            let path = normalize_root_input(raw)?;
            if path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
            {
                anyhow::bail!("--work-root must not contain `..`");
            }
            (path, Source::Cli)
        }
        None => settings.work_root_or_default()?,
    };
    // Decision precedence: CLI root > the value already in cargo's config >
    // the canonical default template. `--cache-root` / `--use-default`
    // REWRITE the cargo-config decision; without them it stays untouched.
    let build_dir_value: String = if let Some(raw) = opts.root_arg {
        normalize_root_input(raw)?.to_string_lossy().into_owned()
    } else if opts.use_default {
        DEFAULT_BUILD_DIR.to_string()
    } else {
        cargo_build_dir_in(&cargo_home)?.unwrap_or_else(|| DEFAULT_BUILD_DIR.to_string())
    };
    validate_config_value(&build_dir_value, "build-dir")?;
    if let Some(name) = match opts.wrapper {
        Some(WrapperAction::Set(name)) => Some(name),
        _ => None,
    } {
        validate_config_value(name, "rustc-wrapper")?;
    }

    // The filesystem view must always be RESOLVED (a template is not a path).
    let root = resolve_template_in(&build_dir_value, &cargo_home)?;
    let effective_store = store
        .clone()
        .unwrap_or_else(|| crate::paths::store_root(&root));
    if work_root.starts_with(&effective_store) || effective_store.starts_with(&work_root) {
        anyhow::bail!(
            "work root {} overlaps the vault {} — choose a separate local directory",
            work_root.display(),
            effective_store.display()
        );
    }
    if opts.work_root_arg.is_some() && !opts.dry_run {
        crate::util::ensure_windows_user_path(&work_root, "work root")?;
        crate::util::create_private_dir_all(&work_root)?;
        let canonical_work = crate::util::validate_state_root(&work_root, "work root")?;
        if let Ok(canonical_store) = effective_store.canonicalize() {
            if canonical_work.starts_with(&canonical_store)
                || canonical_store.starts_with(&canonical_work)
            {
                anyhow::bail!(
                    "work root {} resolves inside the vault {} — choose a separate local directory",
                    work_root.display(),
                    effective_store.display()
                );
            }
        }
    }
    crate::util::ensure_windows_user_path(&root, "cache root")?;
    if !opts.dry_run {
        crate::util::create_private_dir_all(&root)
            .with_context(|| format!("creating cache dir {}", root.display()))?;
        crate::util::validate_state_root(&root, "cache root")?;
    }

    let cargo_cfg = cargo_config_path_in(&cargo_home)?;
    let existed = cargo_cfg.is_file();
    let mut text = if existed {
        crate::util::read_trusted_config(&cargo_cfg, 1024 * 1024)
            .with_context(|| format!("reading {}", cargo_cfg.display()))?
    } else {
        "[build]\n".to_string()
    };
    let cargo_before = existed.then(|| text.clone());

    let mut build_dir_edit = set_build_key(&mut text, "build-dir", &build_dir_value, false);
    if !existed {
        build_dir_edit = CargoEdit::Created;
    }
    let wrapper_edit = match opts.wrapper {
        Some(WrapperAction::Set(name)) => {
            Some(set_build_key(&mut text, "rustc-wrapper", name, false))
        }
        Some(WrapperAction::Remove) => Some(remove_build_key(&mut text, "rustc-wrapper")),
        None => None,
    };
    let wrapper = read_build_key(&text, "rustc-wrapper");

    // Presets own the incremental/jobs policy. Auto never overwrites an
    // explicit `build.jobs`; dev/ci are explicit and do.
    let incremental = match preset {
        Preset::Auto => None,
        Preset::Ci => Some(false),
        // A wrapper cache and Cargo's incremental state work against each
        // other; an explicit dev preset turns incremental off rather than
        // silently leaving a previous `true` behind.
        Preset::Dev if wrapper.is_some() => Some(false),
        Preset::Dev => Some(true),
    };
    let incremental_edit = incremental.map(|enabled| set_incremental(&mut text, enabled));
    // Auto respects an explicit `build.jobs`, but an explicit CLI memory
    // budget is a request to re-derive it.
    let jobs_edit = if preset == Preset::Auto
        && opts.memory.is_none()
        && read_build_key(&text, "jobs").is_some()
    {
        None
    } else {
        Some(set_build_key(&mut text, "jobs", &jobs.to_string(), true))
    };

    let (linker_report, linker_edit) = apply_linker(&mut text, linker)?;

    let changed = !existed
        || build_dir_edit != CargoEdit::AlreadySet
        || wrapper_edit.is_some_and(|edit| edit != CargoEdit::AlreadySet)
        || jobs_edit.is_some_and(|edit| edit != CargoEdit::AlreadySet)
        || incremental_edit.is_some_and(|edit| edit != CargoEdit::AlreadySet)
        || linker_edit.is_some_and(|edit| edit != CargoEdit::AlreadySet);

    // Persist only the keys the user explicitly selected. The project file is
    // never written; the global file lives in the OS config directory so it
    // can be read before the effective Cargo home is known.
    let settings_path = paths::global_config_path()?;
    let settings_existed = settings_path.is_file();
    let mut settings_text = if settings_existed {
        crate::util::read_trusted_config(&settings_path, 1024 * 1024)
            .with_context(|| format!("reading {}", settings_path.display()))?
    } else {
        String::new()
    };
    let settings_before = settings_existed.then(|| settings_text.clone());
    let mut settings_changed = false;
    if let Some(value) = opts.preset {
        settings_changed |= set_top_key(
            &mut settings_text,
            "preset",
            &format!("\"{}\"", value.as_str()),
        );
    }
    if let Some(value) = opts.linker {
        settings_changed |= set_top_key(
            &mut settings_text,
            "linker",
            &format!("\"{}\"", value.as_str()),
        );
    }
    if let Some(value) = opts.memory_text {
        settings_changed |= set_top_key(
            &mut settings_text,
            "memory",
            &format!("\"{}\"", value.trim()),
        );
    }
    if let Some(raw) = opts.work_root_arg {
        if raw == "default" {
            settings_changed |= remove_top_key(&mut settings_text, "work");
        } else {
            settings_changed |= set_top_key(
                &mut settings_text,
                "work",
                &toml_string(&work_root.to_string_lossy()),
            );
        }
    }
    match opts.cargo_home {
        CargoHomeAction::Keep => {}
        CargoHomeAction::Set(path) => {
            settings_changed |= set_top_key(
                &mut settings_text,
                "cargo_home",
                &toml_string(&path.to_string_lossy()),
            );
        }
        CargoHomeAction::Clear => {
            settings_changed |= remove_top_key(&mut settings_text, "cargo_home");
        }
    }
    if opts.remote_off {
        settings_changed |= remove_remote_table(&mut settings_text)?;
    } else {
        if let Some(tier) = opts.remote_tier {
            settings_changed |= set_remote_key(&mut settings_text, "tier", tier.as_str())?;
        }
        if let Some(url) = opts.remote_url {
            settings_changed |= set_remote_key(&mut settings_text, "url", url)?;
        }
        if let Some(key) = opts.remote_key {
            settings_changed |= set_remote_key(&mut settings_text, "publisher_key", key)?;
            settings_changed |= remove_remote_key(&mut settings_text, "publisher_key_fingerprint")?;
            settings_changed |=
                remove_remote_key(&mut settings_text, "publisher_key_fingerprints")?;
        }
        if let Some(fingerprint) = opts.remote_key_fingerprint {
            settings_changed |=
                set_remote_key(&mut settings_text, "publisher_key_fingerprint", fingerprint)?;
            settings_changed |= remove_remote_key(&mut settings_text, "publisher_key")?;
            settings_changed |=
                remove_remote_key(&mut settings_text, "publisher_key_fingerprints")?;
        }
        if opts.remote_url.is_some()
            || opts.remote_key.is_some()
            || opts.remote_key_fingerprint.is_some()
        {
            let parsed: settings::FileConfig = toml::from_str(&settings_text)
                .context("parsing the global epicenter.toml after the remote edit")?;
            let remote = parsed.remote.unwrap_or_default();
            if let Some(url) = remote.url.as_deref() {
                settings::normalize_remote_url(url)?;
            }
            if let Some(key) = remote.publisher_key.as_deref() {
                settings::normalize_remote_publisher_key(key)?;
            }
            if let Some(fingerprint) = remote.publisher_key_fingerprint.as_deref() {
                crate::remote::normalize_publisher_fingerprint(fingerprint)?;
            }
            if remote.url.is_some()
                && remote.publisher_key.is_none()
                && remote.publisher_key_fingerprint.is_none()
                && remote.publisher_key_fingerprints.is_empty()
            {
                anyhow::bail!(
                    "`[remote] url` requires a publisher pin; pass `--remote-key`, \
                     `--remote-key-fingerprint`, `--publisher-key-file`, or accept first use"
                );
            }
        }
    }

    // Validate both plans before writing either file: a rejected remote policy
    // must leave the Cargo config exactly as it was.
    let cargo_plan = (changed && !opts.dry_run).then_some(PendingWrite {
        path: cargo_cfg.as_path(),
        existed,
        text: text.as_str(),
    });
    let settings_plan = (settings_changed && !opts.dry_run).then_some(PendingWrite {
        path: settings_path.as_path(),
        existed: settings_existed,
        text: settings_text.as_str(),
    });
    let (backup, settings_backup) = commit_plans(cargo_plan, settings_plan)?;
    let policy = PolicyReport {
        preset,
        effective_preset,
        preset_source,
        memory,
        memory_source,
        cores,
        jobs,
        incremental,
        check_tier: effective_preset == settings::EffectivePreset::Ci,
        compression: settings.compression(),
        restore: settings.restore(),
        linker,
        linker_source,
        wrapper: wrapper.clone(),
        cargo_home,
        cargo_home_source,
        store,
        work_root,
        work_root_source,
    };

    Ok(SetupReport {
        root,
        build_dir_edit,
        wrapper_edit,
        jobs_edit,
        incremental_edit,
        linker: linker_report,
        backup,
        settings_backup,
        using_override: build_dir_value != DEFAULT_BUILD_DIR,
        policy,
        dry_run: opts.dry_run,
        cargo_before,
        cargo_after: text,
        settings_before,
        settings_after: settings_changed.then_some(settings_text),
        settings_path,
    })
}

/// Apply the selected linker, returning the report and the Cargo edit that
/// participated in the `changed` decision.
fn apply_linker(
    text: &mut String,
    choice: LinkerChoice,
) -> Result<(Option<LinkerSetupReport>, Option<CargoEdit>)> {
    match choice {
        LinkerChoice::Auto => Ok((None, None)),
        LinkerChoice::Lld | LinkerChoice::Wild | LinkerChoice::Mold | LinkerChoice::Gold => {
            let linker = match choice {
                LinkerChoice::Lld => crate::fastlink::detect()?,
                LinkerChoice::Wild => crate::fastlink::detect_wild()?,
                LinkerChoice::Mold => crate::fastlink::detect_mold()?,
                LinkerChoice::Gold => crate::fastlink::detect_gold()?,
                _ => unreachable!(),
            };
            let mut targets = Vec::new();
            let mut conflict = false;
            for plan in linker.plans() {
                let (edit, target_conflict) =
                    set_target_rustflags(text, &plan.target, &plan.literal, &plan.legacy);
                conflict |= target_conflict;
                targets.push(LinkerTargetReport {
                    target: plan.target,
                    flags: plan.flags,
                    edit,
                });
            }
            let changed = targets
                .iter()
                .any(|target| target.edit != CargoEdit::AlreadySet);
            Ok((
                Some(LinkerSetupReport {
                    choice,
                    binary: linker.linker.clone(),
                    targets,
                    conflict,
                }),
                Some(if changed {
                    CargoEdit::Replaced
                } else {
                    CargoEdit::AlreadySet
                }),
            ))
        }
        LinkerChoice::System => {
            // Removal is structural: every `[target.*]` table whose rustflags
            // are entirely managed is cleared, regardless of which binary (or
            // whether it still exists) wrote them. This catches stale Mold,
            // Gold and Wild host flags plus Wild's wasm target.
            let mut targets = Vec::new();
            let mut conflict = false;
            for target in managed_targets(text) {
                let (edit, target_conflict) = remove_target_rustflags(text, &target, "", &[]);
                conflict |= target_conflict;
                targets.push(LinkerTargetReport {
                    target,
                    flags: Vec::new(),
                    edit,
                });
            }
            let changed = targets
                .iter()
                .any(|target| target.edit == CargoEdit::Removed);
            Ok((
                Some(LinkerSetupReport {
                    choice,
                    binary: PathBuf::new(),
                    targets,
                    conflict,
                }),
                Some(if changed {
                    CargoEdit::Removed
                } else {
                    CargoEdit::AlreadySet
                }),
            ))
        }
    }
}

/// Set a top-level key in `epicenter.toml`, preserving comments and tables.
/// Returns whether the text changed.
fn set_top_key(text: &mut String, key: &str, wanted: &str) -> bool {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut first_table = lines.len();
    let mut found = None;
    let flags = code_lines(text);
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let code = flags.get(index).copied().unwrap_or(false);
        if code && table_header(trimmed).is_some() {
            first_table = index;
            break;
        }
        if code && let Some((candidate, _)) = trimmed.split_once('=') {
            if key_matches(candidate, key) {
                found = Some(index);
                break;
            }
        }
    }
    let wanted_line = format!("{key} = {wanted}");
    match found {
        Some(index) if lines[index].trim() == wanted_line => false,
        Some(index) => {
            lines[index] = wanted_line;
            *text = lines.join("\n") + "\n";
            true
        }
        None => {
            lines.insert(first_table, wanted_line);
            *text = lines.join("\n") + "\n";
            true
        }
    }
}

/// Remove a top-level key from `epicenter.toml`, preserving comments/tables.
fn remove_top_key(text: &mut String, key: &str) -> bool {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut found = None;
    let flags = code_lines(text);
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let code = flags.get(index).copied().unwrap_or(false);
        if code && table_header(trimmed).is_some() {
            break;
        }
        if code && let Some((candidate, _)) = trimmed.split_once('=') {
            if key_matches(candidate, key) {
                found = Some(index);
                break;
            }
        }
    }
    let Some(index) = found else {
        return false;
    };
    lines.remove(index);
    *text = lines.join("\n") + "\n";
    true
}

/// Set a key inside the `[remote]` table, preserving unrelated tables and
/// comments. Returns whether the text changed.
fn set_remote_key(text: &mut String, key: &str, wanted: &str) -> Result<bool> {
    let before = text.clone();
    let mut doc: DocumentMut = text.parse().context("parsing the global epicenter.toml")?;
    let remote = doc
        .as_table_mut()
        .entry("remote")
        .or_insert(Item::Table(Table::new()));
    let remote = remote
        .as_table_mut()
        .context("`[remote]` must be a table, not an inline value")?;
    remote.insert(key, value(wanted));
    *text = doc.to_string();
    Ok(*text != before)
}

/// Remove one key from the `[remote]` table, preserving the rest. Returns
/// whether the text changed.
fn remove_remote_key(text: &mut String, key: &str) -> Result<bool> {
    let before = text.clone();
    let mut doc: DocumentMut = text.parse().context("parsing the global epicenter.toml")?;
    let Some(remote) = doc.get_mut("remote").and_then(Item::as_table_mut) else {
        return Ok(false);
    };
    if remote.remove(key).is_some() {
        *text = doc.to_string();
    }
    Ok(*text != before)
}

/// Remove the whole `[remote]` table. Returns whether the text changed.
fn remove_remote_table(text: &mut String) -> Result<bool> {
    let before = text.clone();
    let mut doc: DocumentMut = text.parse().context("parsing the global epicenter.toml")?;
    let removed = doc.as_table_mut().remove("remote").is_some();
    if removed {
        *text = doc.to_string();
    }
    Ok(*text != before)
}

/// One file edit, validated before either setup file is written.
struct PendingWrite<'a> {
    path: &'a Path,
    existed: bool,
    text: &'a str,
}

/// Validate both setup plans, then commit the Cargo config and the policy
/// file. Nothing is written when either plan is not valid TOML.
fn commit_plans(
    cargo: Option<PendingWrite<'_>>,
    settings: Option<PendingWrite<'_>>,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    for plan in [cargo.as_ref(), settings.as_ref()].into_iter().flatten() {
        plan.text
            .parse::<DocumentMut>()
            .with_context(|| format!("validating {}", plan.path.display()))?;
    }
    Ok((commit_plan(cargo)?, commit_plan(settings)?))
}

fn commit_plan(plan: Option<PendingWrite<'_>>) -> Result<Option<PathBuf>> {
    let Some(plan) = plan else {
        return Ok(None);
    };
    if let Some(parent) = plan.path.parent() {
        crate::util::create_private_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let backup = plan.existed.then(|| backup_file(plan.path)).transpose()?;
    crate::util::write_atomic_private(plan.path, plan.text.as_bytes())?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use toml_edit::DocumentMut;

    use super::super::cargo::cargo_config_path_in;
    use super::super::revert::backups;

    #[test]
    fn remote_table_edits_preserve_other_tables() -> Result<()> {
        let mut text =
            "preset = \"dev\"\n\n[remote]\ntier = \"libraries\"\n\n[net]\noffline = true\n"
                .to_string();
        assert!(set_remote_key(
            &mut text,
            "url",
            "https://cache.example/root"
        )?);
        assert!(set_remote_key(&mut text, "publisher_key", "ab")?);
        assert!(text.contains("[net]\noffline = true"), "{text}");
        assert!(text.contains("tier = \"libraries\""), "{text}");

        assert!(remove_remote_table(&mut text)?);
        assert!(!text.contains("[remote]"), "{text}");
        assert!(text.contains("[net]"), "{text}");
        assert!(text.contains("preset = \"dev\""), "{text}");
        Ok(())
    }

    #[test]
    fn cache_root_input_is_normalized() {
        // Cargo templates pass through untouched.
        assert_eq!(
            normalize_root_input("{cargo-cache-home}/custom").unwrap(),
            PathBuf::from("{cargo-cache-home}/custom"),
        );
        // Absolute stays absolute (use a host-absolute path).
        let absolute = if cfg!(windows) {
            r"C:\cache"
        } else {
            "/tmp/cache"
        };
        assert_eq!(
            normalize_root_input(absolute).unwrap(),
            PathBuf::from(absolute),
        );
        // `~` expands to the home directory.
        let home = paths::home().unwrap();
        assert_eq!(normalize_root_input("~/cache").unwrap(), home.join("cache"));
        // Relative resolves against the current directory.
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            normalize_root_input("cache/build").unwrap(),
            cwd.join("cache/build"),
        );
    }

    #[test]
    fn quoted_policy_keys_are_updated_in_place() {
        let mut text =
            "\"preset\" = \"auto\"\n\"linker\" = \"auto\"\n\n[remote]\ntier = \"libraries\"\n"
                .to_string();
        assert!(set_top_key(&mut text, "preset", "\"dev\""));
        assert!(set_top_key(&mut text, "linker", "\"lld\""));
        assert_eq!(text.matches("preset =").count(), 1, "{text}");
        assert!(!text.contains("\"preset\""), "{text}");
        assert_eq!(text.matches("linker =").count(), 1, "{text}");
        assert!(
            text.find("preset").unwrap() < text.find("[remote]").unwrap(),
            "{text}"
        );
        text.parse::<DocumentMut>().expect("valid toml");

        assert!(remove_top_key(&mut text, "preset"));
        assert!(!text.contains("preset ="), "{text}");
        text.parse::<DocumentMut>().expect("valid toml");
    }

    #[test]
    fn system_removes_every_managed_linker_shape_without_probing() {
        let mut src = "\
[target.x86_64-unknown-linux-gnu]
rustflags = [\"-C\", \"linker=clang\", \"-C\", \"link-arg=-fuse-ld=/usr/bin/mold\"]

[target.aarch64-unknown-linux-gnu]
rustflags = [\"-C\", \"linker=clang\", \"-C\", \"link-arg=-fuse-ld=/usr/bin/ld.gold\"]

[target.wasm32-unknown-unknown]
rustflags = [\"-C\", \"linker=/home/u/.cargo/bin/wild\", \"-C\", \"linker-flavor=wasm-ld\"]

[target.thumbv7em-none-eabihf]
rustflags = [\"-C\", \"target-cpu=cortex-m4\"]
"
        .to_string();
        let (report, edit) = apply_linker(&mut src, LinkerChoice::System).unwrap();
        assert_eq!(edit, Some(CargoEdit::Removed));
        let report = report.expect("a system report");
        assert_eq!(report.targets.len(), 3, "{src}");
        assert!(!src.contains("mold"), "{src}");
        assert!(!src.contains("ld.gold"), "{src}");
        assert!(!src.contains("wasm-ld"), "{src}");
        assert!(src.contains("target-cpu=cortex-m4"), "{src}");
        src.parse::<DocumentMut>().expect("valid toml");
    }

    #[test]
    fn system_removes_a_resolved_wild_ld_path() {
        let mut src = "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=--ld-path=/opt/wild/bin/wild\"]\n"
            .to_string();
        let (_, edit) = apply_linker(&mut src, LinkerChoice::System).unwrap();
        assert_eq!(edit, Some(CargoEdit::Removed));
        assert!(!src.contains("rustflags"), "{src}");
    }

    #[test]
    fn invalid_settings_plan_commits_neither_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cargo = dir.path().join("config.toml");
        let settings = dir.path().join("epicenter.toml");
        fs::write(&cargo, "[build]\nbuild-dir = '/old'\n")?;
        fs::write(&settings, "preset = \"auto\"\n")?;
        let err = commit_plans(
            Some(PendingWrite {
                path: &cargo,
                existed: true,
                text: "[build]\nbuild-dir = '/new'\n",
            }),
            Some(PendingWrite {
                path: &settings,
                existed: true,
                text: "preset = \"dev\n",
            }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("validating"), "{err}");
        assert_eq!(fs::read_to_string(&cargo)?, "[build]\nbuild-dir = '/old'\n");
        assert_eq!(fs::read_to_string(&settings)?, "preset = \"auto\"\n");
        assert_eq!(backups(&cargo)?.len(), 0, "no backup before validation");
        Ok(())
    }

    #[test]
    fn preview_cargo_home_is_not_installed_process_wide() -> Result<()> {
        let before = paths::cargo_home()?;
        let home = tempfile::tempdir()?;
        assert_eq!(
            cargo_config_path_in(home.path())?,
            home.path().join("config.toml")
        );
        assert_eq!(
            resolve_template_in("{cargo-cache-home}/epicenter/build", home.path())?,
            home.path().join("epicenter").join("build")
        );
        assert_eq!(paths::cargo_home()?, before, "the preview leaked");
        Ok(())
    }
}
