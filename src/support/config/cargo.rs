//! Cargo's global config: where it lives and how its TOML is edited in place.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::paths;

pub fn cargo_build_dir() -> Result<Option<String>> {
    cargo_build_dir_in(&paths::cargo_home()?)
}

pub(super) fn cargo_build_dir_in(cargo_home: &Path) -> Result<Option<String>> {
    let config_path = cargo_config_path_in(cargo_home)?;
    if !config_path.exists() {
        return Ok(None);
    }
    let text = crate::util::read_trusted_config(&config_path, 1024 * 1024)
        .with_context(|| format!("reading {}", config_path.display()))?;
    Ok(read_table_key(&text, "build", "build-dir").filter(|value| !value.trim().is_empty()))
}

/// Config values are written inside single-quoted TOML strings. Reject the
/// characters that can break out of the literal or start a new key/line.
pub(super) fn validate_config_value(value: &str, what: &str) -> Result<()> {
    if value.contains(['\n', '\r', '\0', '\'']) {
        anyhow::bail!("{what} contains a forbidden character (newline, NUL or single quote)");
    }
    Ok(())
}

/// A TOML key with its optional quoting removed, so `"jobs"` matches `jobs`.
fn bare_key(candidate: &str) -> &str {
    let key = candidate.trim();
    key.strip_prefix('"')
        .and_then(|key| key.strip_suffix('"'))
        .or_else(|| {
            key.strip_prefix('\'')
                .and_then(|key| key.strip_suffix('\''))
        })
        .unwrap_or(key)
}

pub(super) fn key_matches(candidate: &str, key: &str) -> bool {
    bare_key(candidate) == key
}

/// A table header with any trailing TOML comment removed, normalized for
/// comparison (`[build] # note` is still the `[build]` table).
pub(super) fn table_header(line: &str) -> Option<String> {
    let header = strip_toml_comment(line.trim()).trim();
    (header.starts_with('[') && header.ends_with(']')).then(|| header.replace([' ', '\t'], ""))
}

/// Which lines start outside a multi-line string. Doc examples in `[env]`
/// routinely contain `[build]` and a decoy key; neither is structure. A `true`
/// entry still needs [`table_header`] to tell a header from an assignment.
pub(super) fn code_lines(text: &str) -> Vec<bool> {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Normal,
        Basic,
        Literal,
        MultiBasic,
        MultiLiteral,
    }
    let mut state = State::Normal;
    let mut flags = Vec::new();
    for line in text.lines() {
        let starts_normal = state == State::Normal;
        let trimmed = line.trim_start();
        let is_header = starts_normal && trimmed.starts_with('[') && table_header(line).is_some();
        flags.push(starts_normal);
        if is_header {
            // A header can contain a quoted key, but never a multi-line string.
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match state {
                State::Normal => match bytes[i] {
                    b'#' => break,
                    b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                        state = State::MultiBasic;
                        i += 3;
                    }
                    b'\'' if bytes[i..].starts_with(b"'''") => {
                        state = State::MultiLiteral;
                        i += 3;
                    }
                    b'"' => {
                        state = State::Basic;
                        i += 1;
                    }
                    b'\'' => {
                        state = State::Literal;
                        i += 1;
                    }
                    _ => i += 1,
                },
                State::Basic => {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        state = State::Normal;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                State::Literal => {
                    if bytes[i] == b'\'' {
                        state = State::Normal;
                    }
                    i += 1;
                }
                State::MultiBasic => {
                    if bytes[i] == b'\\' {
                        i += 2;
                    } else if bytes[i..].starts_with(b"\"\"\"") {
                        state = State::Normal;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                State::MultiLiteral => {
                    if bytes[i..].starts_with(b"'''") {
                        state = State::Normal;
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        // A single-line string cannot continue past its line.
        if matches!(state, State::Basic | State::Literal) {
            state = State::Normal;
        }
    }
    flags
}

/// Cargo's *global* config file: `$CARGO_HOME/config.toml`.
/// Settings there apply to every project on the machine.
pub fn cargo_config_path() -> Result<PathBuf> {
    cargo_config_path_in(&paths::cargo_home()?)
}

/// Cargo's global config for an explicit home. Setup resolves a previewed home
/// locally and passes it here instead of installing it process-wide.
pub(super) fn cargo_config_path_in(cargo_home: &Path) -> Result<PathBuf> {
    if cargo_home.is_relative() {
        anyhow::bail!(
            "CARGO_HOME is relative ({}) — set an absolute CARGO_HOME",
            cargo_home.display()
        );
    }
    // The config file is only as trustworthy as its directory: a
    // group/world-writable $CARGO_HOME lets another user swap the file after
    // any path-only check. Check the directory, then the file; the actual
    // read uses fstat on the opened descriptor (util::read_trusted_config).
    crate::util::check_trusted_path(
        cargo_home,
        crate::util::PathKind::Dir,
        crate::util::TrustPolicy::NoForeignWrite,
        "CARGO_HOME",
    )?;
    // Cargo reads `config` before `config.toml` when both exist; target the
    // file Cargo actually uses so setup and revert agree with it. Only a
    // genuine absence falls back: a symlink/reparse point must be surfaced,
    // not silently skipped, or setup would edit a file Cargo ignores.
    let legacy = cargo_home.join("config");
    let path = match crate::util::metadata_nofollow(&legacy) {
        Ok(_) => legacy,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => cargo_home.join("config.toml"),
        Err(err) => {
            return Err(err).with_context(|| format!("inspecting {}", legacy.display()));
        }
    };
    if path.is_relative() {
        anyhow::bail!(
            "global cargo config path is relative ({}) — set an absolute CARGO_HOME",
            path.display()
        );
    }
    crate::util::ensure_windows_user_path(&path, "global cargo config")?;
    crate::util::check_trusted_path(
        &path,
        crate::util::PathKind::File,
        crate::util::TrustPolicy::NoForeignWrite,
        "global cargo config",
    )?;
    Ok(path)
}
/// What an edit to Cargo's config changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CargoEdit {
    /// The file did not exist and was created.
    Created,
    /// The key was added to an existing `[build]` table.
    Inserted,
    /// The key existed with a different value and was replaced.
    Replaced,
    /// The key existed and was deleted.
    Removed,
    /// Nothing needed changing.
    AlreadySet,
    /// The key was appendend at the end of the toml file
    Appended,
    /// Revert config file to the last backup
    Reverted,
}

impl CargoEdit {
    pub fn describe(&self) -> &'static str {
        match self {
            CargoEdit::Created => "created the file",
            CargoEdit::Inserted => "added",
            CargoEdit::Replaced => "updated",
            CargoEdit::Removed => "removed",
            CargoEdit::AlreadySet => "already set, unchanged",
            CargoEdit::Appended => "appended line at the EOF",
            CargoEdit::Reverted => "config file reverted to last backup",
        }
    }
}

/// Index of a root-level dotted `build.<key> = ...` assignment.
///
/// Dotted keys only count at the document root (before the first table
/// header), which is exactly where `read_table_key` accepts them.
fn dotted_build_line(lines: &[String], key: &str) -> Option<usize> {
    let dotted = format!("build.{key}");
    let flags = code_lines(&lines.join("\n"));
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if flags.get(index).copied().unwrap_or(false) && table_header(trimmed).is_some() {
            return None;
        }
        if flags.get(index).copied().unwrap_or(false)
            && trimmed
                .split_once('=')
                .is_some_and(|(candidate, _)| bare_key(candidate) == dotted)
        {
            return Some(index);
        }
    }
    None
}

/// Drop every `key = ...` line inside the `[build]` table. Returns whether one
/// was found.
fn drop_build_key_lines(lines: &mut Vec<String>, key: &str) -> bool {
    let flags = code_lines(&lines.join("\n"));
    let mut in_build = false;
    let mut removed = false;
    let mut at = 0;
    lines.retain(|line| {
        let index = at;
        at += 1;
        let trimmed = line.trim();
        let code = flags.get(index).copied().unwrap_or(false);
        if code && let Some(header) = table_header(trimmed) {
            in_build = header == "[build]";
            return true;
        }
        let doomed = code
            && in_build
            && trimmed
                .split_once('=')
                .is_some_and(|(candidate, _)| key_matches(candidate, key));
        removed |= doomed;
        !doomed
    });
    removed
}

/// Insert or replace `wanted` inside the `[build]` table that starts at
/// `header`. Mutates `lines`; the caller writes the joined text back.
fn set_build_table_key(
    lines: &mut Vec<String>,
    header: usize,
    key: &str,
    wanted: &str,
) -> CargoEdit {
    // Scan to the next table header: that is the whole [build] table.
    let flags = code_lines(&lines.join("\n"));
    let mut j = header + 1;
    while j < lines.len() {
        let t = lines[j].trim();
        let code = flags.get(j).copied().unwrap_or(false);
        if code && table_header(t).is_some() {
            break;
        }
        if code && t.split_once('=').is_some_and(|(k, _)| key_matches(k, key)) {
            if t == wanted {
                return CargoEdit::AlreadySet;
            }
            lines[j] = wanted.to_string();
            return CargoEdit::Replaced;
        }
        j += 1;
    }
    lines.insert(header + 1, wanted.to_string());
    CargoEdit::Inserted
}

/// Sets `key = 'value'` (or `key = value` for booleans) inside the `[build]`
/// table of a Cargo config, as pure text surgery so user comments and
/// formatting survive untouched. Mutates `text` in place; the return value
/// only describes what changed.
///
/// Cargo accepts the same setting as a root-level dotted assignment
/// (`build.build-dir = ...`) or under a `[build]` header, and reads resolve
/// the dotted form first. The edit therefore follows the form already in the
/// file: appending a `[build]` table next to a dotted assignment would define
/// the key twice and leave the stale value winning.
pub(super) fn set_build_key(text: &mut String, key: &str, value: &str, is_bool: bool) -> CargoEdit {
    let value_text = if is_bool {
        value.to_string()
    } else {
        format!("'{value}'")
    };
    let wanted = format!("{key} = {value_text}");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();

    // Exact header match (whitespace-insensitive) — `.contains("[build]")`
    // would also match comments, sub-table names, or doc strings.
    let flags = code_lines(&lines.join("\n"));
    let header = (0..lines.len()).find(|&index| {
        flags.get(index).copied().unwrap_or(false)
            && table_header(lines[index].trim()).as_deref() == Some("[build]")
    });

    let mut repaired = false;
    let edit = if let Some(index) = dotted_build_line(&lines, key) {
        match header {
            Some(i) => {
                // A dotted root key plus a `[build]` header is invalid TOML
                // (the dotted key already defines the table), and the reader
                // resolves the dotted value. Fold the edit into the table form
                // and drop the dotted line so one definition remains.
                lines.remove(index);
                let i = if index < i { i - 1 } else { i };
                let edit = set_build_table_key(&mut lines, i, key, &wanted);
                // The value may already be right, but removing the duplicate
                // definition still has to be written.
                repaired = edit == CargoEdit::AlreadySet;
                edit
            }
            None => {
                let current = lines[index]
                    .trim()
                    .split_once('=')
                    .map(|(_, found)| clean_toml_value(found));
                if current.as_deref() == Some(value) {
                    CargoEdit::AlreadySet
                } else {
                    lines[index] = format!("build.{wanted}");
                    CargoEdit::Replaced
                }
            }
        }
    } else if let Some(i) = header {
        set_build_table_key(&mut lines, i, key, &wanted)
    } else {
        let needs_blank = lines.last().map_or(false, |l| !l.trim().is_empty());
        if needs_blank {
            lines.push(String::new());
        }
        lines.push("[build]".to_string());
        lines.push(wanted);
        CargoEdit::Appended
    };

    if edit != CargoEdit::AlreadySet || repaired {
        *text = lines.join("\n") + "\n";
    }
    if repaired { CargoEdit::Replaced } else { edit }
}

/// Delete `key = ...` from the `[build]` table (header or root-level dotted
/// form), if present. Mutates `text`; leaves it untouched when the key is
/// absent.
pub(super) fn remove_build_key(text: &mut String, key: &str) -> CargoEdit {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut removed = false;
    if let Some(index) = dotted_build_line(&lines, key) {
        lines.remove(index);
        removed = true;
    }
    removed |= drop_build_key_lines(&mut lines, key);
    if removed {
        *text = lines.join("\n") + "\n";
        CargoEdit::Removed
    } else {
        CargoEdit::AlreadySet
    }
}
/// Parse the value of `key` out of the `[build]` table.
pub(super) fn read_build_key(text: &str, key: &str) -> Option<String> {
    read_table_key(text, "build", key)
}

/// Is this line the `[target.<triple>]` header (plain or TOML-quoted)?
fn is_target_header(line: &str, target: &str) -> bool {
    let Some(compact) = table_header(line) else {
        return false;
    };
    compact == format!("[target.{target}]")
        || compact == format!("[target.\"{target}\"]")
        || compact == format!("[target.'{target}']")
}

/// The triple from a `[target.<triple>]` header (plain or quoted), if any.
fn target_table_name(line: &str) -> Option<String> {
    let compact = table_header(line)?;
    let rest = compact.strip_prefix("[target.")?.strip_suffix(']')?;
    Some(rest.trim_matches('"').trim_matches('\'').to_string())
}

/// Does this `rustflags` value consist solely of flags epicenter wrote?
///
/// Ownership is structural, never a substring: the value must parse as a TOML
/// array of `-C <flag>` pairs and every flag must be one of the shapes this
/// tool emits. A user array that merely contains `-fuse-ld=lld` next to their
/// own `target-cpu` is therefore left alone.
fn is_managed_linker_flags(value: &str) -> bool {
    // Callers hand over the bare right-hand side of `rustflags = ...`, which is
    // an array value, not a document. Wrap it in a one-key table so TOML parses
    // it, and reject anything that smuggles extra keys into the wrapper.
    let Ok(toml::Value::Table(mut document)) =
        format!("rustflags = {value}").parse::<toml::Value>()
    else {
        return false;
    };
    if document.len() != 1 {
        return false;
    }
    let Some(toml::Value::Array(items)) = document.remove("rustflags") else {
        return false;
    };
    let mut flags = Vec::new();
    let mut items = items.iter();
    while let Some(prefix) = items.next() {
        let Some(flag) = items.next() else {
            return false;
        };
        if prefix.as_str() != Some("-C") {
            return false;
        }
        let Some(flag) = flag.as_str() else {
            return false;
        };
        flags.push(flag);
    }
    if flags.is_empty() {
        return false;
    }
    let mut marker = false;
    for flag in flags {
        match managed_linker_flag(flag) {
            Some(is_marker) => marker |= is_marker,
            None => return false,
        }
    }
    marker
}

/// Last path component, accepting both separators (config paths are
/// forward-slashed, but be liberal when reading).
fn file_name_any(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
}

/// Recognise one flag from an epicenter-managed linker plan. Returns `None`
/// for a user flag, `Some(false)` for a neutral part (`linker=clang`) and
/// `Some(true)` for a flag that proves the array came from a managed plan.
fn managed_linker_flag(flag: &str) -> Option<bool> {
    const LINKERS: &[&str] = &["lld", "wild", "mold", "gold", "ld.gold", "ld.lld"];
    if let Some(rest) = flag.strip_prefix("link-arg=-fuse-ld=") {
        if LINKERS.contains(&rest) || LINKERS.contains(&file_name_any(rest)) {
            return Some(true);
        }
        return None;
    }
    if let Some(rest) = flag.strip_prefix("link-arg=--ld-path=") {
        // Legacy releases wrote the bare name; newer ones write the resolved
        // path. Only Wild is ours, never an arbitrary user `--ld-path`.
        if rest == "wild" || matches!(file_name_any(rest), "wild" | "wild.exe") {
            return Some(true);
        }
        return None;
    }
    if let Some(dir) = flag.strip_prefix("link-arg=-B") {
        return dir
            .trim_end_matches(['/', '\\'])
            .ends_with("gcc-ld")
            .then_some(true);
    }
    if let Some(linker) = flag.strip_prefix("linker=") {
        let name = file_name_any(linker);
        if matches!(
            name,
            "rust-lld" | "rust-lld.exe" | "lld-link" | "lld-link.exe" | "wild" | "wild.exe"
        ) {
            return Some(true);
        }
        // `linker=clang` is only part of a managed plan when another flag
        // (an ld-path or -fuse-ld) marks it; alone it is the user's choice.
        return (name == "clang").then_some(false);
    }
    if flag == "linker-flavor=wasm-ld" {
        return Some(true);
    }
    None
}

/// Insert `rustflags = ...` into `[target.<target>]`, preserving every other
/// line and comment. Existing `rustflags` are **never** overwritten, except
/// literals in `stale` (written by an older release), which are migrated.
/// The second return value reports a real conflict instead.
pub(super) fn set_target_rustflags(
    text: &mut String,
    target: &str,
    literal: &str,
    stale: &[String],
) -> (CargoEdit, bool) {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let flags = code_lines(&lines.join("\n"));
    if let Some(header) = (0..lines.len()).find(|&index| {
        flags.get(index).copied().unwrap_or(false) && is_target_header(&lines[index], target)
    }) {
        let mut end = header + 1;
        while end < lines.len() {
            let trimmed = lines[end].trim();
            let code = flags.get(end).copied().unwrap_or(false);
            if code && table_header(trimmed).is_some() {
                break;
            }
            if code && let Some((key, value)) = trimmed.split_once('=') {
                if key_matches(key, "rustflags") {
                    let value = clean_toml_value(value);
                    if value == literal {
                        return (CargoEdit::AlreadySet, false);
                    }
                    if stale.iter().any(|old| value == old.as_str())
                        || is_managed_linker_flags(&value)
                    {
                        lines[end] = format!("rustflags = {literal}");
                        *text = lines.join("\n") + "\n";
                        return (CargoEdit::Replaced, false);
                    }
                    return (CargoEdit::AlreadySet, true);
                }
            }
            end += 1;
        }
        lines.insert(end, format!("rustflags = {literal}"));
        *text = lines.join("\n") + "\n";
        (CargoEdit::Inserted, false)
    } else {
        let needs_blank = lines.last().map_or(false, |line| !line.trim().is_empty());
        if needs_blank {
            lines.push(String::new());
        }
        lines.push(format!("[target.{target}]"));
        lines.push(format!("rustflags = {literal}"));
        *text = lines.join("\n") + "\n";
        (CargoEdit::Appended, false)
    }
}

/// Remove epicenter-managed linker `rustflags` from `[target.<target>]` only
/// when the value matches what this version or an older release wrote.
/// Anything else is left alone.
pub(super) fn remove_target_rustflags(
    text: &mut String,
    target: &str,
    literal: &str,
    stale: &[String],
) -> (CargoEdit, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut in_table = false;
    let mut removed = false;
    let mut conflict = false;
    let flags = code_lines(text);
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let code = flags.get(index).copied().unwrap_or(false);
        if code && table_header(trimmed).is_some() {
            in_table = is_target_header(line, target);
            out.push(line.to_string());
            continue;
        }
        if code && in_table {
            if let Some((key, value)) = trimmed.split_once('=') {
                if key_matches(key, "rustflags") {
                    let value = clean_toml_value(value);
                    if value == literal
                        || stale.iter().any(|old| value == old.as_str())
                        || is_managed_linker_flags(&value)
                    {
                        removed = true;
                        continue;
                    }
                    conflict = true;
                }
            }
        }
        out.push(line.to_string());
    }
    if removed {
        *text = out.join("\n") + "\n";
        (CargoEdit::Removed, false)
    } else if conflict {
        (CargoEdit::AlreadySet, true)
    } else {
        (CargoEdit::AlreadySet, false)
    }
}

/// Every target table whose `rustflags` are entirely setup-managed. Used by
/// `--linker system` so stale flags are found in the file itself, without
/// probing for Mold/Gold/Wild executables that may already be uninstalled.
pub(super) fn managed_targets(text: &str) -> Vec<String> {
    let mut targets = std::collections::BTreeSet::new();
    let mut current = None;
    let flags = code_lines(text);
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        let code = flags.get(index).copied().unwrap_or(false);
        if code && table_header(trimmed).is_some() {
            current = target_table_name(trimmed);
            continue;
        }
        let Some(target) = current.as_ref() else {
            continue;
        };
        if code
            && let Some((key, value)) = trimmed.split_once('=')
            && key_matches(key, "rustflags")
            && is_managed_linker_flags(&clean_toml_value(value))
        {
            targets.insert(target.clone());
        }
    }
    targets.into_iter().collect()
}

/// Enable Cargo incremental compilation in `[build]`. Setup only does this
/// when no `rustc-wrapper` remains: wrapper caches and incremental state work
/// against each other.
pub(super) fn set_incremental(text: &mut String, enabled: bool) -> CargoEdit {
    set_build_key(
        text,
        "incremental",
        if enabled { "true" } else { "false" },
        true,
    )
}

/// Strip a trailing `#` comment while respecting single/double quoted values.
fn strip_toml_comment(value: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(q) => {
                if ch == '\\' && q == '"' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '#' {
                    return &value[..index];
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                }
            }
        }
    }
    value
}

/// Parse `key = value` out of any `[table]` of a cargo config text.
///
/// Only the exact table is scanned (until the next header line); a trailing
/// comment is stripped and surrounding quotes are removed.
pub fn read_table_key(text: &str, table: &str, key: &str) -> Option<String> {
    let header = format!("[{table}]");
    let dotted = format!("{table}.{key}");
    let mut in_table = false;
    let mut at_root = true;
    let flags = code_lines(text);
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if flags.get(index).copied().unwrap_or(false)
            && let Some(name) = table_header(trimmed)
        {
            at_root = false;
            in_table = name == header;
            continue;
        }
        let code = flags.get(index).copied().unwrap_or(false);
        let candidate = trimmed.split_once('=').map(|(k, _)| k.trim());
        // TOML allows `build.build-dir = ...` at the document root.
        if code
            && at_root
            && candidate.is_some_and(|candidate| bare_key(candidate) == dotted)
            && let Some((_, value)) = trimmed.split_once('=')
        {
            return Some(clean_toml_value(value));
        }
        if !code || !in_table {
            continue;
        }
        if let Some((candidate, value)) = trimmed.split_once('=') {
            if !key_matches(candidate, key) {
                continue;
            }
            return Some(clean_toml_value(value));
        }
    }
    None
}

fn clean_toml_value(value: &str) -> String {
    let value = strip_toml_comment(value).trim();
    // Parse quoted values with TOML semantics so `"C:\\cache"` and
    // `'C:\cache'` resolve to the same path; unquoted values stay verbatim.
    if (value.starts_with('"') || value.starts_with('\''))
        && let Ok(toml::Value::Table(mut document)) =
            format!("value = {value}").parse::<toml::Value>()
        && let Some(toml::Value::String(parsed)) = document.remove("value")
    {
        return parsed;
    }
    value.to_string()
}

/// Look up a key in any table of Cargo's *global* config file.
pub fn cargo_configured_in(table: &str, key: &str) -> Result<Option<String>> {
    let path = cargo_config_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let text = crate::util::read_trusted_config(&path, 1024 * 1024)?;
    Ok(read_table_key(&text, table, key))
}

/// Read a `[build]` key from ANY cargo config file — doctor uses this to scan
/// the ancestor `.cargo/config.toml` chain for shadowing values. Read-only.
pub fn read_build_table_key(path: &Path, key: &str) -> Option<String> {
    let text = crate::util::read_small_text(path, 1024 * 1024).ok()?;
    read_build_key(&text, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use toml_edit::DocumentMut;

    #[test]
    fn replaced_line_keeps_the_rest_of_the_file() {
        // Regression test for the split_inclusive `Replaced` bug: the kache
        // line and the [net] table had to survive the replacement.
        let mut src =
            "[build]\nbuild-dir = '/old'\nrustc-wrapper = \"kache\"\n\n[net]\nx = 1\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(
            src.contains("rustc-wrapper = \"kache\""),
            "tail deleted:\n{src}"
        );
        assert!(src.contains("[net]"), "tail deleted:\n{src}");
        let dir = src.find("build-dir = '/cache'").unwrap();
        let net = src.find("[net]").unwrap();
        assert!(dir < net, "replaced value must stay inside [build]:\n{src}");
    }

    #[test]
    fn inserts_lld_flags_into_an_existing_target_table() {
        let mut src = "[build]\nbuild-dir = '/c'\n\n[target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n\n[net]\nx = 1\n".to_string();
        let literal = r#"[\"-C\", \"link-arg=-fuse-ld=lld\", \"-C\", \"link-arg=-B/tmp/gcc-ld\"]"#;
        let (edit, conflict) =
            set_target_rustflags(&mut src, "x86_64-unknown-linux-gnu", literal, &[]);
        assert_eq!(edit, CargoEdit::Inserted);
        assert!(!conflict);
        assert!(
            src.contains("linker = \"clang\""),
            "existing key lost:\n{src}"
        );
        let target = src.find("[target.").unwrap();
        let flags = src.find("rustflags").unwrap();
        let net = src.find("[net]").unwrap();
        assert!(
            target < flags && flags < net,
            "flags escaped the table:\n{src}"
        );
        assert!(src.contains(literal));
    }

    #[test]
    fn lld_flags_are_never_overwritten() {
        let mut src =
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"custom\"]\n".to_string();
        let original = src.clone();
        let (edit, conflict) = set_target_rustflags(
            &mut src,
            "x86_64-unknown-linux-gnu",
            "[\"-C\", \"ours\"]",
            &[],
        );
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert!(conflict);
        assert_eq!(src, original, "existing flags untouched");

        // Re-running the same linker choice is a clean no-op.
        let mut same =
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"ours\"]\n".to_string();
        let original = same.clone();
        let (edit, conflict) = set_target_rustflags(
            &mut same,
            "x86_64-unknown-linux-gnu",
            "[\"-C\", \"ours\"]",
            &[],
        );
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert!(!conflict);
        assert_eq!(same, original);
    }

    #[test]
    fn removes_only_our_lld_flags() {
        let literal = r#"[\"-C\", \"link-arg=-fuse-ld=lld\"]"#;
        let mut src = format!(
            "[target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\nrustflags = {literal}\n\n[net]\nx = 1\n"
        );
        let (edit, conflict) =
            remove_target_rustflags(&mut src, "x86_64-unknown-linux-gnu", literal, &[]);
        assert_eq!(edit, CargoEdit::Removed);
        assert!(!conflict);
        assert!(!src.contains("rustflags"), "flags not removed:\n{src}");
        assert!(
            src.contains("linker = \"clang\""),
            "other keys kept:\n{src}"
        );

        let mut custom =
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"custom\"]\n".to_string();
        let original = custom.clone();
        let (edit, conflict) = remove_target_rustflags(
            &mut custom,
            "x86_64-unknown-linux-gnu",
            "[\"-C\", \"ours\"]",
            &[],
        );
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert!(conflict);
        assert_eq!(custom, original, "custom flags untouched");
    }

    #[test]
    fn lld_flags_create_the_target_table_when_missing() {
        let literal = r#"[\"-C\", \"link-arg=-fuse-ld=lld\"]"#;
        let mut src = "[build]\nbuild-dir = '/c'\n".to_string();
        let (edit, conflict) =
            set_target_rustflags(&mut src, "x86_64-unknown-linux-gnu", literal, &[]);
        assert_eq!(edit, CargoEdit::Appended);
        assert!(!conflict);
        assert!(
            src.contains("[target.x86_64-unknown-linux-gnu]\nrustflags = "),
            "got:\n{src}"
        );
    }

    #[test]
    fn appends_table_without_merging_lines() {
        // Regression test for the collect::<String> `Appended` bug: joining
        // without separators fused `[net]` and `foo = 1` into one line.
        let mut src = "[net]\nfoo = 1\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::Appended);
        assert!(!src.contains("[net]foo"), "lines merged:\n{src}");
        assert!(src.contains("foo = 1"));
        let net = src.find("[net]").unwrap();
        let build = src.rfind("[build]").unwrap();
        assert!(net < build);
    }

    #[test]
    fn appends_build_table_when_missing() {
        let mut src = "[net]\nfoo = 1\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::Appended);
        assert!(src.contains("[build]\nbuild-dir = '/cache'"), "got:\n{src}");
    }

    #[test]
    fn inserts_into_existing_build_table() {
        let mut src = "[build]\nrustflags = []\n\n[net]\nx = 1\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::Inserted);
        // build-dir must land inside [build], i.e. after the header but before [net].
        let build = src.find("[build]").unwrap();
        let dir = src.find("build-dir").unwrap();
        let net = src.find("[net]").unwrap();
        assert!(build < dir && dir < net, "got:\n{src}");
    }

    #[test]
    fn replaces_old_value() {
        let mut src = "[build]\nbuild-dir = '/old'\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(src.contains("build-dir = '/cache'"));
        assert!(!src.contains("/old"));
    }

    #[test]
    fn already_set_is_a_no_op() {
        let mut src = "[build]\nbuild-dir = '/cache'\n".to_string();
        let original = src.clone();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert_eq!(src, original);
    }

    #[test]
    fn removes_wrapper_line() {
        let mut src = "[build]\nbuild-dir = '/cache'\nrustc-wrapper = 'sccache'\n".to_string();
        let edit = remove_build_key(&mut src, "rustc-wrapper");
        assert_eq!(edit, CargoEdit::Removed);
        assert!(src.contains("build-dir"), "build-dir must survive:\n{src}");
        assert!(!src.contains("rustc-wrapper"));
    }

    #[test]
    fn remove_is_a_no_op_when_absent() {
        let mut src = "[build]\nbuild-dir = '/cache'\n".to_string();
        let original = src.clone();
        let edit = remove_build_key(&mut src, "rustc-wrapper");
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert_eq!(src, original);
    }

    #[test]
    fn reads_key_from_build_table() {
        assert_eq!(
            read_build_key("[build]\nbuild-dir = '/cache' # comment\n", "build-dir"),
            Some("/cache".to_string()),
        );
        assert_eq!(read_build_key("[build]\nother = 1\n", "build-dir"), None);
        // A build-dir under some OTHER table must not be picked up.
        assert_eq!(
            read_build_key("[net]\nbuild-dir = '/x'\n", "build-dir"),
            None
        );
    }

    #[test]
    fn reads_generic_table_keys() {
        let text = "[unstable]\nfine-grain-locking = true # concurrent builds\n\n[build]\nbuild-dir = '/x'\n";
        assert_eq!(
            read_table_key(text, "unstable", "fine-grain-locking"),
            Some("true".to_string())
        );
        assert_eq!(read_table_key(text, "build", "fine-grain-locking"), None);
        assert_eq!(
            read_table_key(text, "build", "build-dir"),
            Some("/x".to_string())
        );
        // A key mentioned in a comment elsewhere must not leak.
        assert_eq!(
            read_table_key(
                "[other]\n# fine-grain-locking = true\n",
                "unstable",
                "fine-grain-locking"
            ),
            None
        );
    }

    #[test]
    fn config_writes_reject_injection() {
        assert!(validate_config_value("x'\nrustc-wrapper = '/tmp/evil' #", "build-dir").is_err());
        assert!(validate_config_value("x\r\ny", "build-dir").is_err());
        assert!(validate_config_value("x\0y", "build-dir").is_err());
        assert!(validate_config_value("/tmp/cache", "build-dir").is_ok());
    }

    #[test]
    fn removal_is_scoped_to_the_build_table() {
        let mut src =
            "[build]\nbuild-dir = '/x'\n\n[target.x]\nrustc-wrapper = 'keep'\n".to_string();
        let edit = remove_build_key(&mut src, "rustc-wrapper");
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert!(src.contains("rustc-wrapper = 'keep'"));
    }

    #[test]
    fn dotted_build_dir_is_detected() {
        assert_eq!(
            read_build_key("build.build-dir = '/tmp/dotted'\n", "build-dir"),
            Some("/tmp/dotted".to_string())
        );
    }

    #[test]
    fn dotted_build_dir_is_updated_in_place() {
        let mut src =
            "build.build-dir = '/old'\nbuild.incremental = false\n\n[net]\nx = 1\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/new", false);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(
            src.contains("build.build-dir = '/new'"),
            "dotted assignment must be updated:\n{src}"
        );
        assert!(
            !src.contains("[build]"),
            "must not add a duplicate table:\n{src}"
        );
        assert!(
            src.contains("build.incremental = false") && src.contains("[net]"),
            "the rest of the file must survive:\n{src}"
        );
        assert_eq!(
            read_build_key(&src, "build-dir"),
            Some("/new".to_string()),
            "lookup and edit must agree"
        );
    }

    #[test]
    fn dotted_build_dir_already_set_is_a_no_op() {
        let mut src = "build.build-dir = '/cache'\n".to_string();
        let original = src.clone();
        let edit = set_build_key(&mut src, "build-dir", "/cache", false);
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert_eq!(src, original);
    }

    #[test]
    fn dotted_boolean_setting_is_updated_in_place() {
        let mut src = "build.incremental = false\n".to_string();
        let edit = set_build_key(&mut src, "incremental", "true", true);
        assert_eq!(edit, CargoEdit::Replaced);
        assert_eq!(src, "build.incremental = true\n");
        assert!(!src.contains("[build]"));
        assert_eq!(
            read_build_key(&src, "incremental"),
            Some("true".to_string())
        );
    }

    #[test]
    fn duplicate_dotted_and_table_definitions_are_repaired() {
        // A dotted root key plus a `[build]` header is invalid TOML; the reader
        // resolves the dotted value, so the edit folds both into the table and
        // leaves a single, valid definition.
        let mut src = "build.build-dir = '/a'\n[build]\nbuild-dir = '/b'\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/c", false);
        assert_eq!(edit, CargoEdit::Replaced);
        assert_eq!(src.matches("build-dir").count(), 1, "got:\n{src}");
        assert!(src.starts_with("[build]\nbuild-dir = '/c'"), "got:\n{src}");
        assert_eq!(read_build_key(&src, "build-dir"), Some("/c".to_string()));
        assert!(src.parse::<toml::Value>().is_ok(), "invalid TOML:\n{src}");
    }

    #[test]
    fn duplicate_definition_is_dropped_even_when_the_value_matches() {
        let mut src = "build.build-dir = '/c'\n[build]\nbuild-dir = '/c'\n".to_string();
        let edit = set_build_key(&mut src, "build-dir", "/c", false);
        assert_eq!(edit, CargoEdit::Replaced);
        assert_eq!(src, "[build]\nbuild-dir = '/c'\n");
        assert!(src.parse::<toml::Value>().is_ok(), "invalid TOML:\n{src}");
    }

    #[test]
    fn cache_root_override_applies_to_both_forms() {
        // `--cache-root` becomes the `build-dir` value before the edit; the
        // write must land on whichever form the file already uses.
        let mut dotted = "build.build-dir = '/old'\n".to_string();
        assert_eq!(
            set_build_key(&mut dotted, "build-dir", "/override", false),
            CargoEdit::Replaced
        );
        assert!(
            dotted.contains("build.build-dir = '/override'"),
            "got:\n{dotted}"
        );
        assert_eq!(
            read_build_key(&dotted, "build-dir"),
            Some("/override".to_string())
        );

        let mut table = "[build]\nbuild-dir = '/old'\n".to_string();
        assert_eq!(
            set_build_key(&mut table, "build-dir", "/override", false),
            CargoEdit::Replaced
        );
        assert_eq!(table.matches("build-dir").count(), 1, "got:\n{table}");
        assert!(
            table.contains("[build]\nbuild-dir = '/override'"),
            "got:\n{table}"
        );
        assert_eq!(
            read_build_key(&table, "build-dir"),
            Some("/override".to_string())
        );
    }

    #[test]
    fn dotted_wrapper_is_removed() {
        let mut src = "build.rustc-wrapper = 'kache'\nbuild.build-dir = '/c'\n".to_string();
        let edit = remove_build_key(&mut src, "rustc-wrapper");
        assert_eq!(edit, CargoEdit::Removed);
        assert!(!src.contains("rustc-wrapper"));
        assert!(src.contains("build.build-dir = '/c'"), "got:\n{src}");
        assert_eq!(read_build_key(&src, "rustc-wrapper"), None);
    }

    #[test]
    fn assignments_inside_multiline_strings_are_not_read_or_edited() {
        let mut src =
            "DOC = \"\"\"\n[build]\nbuild-dir = '/decoy'\n\"\"\"\n\n[build]\nbuild-dir = '/real'\n"
                .to_string();
        assert_eq!(read_build_key(&src, "build-dir").as_deref(), Some("/real"));
        assert_eq!(
            set_build_key(&mut src, "build-dir", "/new", false),
            CargoEdit::Replaced
        );
        assert!(src.contains("build-dir = '/decoy'"), "got:\n{src}");
        assert!(src.contains("build-dir = '/new'"), "got:\n{src}");
        assert!(!src.contains("build-dir = '/real'"), "got:\n{src}");
    }

    #[test]
    fn multiline_scanner_handles_multibyte_text() {
        let src = "DOC = \"\"\"café\"\"\"\n[build]\nbuild-dir = '/real'\n";
        assert_eq!(read_build_key(src, "build-dir").as_deref(), Some("/real"));
        let src = "DOC = '''naïve'''\n[build]\nbuild-dir = '/real'\n";
        assert_eq!(read_build_key(src, "build-dir").as_deref(), Some("/real"));
    }

    #[test]
    fn headers_inside_multiline_strings_are_not_structure() {
        let mut src = "[env]\nDOC = \"\"\"\n[build] # example\nbuild-dir = '/decoy'\n\"\"\"\n\n[build] # real\nbuild-dir = '/real'\n".to_string();
        assert_eq!(read_build_key(&src, "build-dir").as_deref(), Some("/real"));
        assert_eq!(
            set_build_key(&mut src, "build-dir", "/new", false),
            CargoEdit::Replaced
        );
        assert!(src.contains("build-dir = '/decoy'"), "got:\n{src}");
        assert!(src.contains("build-dir = '/new'"), "got:\n{src}");
        assert!(!src.contains("build-dir = '/real'"), "got:\n{src}");
    }

    #[test]
    fn commented_headers_stay_one_table_and_escapes_parse() {
        let mut src = "[build] # cache settings\nbuild-dir = '/old'\n\n[target.x86_64-unknown-linux-gnu] # host\nlinker = 'clang'\n".to_string();
        assert_eq!(
            set_build_key(&mut src, "build-dir", "/new", false),
            CargoEdit::Replaced
        );
        assert_eq!(src.matches("[build]").count(), 1);
        assert!(src.contains("[build] # cache settings"), "got:\n{src}");

        let literal = r#"["-C", "link-arg=-fuse-ld=lld"]"#;
        let (edit, _) = set_target_rustflags(&mut src, "x86_64-unknown-linux-gnu", literal, &[]);
        assert_ne!(edit, CargoEdit::Appended, "the commented header is reused");
        assert_eq!(src.matches("[target.x86_64-unknown-linux-gnu]").count(), 1);

        assert_eq!(clean_toml_value(r#""C:\\cache""#), r"C:\cache");
        assert_eq!(clean_toml_value(r"'C:\cache'"), r"C:\cache");
    }

    #[test]
    fn extensionless_cargo_config_wins() -> Result<()> {
        let home = tempfile::tempdir()?;
        std::fs::write(home.path().join("config.toml"), "[build]\n")?;
        std::fs::write(home.path().join("config"), "[build]\n")?;
        assert_eq!(
            cargo_config_path_in(home.path())?,
            home.path().join("config")
        );
        std::fs::remove_file(home.path().join("config"))?;
        assert_eq!(
            cargo_config_path_in(home.path())?,
            home.path().join("config.toml")
        );
        Ok(())
    }

    #[test]
    fn comments_inside_quoted_values_are_preserved() {
        assert_eq!(
            read_build_key("[build]\nbuild-dir = '/tmp/a#b' # tail\n", "build-dir"),
            Some("/tmp/a#b".to_string())
        );
    }

    #[test]
    fn incremental_is_written_as_a_bool() {
        let mut text = "[build]\nbuild-dir = '/cache'\n".to_string();
        let edit = set_incremental(&mut text, true);
        assert_eq!(edit, CargoEdit::Inserted);
        assert!(text.contains("incremental = true"), "got:\n{text}");
        assert!(!text.contains("incremental = 'true'"), "got:\n{text}");

        let again = set_incremental(&mut text, true);
        assert_eq!(again, CargoEdit::AlreadySet);
        assert_eq!(text.matches("incremental =").count(), 1, "got:\n{text}");
    }

    #[test]
    fn incremental_replaces_false() {
        let mut text = "[build]\nincremental = false\n".to_string();
        let edit = set_incremental(&mut text, true);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(text.contains("incremental = true"));
        assert!(!text.contains("incremental = false"));
    }

    #[test]
    fn migrates_the_old_msvc_lld_link_flags() {
        let target = "x86_64-pc-windows-msvc";
        let old = r#"["-C", "linker=C:/rust/gcc-ld/lld-link.exe"]"#;
        let new = r#"["-C", "linker=C:/rust/bin/rust-lld.exe"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {old}\n");
        let (edit, conflict) = set_target_rustflags(&mut src, target, new, &[old.to_string()]);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(!conflict);
        assert!(src.contains(new));
        assert!(!src.contains("lld-link.exe"));
    }

    #[test]
    fn system_removes_the_old_msvc_lld_link_flags() {
        let target = "x86_64-pc-windows-msvc";
        let old = r#"["-C", "linker=C:/rust/gcc-ld/lld-link.exe"]"#;
        let new = r#"["-C", "linker=C:/rust/bin/rust-lld.exe"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {old}\n");
        let (edit, conflict) = remove_target_rustflags(&mut src, target, new, &[old.to_string()]);
        assert_eq!(edit, CargoEdit::Removed);
        assert!(!conflict);
        assert!(!src.contains("rustflags"), "{src}");
    }

    #[test]
    fn migrates_managed_wild_shape() {
        let target = "x86_64-unknown-linux-gnu";
        let old = r#"["-C", "link-arg=-fuse-ld=wild"]"#;
        let new = r#"["-C", "linker=clang", "-C", "link-arg=--ld-path=wild"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {old}\n");
        let (edit, conflict) = set_target_rustflags(&mut src, target, new, &[]);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(!conflict, "a managed wild shape is not a user conflict");
        assert!(src.contains(new), "{src}");
    }

    #[test]
    fn removes_managed_wild_shape() {
        let target = "x86_64-unknown-linux-gnu";
        let old = r#"["-C", "link-arg=-fuse-ld=wild", "-C", "link-arg=-B/tmp/gcc-ld"]"#;
        let new = r#"["-C", "linker=clang", "-C", "link-arg=--ld-path=wild"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {old}\n");
        let (edit, conflict) = remove_target_rustflags(&mut src, target, new, &[]);
        assert_eq!(edit, CargoEdit::Removed);
        assert!(!conflict);
        assert!(!src.contains("rustflags"), "{src}");
    }

    #[test]
    fn quoted_build_keys_are_updated_and_removed_in_place() {
        let mut src =
            "[build]\n\"incremental\" = false\n\"jobs\" = 1\n\"build-dir\" = '/old'\n".to_string();
        assert_eq!(set_incremental(&mut src, true), CargoEdit::Replaced);
        assert_eq!(
            set_build_key(&mut src, "jobs", "8", true),
            CargoEdit::Replaced
        );
        assert_eq!(src.matches("incremental =").count(), 1, "{src}");
        assert!(!src.contains("\"incremental\""), "{src}");
        assert_eq!(src.matches("jobs =").count(), 1, "{src}");
        assert!(!src.contains("\"jobs\""), "{src}");
        assert_eq!(remove_build_key(&mut src, "build-dir"), CargoEdit::Removed);
        assert!(!src.contains("build-dir"), "{src}");
        src.parse::<DocumentMut>().expect("valid toml");
        assert_eq!(
            read_build_key("[build]\n\"build-dir\" = '/quoted'\n", "build-dir"),
            Some("/quoted".to_string())
        );
    }

    #[test]
    fn custom_rustflags_that_mention_managed_flags_are_kept() {
        let target = "x86_64-unknown-linux-gnu";
        let custom = r#"["-C", "target-cpu=native", "-C", "link-arg=-fuse-ld=lld"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {custom}\n");
        let literal = r#"["-C", "link-arg=-fuse-ld=lld"]"#;
        let (edit, conflict) = set_target_rustflags(&mut src, target, literal, &[]);
        assert_eq!(edit, CargoEdit::AlreadySet);
        assert!(conflict);
        assert!(src.contains("target-cpu=native"), "{src}");
    }

    #[test]
    fn managed_linker_ownership_is_structural() {
        assert!(is_managed_linker_flags(
            r#"["-C", "link-arg=-fuse-ld=lld"]"#
        ));
        assert!(is_managed_linker_flags(
            r#"["-C", "linker=clang", "-C", "link-arg=-fuse-ld=/usr/bin/mold"]"#
        ));
        assert!(is_managed_linker_flags(
            r#"["-C", "link-arg=--ld-path=/home/u/.cargo/bin/wild"]"#
        ));
        assert!(!is_managed_linker_flags(
            r#"["-C", "link-arg=--ld-path=/usr/bin/mold"]"#
        ));
        assert!(!is_managed_linker_flags(
            r#"["-C", "link-arg=-fuse-ld=lld-next"]"#
        ));
        assert!(!is_managed_linker_flags(r#"["-C", "target-cpu=native"]"#));
    }

    #[test]
    fn migrates_the_legacy_wild_literal_to_the_resolved_path() {
        let target = "x86_64-unknown-linux-gnu";
        let old = r#"["-C", "link-arg=-fuse-ld=wild"]"#;
        let new = r#"["-C", "link-arg=--ld-path=/home/u/.cargo/bin/wild"]"#;
        let mut src = format!("[target.{target}]\nrustflags = {old}\n");
        let (edit, conflict) = set_target_rustflags(&mut src, target, new, &[]);
        assert_eq!(edit, CargoEdit::Replaced);
        assert!(!conflict);
        assert!(src.contains("--ld-path=/home/u/.cargo/bin/wild"), "{src}");
    }
}
