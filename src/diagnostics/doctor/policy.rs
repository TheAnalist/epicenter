//! Effective policy and Cargo-profile reporting for `epicenter doctor`.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;

use crate::paths;
use crate::settings::{self, Settings};
use crate::util::{human_age, human_bytes, metadata_nofollow};

use super::checks::check_store_generations;
use super::{Check, Level, SEC_CONFIG, SEC_NIGHTLY, SEC_POLICY, SEC_PROFILE, SEC_SYSTEM, check};

/// Effective Cargo profile values, as far as epicenter can read them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProfileValues {
    pub opt_level: String,
    pub debug: String,
    pub lto: String,
    pub codegen_units: String,
    pub split_debuginfo: String,
    pub incremental: String,
}

impl Default for ProfileValues {
    fn default() -> Self {
        Self {
            opt_level: "3".to_string(),
            debug: "false".to_string(),
            lto: "false".to_string(),
            codegen_units: "16".to_string(),
            split_debuginfo: "default".to_string(),
            incremental: "false".to_string(),
        }
    }
}

/// Everything `doctor --json` and the policy section report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProfileSummary {
    pub preset: String,
    pub effective_preset: String,
    pub preset_source: String,
    pub linker: String,
    pub linker_source: String,
    pub link: String,
    pub link_source: String,
    pub active_linker: String,
    pub wrapper: Option<String>,
    pub memory_bytes: Option<u64>,
    pub memory_source: String,
    pub cores: usize,
    pub jobs: usize,
    pub jobs_source: String,
    pub job_cap: usize,
    pub global_config: String,
    pub cargo_home: String,
    pub cargo_home_source: String,
    pub remote_tier: String,
    pub remote_tier_source: String,
    /// Effective policy source (`environment` when any trust anchor came from
    /// an env override).
    pub remote_source: String,
    pub remote_enabled: bool,
    pub remote_url: Option<String>,
    /// `full`, `fingerprint(s)`, or `first-use-unpinned`; `None` when no remote
    /// is configured at all.
    pub remote_pin_mode: Option<String>,
    /// Normalized `ed25519:` + 32-hex pins, derived from the full key when the
    /// pin is a full key.
    pub remote_fingerprints: Vec<String>,
    /// Display id derived from the pin; never a secret.
    pub remote_key_id: Option<String>,
    pub remote_min_sequence: Option<u64>,
    /// Last sequence recorded by a verified fetch, when the state is readable.
    pub remote_last_sequence: Option<u64>,
    pub remote_credential_source: Option<String>,
    pub remote_credential_error: Option<String>,
    pub remote_transport: String,
    pub remote_region: Option<String>,
    pub remote_cache: String,
    pub remote_index: Option<crate::remote::IndexStatus>,
    pub remote_index_error: Option<String>,
    pub store: String,
    pub project: Option<String>,
    pub dev: ProfileValues,
    pub release: ProfileValues,
    pub package_overrides: bool,
    /// Reserved for a measured build; epicenter does not record one yet.
    pub last_build: Option<String>,
}

impl ProfileSummary {
    /// Flat JSON view; the field order and names are the public schema.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_default()
    }
}

/// Build the profile summary for the effective epicenter policy.
pub fn profile(settings: &Settings) -> Result<ProfileSummary> {
    let (preset, preset_source) = settings.preset();
    let (effective, _, _) = settings.effective_preset();
    let (linker, linker_source) = settings.linker();
    let (memory, memory_source) = settings.memory_bytes();
    let cores = settings::available_cores();
    let job_cap = settings::job_cap(cores, memory);
    let (jobs, jobs_source) = effective_jobs(cores, job_cap);
    let (link, link_source) = settings.link()?;
    let (cargo_home, cargo_home_source) = effective_cargo_home(settings)?;
    let remote = settings.remote()?;
    let trust = remote_trust(&remote);
    // A fingerprint-only pin has no full key to key the replay state file, so
    // resolve the watermark by scanning the trusted local records instead.
    let remote_status = if remote.publisher_key.is_some() {
        Some(crate::remote::status(&remote))
    } else if remote.publisher_key_fingerprint.is_some()
        || !remote.publisher_key_fingerprints.is_empty()
    {
        Some(crate::remote::status_fingerprint(&remote))
    } else {
        None
    };
    let last_sequence = if remote.enabled {
        resolved_last_sequence(remote_status.as_ref())
    } else {
        None
    };
    let (active_linker, _) = active_linker();
    // Environment overrides win in Cargo; an empty RUSTC_WRAPPER disables a
    // configured wrapper, and the incremental warning must follow that.
    let wrapper = match std::env::var_os("RUSTC_WRAPPER") {
        Some(value) => {
            let value = value.to_string_lossy().trim().to_string();
            (!value.is_empty()).then_some(value)
        }
        None => crate::config::cargo_configured_in("build", "rustc-wrapper")?,
    };
    let build_root = crate::config::cache_root().ok();
    let store = match settings.store()? {
        Some((path, _)) => path,
        None => crate::vault::store_root(build_root.as_deref().unwrap_or_else(|| Path::new("."))),
    };
    let project = workspace_root();
    let (dev, release, package_overrides) = project
        .as_deref()
        .and_then(profiles)
        .unwrap_or_else(|| (ProfileValues::default(), ProfileValues::default(), false));
    let remote_url = remote.redacted_url();
    let (remote_index, remote_index_error) = match remote_status {
        Some(Ok(status)) => (status, None),
        Some(Err(err)) => (
            None,
            Some(crate::util::safe_display(std::ffi::OsStr::new(&format!(
                "{err:#}"
            )))),
        ),
        None => (None, None),
    };
    // The credential source is a label, never a value; the error text is
    // sanitized so a path with control bytes cannot break the report.
    let (remote_credential_source, remote_credential_error) =
        if remote.enabled && remote.transport == settings::RemoteTransport::S3 {
            match crate::remote::Credentials::load() {
                Ok(credentials) => (
                    Some(
                        match credentials.source() {
                            crate::remote::CredentialSource::Environment => "environment",
                            crate::remote::CredentialSource::Profile { .. } => "shared profile",
                        }
                        .to_string(),
                    ),
                    None,
                ),
                Err(err) => (
                    None,
                    Some(crate::util::safe_display(std::ffi::OsStr::new(&format!(
                        "{err:#}"
                    )))),
                ),
            }
        } else {
            (None, None)
        };

    Ok(ProfileSummary {
        preset: preset.as_str().to_string(),
        effective_preset: effective.as_str().to_string(),
        preset_source: preset_source.as_str().to_string(),
        linker: linker.as_str().to_string(),
        linker_source: linker_source.as_str().to_string(),
        link: link.as_str().to_string(),
        link_source: link_source.as_str().to_string(),
        active_linker,
        wrapper,
        memory_bytes: memory,
        memory_source: memory_source.as_str().to_string(),
        cores,
        jobs,
        jobs_source,
        job_cap,
        global_config: crate::paths::global_config_path()?.display().to_string(),
        cargo_home: cargo_home.display().to_string(),
        cargo_home_source: cargo_home_source.as_str().to_string(),
        remote_tier: remote.tier.as_str().to_string(),
        remote_tier_source: remote.tier_source.as_str().to_string(),
        remote_source: remote.source.as_str().to_string(),
        remote_enabled: remote.enabled,
        remote_url,
        remote_pin_mode: trust.mode.map(str::to_string),
        remote_fingerprints: trust.fingerprints.clone(),
        remote_key_id: trust.key_id.clone(),
        remote_min_sequence: remote.min_sequence,
        remote_last_sequence: last_sequence,
        remote_credential_source,
        remote_credential_error,
        remote_transport: remote.transport.as_str().to_string(),
        remote_region: remote.region,
        remote_cache: remote.cache.display().to_string(),
        remote_index,
        remote_index_error,
        store: store.display().to_string(),
        project: project.map(|path| path.display().to_string()),
        dev,
        release,
        package_overrides,
        last_build: read_last_build(),
    })
}

/// Policy/profile checks for the doctor, in the same shape as the store
/// checks. All of them are read-only.
pub fn policy_checks(settings: &Settings) -> Result<(Vec<Check>, ProfileSummary)> {
    let profile = profile(settings)?;
    let mut checks = Vec::new();
    let global_path = crate::paths::global_config_path()?;
    checks.push(check(
        SEC_CONFIG,
        if settings.global_path().is_some() {
            Level::Info
        } else {
            Level::Warn
        },
        if settings.global_path().is_some() {
            format!("global policy: {}", global_path.display())
        } else {
            format!(
                "no global policy at {} — defaults apply; run `epicenter setup` to persist intent",
                global_path.display()
            )
        },
    ));
    // The old location is never read as policy. Keep the hint concrete so a
    // user can move the file without guessing the new OS path.
    if let Ok(legacy) = crate::paths::legacy_global_config_path() {
        if legacy != global_path && legacy.exists() {
            let parent = global_path.parent().unwrap_or_else(|| Path::new("."));
            let move_hint = if cfg!(windows) {
                format!(
                    "mkdir \"{}\" && move \"{}\" \"{}\"",
                    parent.display(),
                    legacy.display(),
                    global_path.display()
                )
            } else {
                format!(
                    "mkdir -p '{}' && mv -n '{}' '{}'",
                    parent.display(),
                    legacy.display(),
                    global_path.display()
                )
            };
            checks.push(check(
                SEC_CONFIG,
                Level::Warn,
                format!(
                    "legacy global policy {} is no longer read; make relative `store`/`work` absolute, then move it: {move_hint}",
                    legacy.display()
                ),
            ));
        }
    }
    let (cargo_home, cargo_home_source) = effective_cargo_home(settings)?;
    checks.push(check(
        SEC_CONFIG,
        Level::Info,
        format!(
            "cargo home: {} ({})",
            cargo_home.display(),
            cargo_home_source.as_str()
        ),
    ));
    if cargo_home_source == settings::Source::Global {
        match metadata_nofollow(&cargo_home) {
            Ok(meta) if meta.is_dir() => {
                match crate::util::validate_private_dir(&cargo_home, "cargo home") {
                    Ok(()) => checks.push(check(
                        SEC_CONFIG,
                        Level::Pass,
                        format!(
                            "cargo home is private and writable: {}",
                            cargo_home.display()
                        ),
                    )),
                    Err(err) => checks.push(check(
                        SEC_CONFIG,
                        Level::Fail,
                        format!("cargo home {}: {err:#}", cargo_home.display()),
                    )),
                }
            }
            Ok(_) => checks.push(check(
                SEC_CONFIG,
                Level::Fail,
                format!(
                    "configured cargo home {} is not a directory",
                    cargo_home.display()
                ),
            )),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => checks.push(check(
                SEC_CONFIG,
                Level::Warn,
                format!(
                    "configured cargo home {} is missing — run `epicenter setup --cargo-home {}`",
                    cargo_home.display(),
                    cargo_home.display()
                ),
            )),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => checks.push(check(
                SEC_CONFIG,
                Level::Fail,
                format!(
                    "configured cargo home {} is a symlink/reparse point",
                    cargo_home.display()
                ),
            )),
            Err(err) => checks.push(check(
                SEC_CONFIG,
                Level::Warn,
                format!(
                    "could not inspect cargo home {}: {err}",
                    cargo_home.display()
                ),
            )),
        }
        if let Some(shell) = std::env::var_os("CARGO_HOME").filter(|value| !value.is_empty()) {
            let shell = PathBuf::from(shell);
            if shell != cargo_home {
                checks.push(check(
                    SEC_CONFIG,
                    Level::Warn,
                    format!(
                        "shell CARGO_HOME {} differs from the configured {} — raw `cargo` will miss remote units",
                        shell.display(),
                        cargo_home.display()
                    ),
                ));
            }
        }
    }
    match crate::config::cargo_config_path() {
        Ok(config) => checks.push(check(
            SEC_CONFIG,
            if config.is_file() {
                Level::Pass
            } else {
                Level::Warn
            },
            format!(
                "cargo config: {}{}",
                config.display(),
                if config.is_file() {
                    ""
                } else {
                    " (missing — run `epicenter setup`)"
                }
            ),
        )),
        Err(err) => checks.push(check(
            SEC_CONFIG,
            Level::Warn,
            format!("could not resolve Cargo's global config: {err:#}"),
        )),
    }
    let registry = cargo_home.join("registry");
    checks.push(check(
        SEC_CONFIG,
        if registry.is_dir() {
            Level::Info
        } else {
            Level::Warn
        },
        format!(
            "cargo registry: {}{}",
            registry.display(),
            if registry.is_dir() {
                ""
            } else {
                " (missing — the first build fetches it)"
            }
        ),
    ));
    checks.push(check(
        SEC_CONFIG,
        if profile.remote_enabled {
            Level::Pass
        } else {
            Level::Info
        },
        format!(
            "remote: {} ({}) — {} · policy {}",
            profile.remote_tier,
            profile.remote_tier_source,
            if profile.remote_enabled {
                "enabled"
            } else {
                "disabled (no `[remote] url`)"
            },
            profile.remote_source
        ),
    ));
    if let Some(url) = &profile.remote_url {
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!("remote endpoint: {url}"),
        ));
    }
    if let Some(pin) = pin_check(
        profile.remote_pin_mode.as_deref(),
        &profile.remote_fingerprints,
        profile.remote_key_id.as_deref(),
        &profile.remote_source,
    ) {
        checks.push(pin);
    }
    if profile.remote_enabled {
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            sequence_line(profile.remote_min_sequence, profile.remote_last_sequence),
        ));
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!(
                "remote transport: {}{}",
                profile.remote_transport,
                profile
                    .remote_region
                    .as_deref()
                    .map(|region| format!(" · region {region}"))
                    .unwrap_or_default()
            ),
        ));
        if profile.remote_transport == "s3" && profile.remote_region.is_none() {
            checks.push(check(
                SEC_CONFIG,
                Level::Warn,
                "remote S3 transport has no region in AWS_REGION/AWS_DEFAULT_REGION",
            ));
        }
        if profile.remote_transport == "s3" {
            match &profile.remote_credential_source {
                Some(source) => checks.push(check(
                    SEC_CONFIG,
                    Level::Pass,
                    format!("remote credentials: {source} (secrets redacted)"),
                )),
                None => checks.push(check(
                    SEC_CONFIG,
                    Level::Warn,
                    format!(
                        "remote credentials unavailable: {}",
                        profile
                            .remote_credential_error
                            .as_deref()
                            .unwrap_or("no usable source")
                    ),
                )),
            }
            if let Ok(endpoint) = std::env::var("AWS_ENDPOINT_URL_S3") {
                let parsed = url::Url::parse(&endpoint).ok();
                let https = parsed.as_ref().is_some_and(|url| url.scheme() == "https");
                let host = parsed
                    .as_ref()
                    .and_then(|url| url.host_str())
                    .unwrap_or("<invalid>");
                checks.push(check(
                    SEC_CONFIG,
                    if https { Level::Pass } else { Level::Warn },
                    format!("remote S3 endpoint: {host}"),
                ));
            }
        }
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!("remote cache: {}", profile.remote_cache),
        ));
        if let Some(ca) = std::env::var_os("SSL_CERT_FILE").filter(|value| !value.is_empty()) {
            let ca = PathBuf::from(ca);
            let usable = ca.is_file();
            checks.push(check(
                SEC_CONFIG,
                if usable { Level::Pass } else { Level::Warn },
                format!(
                    "remote CA: SSL_CERT_FILE {}{}",
                    ca.display(),
                    if usable { "" } else { " (missing)" }
                ),
            ));
        } else {
            checks.push(check(SEC_CONFIG, Level::Info, "remote CA: system roots"));
        }
        if std::env::var_os("HTTPS_PROXY")
            .or_else(|| std::env::var_os("ALL_PROXY"))
            .is_some_and(|value| !value.is_empty())
        {
            checks.push(check(
                SEC_CONFIG,
                Level::Info,
                "remote proxy: environment (redacted)",
            ));
        }
    } else {
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!("remote cache: {}", profile.remote_cache),
        ));
    }
    if !profile.remote_enabled && profile.remote_key_id.is_some() {
        checks.push(check(
            SEC_CONFIG,
            Level::Warn,
            "remote publisher key is configured but there is no `[remote] url` — remote stays disabled",
        ));
    }
    if profile.remote_enabled {
        match (&profile.remote_index, &profile.remote_index_error) {
            (Some(index), _) => {
                let published = SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_secs(index.publisher.built_at))
                    .map(human_age)
                    .unwrap_or_else(|| "unknown time".to_string());
                let compatible = index.mismatches.is_empty();
                checks.push(check(
                    SEC_CONFIG,
                    if compatible { Level::Pass } else { Level::Warn },
                    format!(
                        "remote index: sequence {} · published {} ago · {}",
                        index.sequence,
                        published,
                        if compatible {
                            "compatibility matches"
                        } else {
                            "compatibility mismatch"
                        }
                    ),
                ));
                for mismatch in &index.mismatches {
                    checks.push(check(
                        SEC_CONFIG,
                        Level::Warn,
                        format!("remote compatibility: {mismatch}"),
                    ));
                }
                if index.is_expired(crate::remote::now_secs()) {
                    checks.push(check(
                        SEC_CONFIG,
                        Level::Warn,
                        "remote index has expired — ask CI to publish a fresh sequence",
                    ));
                }
            }
            (None, Some(err)) => checks.push(check(
                SEC_CONFIG,
                Level::Warn,
                format!("remote index state: {err}"),
            )),
            (None, None) => checks.push(check(
                SEC_CONFIG,
                Level::Info,
                "remote index: no verified index yet — `exec` fetches one",
            )),
        }
    }
    if let Ok(state) = paths::state_dir() {
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!("epicenter state: {}", state.display()),
        ));
        if let Ok(legacy_home) = paths::ambient_cargo_home() {
            let legacy = legacy_home.join("epicenter");
            if legacy.join("manifest.ed25519").is_file() || legacy.join("manifest.key").is_file() {
                checks.push(check(
                    SEC_CONFIG,
                    Level::Warn,
                    format!(
                        "legacy vault keys in {} — move them to {} to keep the writer identity stable",
                        legacy.display(),
                        state.display()
                    ),
                ));
            }
        }
    }
    let memory_label = if profile.memory_source == "auto" {
        "physical memory"
    } else {
        "memory budget"
    };
    checks.push(check(
        SEC_SYSTEM,
        Level::Info,
        format!(
            "{} {}, {} cores; safe job cap {} (2 GiB/job)",
            profile
                .memory_bytes
                .map(human_bytes)
                .unwrap_or_else(|| "unknown".to_string()),
            memory_label,
            profile.cores,
            profile.job_cap
        ),
    ));
    if profile.job_cap < profile.cores {
        checks.push(check(
            SEC_SYSTEM,
            Level::Info,
            format!(
                "{memory_label} caps jobs from {} cores to {}; set `memory` or CARGO_BUILD_JOBS to change it",
                profile.cores, profile.job_cap
            ),
        ));
    }
    checks.push(check(
        SEC_POLICY,
        Level::Pass,
        format!(
            "preset: {} -> {} ({})",
            profile.preset, profile.effective_preset, profile.preset_source
        ),
    ));
    checks.push(check(
        SEC_POLICY,
        if profile.jobs > profile.job_cap {
            Level::Warn
        } else {
            Level::Pass
        },
        format!(
            "jobs: {} ({}){}",
            profile.jobs,
            profile.jobs_source,
            if profile.jobs > profile.job_cap {
                format!(" — above the memory cap {}", profile.job_cap)
            } else {
                String::new()
            }
        ),
    ));
    checks.push(check(
        SEC_POLICY,
        if profile.linker == "auto"
            || profile.active_linker == profile.linker
            || profile.active_linker == "custom"
        {
            Level::Pass
        } else {
            Level::Warn
        },
        format!(
            "linker: intent {} ({}), active {}",
            profile.linker, profile.linker_source, profile.active_linker
        ),
    ));
    checks.push(check(
        SEC_POLICY,
        Level::Info,
        format!(
            "link policy: {} ({}) — a writable network/shared store is copied; auto links only immutable archive outputs in a private local store",
            profile.link, profile.link_source
        ),
    ));
    checks.push(check(
        SEC_POLICY,
        Level::Info,
        match &profile.wrapper {
            Some(wrapper) => format!("rustc-wrapper: {wrapper}"),
            None => "rustc-wrapper: none".to_string(),
        },
    ));
    if let Some(wrapper) = &profile.wrapper {
        if incremental_enabled(&profile.dev.incremental) {
            checks.push(check(
                SEC_POLICY,
                Level::Warn,
                format!(
                    "rustc-wrapper {wrapper} is active but dev incremental is on — wrapper caches and incremental state fight; set incremental=false or remove the wrapper"
                ),
            ));
        }
    }
    checks.push(check(
        SEC_POLICY,
        Level::Info,
        format!("store: {}", profile.store),
    ));
    checks.extend(check_store_generations(Path::new(&profile.store)));
    if let Some(last) = &profile.last_build {
        checks.push(check(
            SEC_POLICY,
            Level::Info,
            format!("last build: {last}"),
        ));
    }
    if let Some(project) = &profile.project {
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            format!("workspace: {project}"),
        ));
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            format!(
                "dev: opt-level={}, debug={}, lto={}, codegen-units={}, split-debuginfo={}, incremental={}",
                profile.dev.opt_level,
                profile.dev.debug,
                profile.dev.lto,
                profile.dev.codegen_units,
                profile.dev.split_debuginfo,
                profile.dev.incremental
            ),
        ));
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            format!(
                "release: opt-level={}, debug={}, lto={}, codegen-units={}, split-debuginfo={}",
                profile.release.opt_level,
                profile.release.debug,
                profile.release.lto,
                profile.release.codegen_units,
                profile.release.split_debuginfo
            ),
        ));
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            "recommend dev: debug=2, lto=false, codegen-units=256, incremental=true — edit Cargo.toml; epicenter never rewrites a profile automatically",
        ));
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            "recommend release: lto=\"thin\", codegen-units=16, debug=false — thin LTO measured 4.84→2.99 MiB binary and 760→729 MiB build",
        ));
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            "with full debug, split-debuginfo=unpacked trims the binary and linker RSS (not total disk; Windows/MSVC semantics differ)",
        ));
        if profile.dev.lto != "false" && profile.dev.lto != "off" {
            checks.push(check(
                SEC_PROFILE,
                Level::Warn,
                format!(
                    "dev lto={} — thin/fat LTO makes warm edits slower; keep LTO for release",
                    profile.dev.lto
                ),
            ));
        }
        if profile.dev.codegen_units != "256" {
            checks.push(check(
                SEC_PROFILE,
                Level::Warn,
                format!(
                    "dev codegen-units={} (Cargo default 256) — raising CGU without measurement was 5–17% slower in screening",
                    profile.dev.codegen_units
                ),
            ));
        }
        if profile.dev.debug == "false" {
            checks.push(check(
                SEC_PROFILE,
                Level::Warn,
                "dev debug=false — no debuginfo for incident investigation; use line-tables-only if size is the goal",
            ));
        }
        if profile.package_overrides {
            checks.push(check(
                SEC_PROFILE,
                Level::Info,
                "profile package overrides present — the values above are the top-level profile, not per-package",
            ));
        }
    } else {
        checks.push(check(
            SEC_PROFILE,
            Level::Info,
            "no Cargo project here — profile audit skipped",
        ));
    }
    if nightly_available() {
        for (flag, effect) in [
            (
                "-Zdebuginfo-compression=zstd",
                "−25% build time / −69% binary, neutral time",
            ),
            (
                "-Zcodegen-backend=cranelift",
                "−12% wall / −9% build (preview backend)",
            ),
            ("-Zshare-generics", "neutral on the 37-dep screen"),
            ("-Zmir-opt-level=0", "~3% faster builds; runtime cost"),
        ] {
            checks.push(check(
                SEC_NIGHTLY,
                Level::Info,
                format!("nightly hint: `{flag}` — {effect}; optional, never applied automatically"),
            ));
        }
    }
    Ok((checks, profile))
}

const PIN_FULL: &str = "full";
const PIN_FINGERPRINT: &str = "fingerprint(s)";
const PIN_FIRST_USE: &str = "first-use-unpinned";

/// Reader trust as the doctor reports it. A fingerprint pin cannot resolve the
/// short key id offline: the id hashes the full public key, which only a
/// verified pointer carries.
struct RemoteTrust {
    mode: Option<&'static str>,
    fingerprints: Vec<String>,
    key_id: Option<String>,
}

fn remote_trust(remote: &settings::RemotePolicy) -> RemoteTrust {
    let fingerprints: Vec<String> = if !remote.publisher_key_fingerprints.is_empty() {
        remote
            .publisher_key_fingerprints
            .iter()
            .filter_map(|raw| crate::remote::normalize_publisher_fingerprint(raw).ok())
            .collect()
    } else if let Some(key) = remote.publisher_key.as_deref() {
        crate::settings::remote_key_fingerprint(key)
            .ok()
            .into_iter()
            .collect()
    } else {
        remote
            .publisher_key_fingerprint
            .iter()
            .filter_map(|raw| crate::remote::normalize_publisher_fingerprint(raw).ok())
            .collect()
    };
    let mode = if remote.publisher_key.is_some() {
        Some(PIN_FULL)
    } else if !fingerprints.is_empty() {
        Some(PIN_FINGERPRINT)
    } else if remote.url.is_some() {
        Some(PIN_FIRST_USE)
    } else {
        None
    };
    RemoteTrust {
        mode,
        fingerprints,
        key_id: remote.key_id.clone(),
    }
}

fn pin_check(
    mode: Option<&str>,
    fingerprints: &[String],
    key_id: Option<&str>,
    source: &str,
) -> Option<Check> {
    let mode = mode?;
    if mode == PIN_FIRST_USE {
        return Some(check(
            SEC_CONFIG,
            Level::Info,
            "remote publisher: unpinned (first use) — `exec` skips the remote until `setup` pins a publisher",
        ));
    }
    let label = if mode == PIN_FULL {
        "full key"
    } else {
        "fingerprint(s)"
    };
    let key_id = match key_id {
        Some(id) => format!(" · key id {id}"),
        None => " · key id unresolved until a verified pointer".to_string(),
    };
    Some(check(
        SEC_CONFIG,
        Level::Pass,
        format!(
            "remote publisher: {label} pinned — {}{key_id} ({source})",
            fingerprints.join(", ")
        ),
    ))
}

fn sequence_line(floor: Option<u64>, last: Option<u64>) -> String {
    let floor = floor
        .map(|value| value.to_string())
        .unwrap_or_else(|| "none".to_string());
    match last {
        Some(last) => format!("remote sequence: floor {floor} · last accepted {last}"),
        None => format!("remote sequence: floor {floor} · last accepted unavailable offline"),
    }
}

/// Last accepted sequence resolved from a local status lookup. `None` means no
/// readable state, not a failed lookup with an older watermark.
fn resolved_last_sequence(
    status: Option<&Result<Option<crate::remote::IndexStatus>>>,
) -> Option<u64> {
    status?
        .as_ref()
        .ok()?
        .as_ref()
        .map(|status| status.sequence)
}

fn effective_cargo_home(policy: &Settings) -> Result<(PathBuf, settings::Source)> {
    let (path, configured) = policy.cargo_home()?;
    Ok((
        absolute_path(path),
        cargo_home_source(configured, cargo_home_from_env()),
    ))
}

/// The ambient home comes from the shell `CARGO_HOME` when the policy has no
/// global value; the doctor reports that as `Source::Env`.
fn cargo_home_source(configured: settings::Source, env_set: bool) -> settings::Source {
    if configured == settings::Source::Auto && env_set {
        settings::Source::Env
    } else {
        configured
    }
}

fn cargo_home_from_env() -> bool {
    std::env::var_os("CARGO_HOME").is_some_and(|value| !value.is_empty())
}

fn absolute_path(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&path))
            .unwrap_or(path)
    }
}

fn read_last_build() -> Option<String> {
    let state = crate::paths::state_dir().ok()?.join("last-build.json");
    let path = if state.is_file() {
        state
    } else {
        let legacy = crate::paths::ambient_cargo_home()
            .ok()?
            .join("epicenter")
            .join("last-build.json");
        if legacy.is_file() {
            legacy
        } else {
            return None;
        }
    };
    let text = crate::util::read_small_text(&path, 1024 * 1024).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let command = value.get("command")?.as_str()?;
    let seconds = value.get("elapsed_secs")?.as_f64()?;
    let rss = value
        .get("peak_rss_bytes")
        .and_then(serde_json::Value::as_u64)
        .filter(|bytes| *bytes > 0);
    Some(match rss {
        Some(rss) => format!("`{command}` — {seconds:.1}s, peak RSS {}", human_bytes(rss)),
        None => format!("`{command}` — {seconds:.1}s, peak RSS unavailable"),
    })
}

fn effective_jobs(cores: usize, cap: usize) -> (usize, String) {
    if let Some(raw) = std::env::var_os("CARGO_BUILD_JOBS") {
        if let Some(jobs) = parse_jobs(&raw.to_string_lossy(), cores) {
            return (jobs, "CARGO_BUILD_JOBS".to_string());
        }
    }
    if let Some(raw) = project_cargo_jobs() {
        if let Some(jobs) = parse_jobs(&raw, cores) {
            return (jobs, "project .cargo/config".to_string());
        }
    }
    if let Ok(Some(raw)) = crate::config::cargo_configured_in("build", "jobs") {
        if let Some(jobs) = parse_jobs(&raw, cores) {
            return (jobs, "global cargo config".to_string());
        }
    }
    (cap, "auto memory cap".to_string())
}

fn parse_jobs(raw: &str, cores: usize) -> Option<usize> {
    let raw = raw.trim();
    if raw.eq_ignore_ascii_case("default") {
        return Some(cores.max(1));
    }
    let value: i64 = raw.parse().ok()?;
    Some(if value > 0 {
        value as usize
    } else if value < 0 {
        (cores as i64 + value).max(1) as usize
    } else {
        1
    })
}

fn project_cargo_jobs() -> Option<String> {
    cargo_jobs_between(&std::env::current_dir().ok()?)
}

/// Nearest ancestor `.cargo` config that sets `build.jobs`, matching Cargo's
/// per-key merge. Cargo reads one file per directory and the extensionless
/// `config` wins when both files exist, so never consult `config.toml` in a
/// directory that has `config`.
pub(super) fn cargo_jobs_between(start: &Path) -> Option<String> {
    for ancestor in start.ancestors() {
        let dir = ancestor.join(".cargo");
        let path = if dir.join("config").is_file() {
            dir.join("config")
        } else {
            let toml = dir.join("config.toml");
            if !toml.is_file() {
                continue;
            }
            toml
        };
        if let Some(value) = crate::config::read_build_table_key(&path, "jobs") {
            return Some(value);
        }
    }
    None
}

fn host_triple() -> Option<String> {
    crate::toolchain::rustc_info(None)
        .ok()
        .map(|info| info.host)
}

fn active_linker() -> (String, Option<String>) {
    let Some(host) = host_triple() else {
        return ("unknown".to_string(), None);
    };
    let key = format!("target.{host}");
    // Cargo applies CARGO_ENCODED_RUSTFLAGS first, then RUSTFLAGS, then the
    // target table. An empty override is still an override (no flags).
    let raw = if let Some(encoded) = std::env::var_os("CARGO_ENCODED_RUSTFLAGS") {
        Some(encoded.to_string_lossy().replace('\x1f', " "))
    } else if let Some(flags) = std::env::var_os("RUSTFLAGS") {
        Some(flags.to_string_lossy().into_owned())
    } else {
        crate::config::cargo_configured_in(&key, "rustflags")
            .ok()
            .flatten()
    };
    let active = match raw.as_deref() {
        Some(value) if linker_flags_target_wild(value) => "wild",
        Some(value)
            if value.contains("-fuse-ld=lld")
                || value.contains("rust-lld")
                || value.contains("lld-link") =>
        {
            "lld"
        }
        Some(_) => "custom",
        None => "system",
    };
    (active.to_string(), raw)
}

/// Does the rustflags value select Wild? `--ld-path` may hold the bare name
/// (legacy) or a resolved absolute path written by setup; compare the path's
/// file name so a directory or sibling containing "wild" never matches.
/// The linker is also selected through the whole `-fuse-ld=` rustflag token,
/// either bare or wrapped as the `-C link-arg=-fuse-ld=wild` option pair.
pub(super) fn linker_flags_target_wild(raw: &str) -> bool {
    raw.split(|c: char| c.is_whitespace() || matches!(c, '[' | ']' | '"' | '\'' | ','))
        .any(|flag| {
            // `-C link-arg=<flag>` wraps either form; unwrap once, then match.
            let flag = flag.strip_prefix("-C").unwrap_or(flag);
            let arg = flag.strip_prefix("link-arg=").unwrap_or(flag);
            if let Some(path) = arg.strip_prefix("--ld-path=") {
                let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
                let name = name.to_ascii_lowercase();
                return name == "wild" || name == "wild.exe";
            }
            arg.strip_prefix("-fuse-ld=")
                .is_some_and(|value| value.eq_ignore_ascii_case("wild"))
        })
}

/// Cargo's effective incremental setting for the dev profile. CARGO_INCREMENTAL
/// overrides the manifest: `0` disables the warning, a non-empty non-zero value
/// enables it.
fn incremental_enabled(manifest: &str) -> bool {
    match std::env::var_os("CARGO_INCREMENTAL") {
        Some(value) => {
            let value = value.to_string_lossy();
            let value = value.trim();
            !value.is_empty() && value != "0"
        }
        None => manifest == "true",
    }
}

pub(crate) fn workspace_root() -> Option<PathBuf> {
    let output = crate::util::command_for("cargo")
        .ok()?
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    json.get("workspace_root")
        .and_then(|value| value.as_str())
        .map(PathBuf::from)
}

fn profiles(root: &Path) -> Option<(ProfileValues, ProfileValues, bool)> {
    let text = crate::util::read_small_text(&root.join("Cargo.toml"), 4 * 1024 * 1024).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let profile = value.get("profile");
    let dev = profile.and_then(|profile| profile.get("dev"));
    let release = profile.and_then(|profile| profile.get("release"));
    let package_overrides = dev.and_then(|dev| dev.get("package")).is_some()
        || release.and_then(|release| release.get("package")).is_some();
    Some((
        profile_values(dev, false),
        profile_values(release, true),
        package_overrides,
    ))
}

fn profile_values(profile: Option<&toml::Value>, release: bool) -> ProfileValues {
    let get = |key: &str| profile.and_then(|profile| profile.get(key));
    ProfileValues {
        opt_level: render(get("opt-level"), if release { "3" } else { "0" }),
        debug: render(get("debug"), if release { "false" } else { "true" }),
        lto: render(get("lto"), "false"),
        codegen_units: render(get("codegen-units"), if release { "16" } else { "256" }),
        split_debuginfo: render(get("split-debuginfo"), "default"),
        incremental: render(get("incremental"), if release { "false" } else { "true" }),
    }
}

fn render(value: Option<&toml::Value>, default: &str) -> String {
    match value {
        Some(toml::Value::String(value)) => value.clone(),
        Some(toml::Value::Boolean(value)) => value.to_string(),
        Some(toml::Value::Integer(value)) => value.to_string(),
        Some(toml::Value::Float(value)) => value.to_string(),
        Some(value) => value.to_string(),
        None => default.to_string(),
    }
}

fn nightly_available() -> bool {
    crate::util::command_for("rustc")
        .ok()
        .and_then(|mut command| command.args(["+nightly", "--version"]).output().ok())
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings;
    use std::path::PathBuf;

    fn public_key() -> String {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn remote_policy(
        url: Option<&str>,
        key: Option<&str>,
        fingerprint: Option<&str>,
        fingerprints: &[&str],
        min_sequence: Option<u64>,
        source: settings::Source,
    ) -> settings::RemotePolicy {
        settings::RemotePolicy {
            tier: settings::RemoteTier::Libraries,
            tier_source: settings::Source::Auto,
            source,
            enabled: url.is_some()
                && (key.is_some() || fingerprint.is_some() || !fingerprints.is_empty()),
            url: url.map(str::to_string),
            publisher_key: key.map(str::to_string),
            publisher_key_fingerprint: fingerprint.map(str::to_string),
            publisher_key_fingerprints: fingerprints
                .iter()
                .map(|value| value.to_string())
                .collect(),
            min_sequence,
            key_id: key.and_then(|key| settings::remote_key_id(key).ok()),
            cache: PathBuf::new(),
            transport: settings::RemoteTransport::AnonymousHttps,
            region: None,
        }
    }

    #[test]
    fn full_key_pin_derives_the_normalized_fingerprint() {
        let key = public_key();
        let policy = remote_policy(
            Some("s3://bucket/prefix"),
            Some(&key),
            None,
            &[],
            None,
            settings::Source::Global,
        );
        let trust = remote_trust(&policy);
        assert_eq!(trust.mode, Some(PIN_FULL));
        assert_eq!(
            trust.fingerprints,
            vec![settings::remote_key_fingerprint(&key).unwrap()]
        );
        assert_eq!(trust.key_id, Some(settings::remote_key_id(&key).unwrap()));
    }

    #[test]
    fn fingerprint_pin_normalizes_and_leaves_the_key_id_unresolved() {
        let fingerprint = "00112233445566778899aabbccddeeff";
        let policy = remote_policy(
            Some("s3://bucket/prefix"),
            None,
            Some(fingerprint),
            &[],
            None,
            settings::Source::Env,
        );
        let trust = remote_trust(&policy);
        assert_eq!(trust.mode, Some(PIN_FINGERPRINT));
        assert_eq!(trust.fingerprints, vec![format!("ed25519:{fingerprint}")]);
        assert_eq!(trust.key_id, None, "a fingerprint cannot name the full key");
        let message = pin_check(
            trust.mode,
            &trust.fingerprints,
            trust.key_id.as_deref(),
            "environment",
        )
        .unwrap()
        .message;
        assert!(message.contains("unresolved"), "{message}");
        assert!(!message.contains("key id ed25519:"), "{message}");
    }

    #[test]
    fn no_pin_reports_first_use_without_a_fingerprint() {
        let policy = remote_policy(
            Some("https://example.test/cache"),
            None,
            None,
            &[],
            None,
            settings::Source::Global,
        );
        let trust = remote_trust(&policy);
        assert_eq!(trust.mode, Some(PIN_FIRST_USE));
        assert!(trust.fingerprints.is_empty());
        let message = pin_check(
            trust.mode,
            &trust.fingerprints,
            trust.key_id.as_deref(),
            "global epicenter.toml",
        )
        .unwrap()
        .message;
        assert!(message.contains("unpinned"), "{message}");
        assert!(!message.contains("ed25519:"), "{message}");
        assert!(pin_check(None, &[], None, "auto").is_none());
    }

    #[test]
    fn sequence_floor_and_missing_last_sequence_are_reported() {
        assert_eq!(
            sequence_line(Some(42), Some(43)),
            "remote sequence: floor 42 · last accepted 43"
        );
        let unknown = sequence_line(None, None);
        assert!(unknown.contains("floor none"), "{unknown}");
        assert!(unknown.contains("unavailable"), "{unknown}");
    }

    fn status(sequence: u64) -> crate::remote::IndexStatus {
        crate::remote::IndexStatus {
            endpoint: "https://cache.example/root".to_string(),
            key_id: "ed25519:0011223344556677".to_string(),
            sequence,
            body_sha256: "00".repeat(32),
            expires: 1,
            fetched_at: 1,
            publisher: crate::remote::PublisherMetadata {
                tool: "test".to_string(),
                source_commit: "00".repeat(20),
                built_at: 1,
                ci_job: "ci/test".to_string(),
                notes: String::new(),
            },
            mismatches: Vec::new(),
        }
    }

    #[test]
    fn fingerprint_status_reports_the_resolved_sequence() {
        // A fingerprint-only pin now resolves its watermark through status.
        let resolved = Some(Ok(Some(status(12))));
        assert_eq!(resolved_last_sequence(resolved.as_ref()), Some(12));
        // No local state stays unavailable rather than inventing a sequence.
        assert_eq!(resolved_last_sequence(Some(&Ok(None))), None);
        assert_eq!(
            resolved_last_sequence(Some(&Err(anyhow::anyhow!("unreadable")))),
            None
        );
        assert_eq!(resolved_last_sequence(None), None);
    }

    #[test]
    fn cargo_home_source_reports_the_shell_environment() {
        assert_eq!(
            cargo_home_source(settings::Source::Auto, true),
            settings::Source::Env
        );
        assert_eq!(
            cargo_home_source(settings::Source::Auto, false),
            settings::Source::Auto
        );
        assert_eq!(
            cargo_home_source(settings::Source::Global, true),
            settings::Source::Global
        );
        assert_eq!(settings::Source::Env.as_str(), "environment");
        assert!(absolute_path(PathBuf::from("relative/cargo")).is_absolute());
    }

    #[test]
    fn jobs_accepts_default_and_relative_values() {
        assert_eq!(parse_jobs("default", 4), Some(4));
        assert_eq!(parse_jobs("2", 4), Some(2));
        assert_eq!(parse_jobs("-1", 4), Some(3));
        assert_eq!(parse_jobs("0", 4), Some(1));
        assert_eq!(parse_jobs("nonsense", 4), None);
    }

    #[test]
    fn wild_detection_unwraps_the_link_arg_form() {
        assert!(linker_flags_target_wild("--ld-path=/opt/wild"));
        assert!(linker_flags_target_wild(
            r#"["-C", "link-arg=--ld-path=/opt/wild"]"#
        ));
        assert!(linker_flags_target_wild(
            r#"["-C", "link-arg=-fuse-ld=wild"]"#
        ));
        assert!(linker_flags_target_wild("-fuse-ld=wild"));
        assert!(!linker_flags_target_wild("--ld-path=/opt/mold"));
    }
}
