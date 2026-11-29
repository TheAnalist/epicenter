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
#[derive(Debug, Clone)]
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
#[derive(Debug, Clone)]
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
    pub remote_enabled: bool,
    pub remote_url: Option<String>,
    pub remote_key_id: Option<String>,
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
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "preset": self.preset,
            "effective_preset": self.effective_preset,
            "preset_source": self.preset_source,
            "linker": self.linker,
            "linker_source": self.linker_source,
            "link": self.link,
            "link_source": self.link_source,
            "active_linker": self.active_linker,
            "wrapper": self.wrapper,
            "memory_bytes": self.memory_bytes,
            "memory_source": self.memory_source,
            "cores": self.cores,
            "jobs": self.jobs,
            "jobs_source": self.jobs_source,
            "job_cap": self.job_cap,
            "global_config": self.global_config,
            "cargo_home": self.cargo_home,
            "cargo_home_source": self.cargo_home_source,
            "remote_tier": self.remote_tier,
            "remote_tier_source": self.remote_tier_source,
            "remote_enabled": self.remote_enabled,
            "remote_url": self.remote_url,
            "remote_key_id": self.remote_key_id,
            "remote_transport": self.remote_transport,
            "remote_region": self.remote_region,
            "remote_cache": self.remote_cache,
            "remote_index": self.remote_index,
            "remote_index_error": self.remote_index_error,
            "store": self.store,
            "project": self.project,
            "dev": {
                "opt_level": self.dev.opt_level,
                "debug": self.dev.debug,
                "lto": self.dev.lto,
                "codegen_units": self.dev.codegen_units,
                "split_debuginfo": self.dev.split_debuginfo,
                "incremental": self.dev.incremental,
            },
            "release": {
                "opt_level": self.release.opt_level,
                "debug": self.release.debug,
                "lto": self.release.lto,
                "codegen_units": self.release.codegen_units,
                "split_debuginfo": self.release.split_debuginfo,
                "incremental": self.release.incremental,
            },
            "package_overrides": self.package_overrides,
            "last_build": self.last_build,
        })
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
    let (cargo_home, cargo_home_source) = settings.cargo_home()?;
    let remote = settings.remote()?;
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
    let (remote_index, remote_index_error) = if remote.enabled {
        match crate::remote::status(&remote) {
            Ok(status) => (status, None),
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
        remote_enabled: remote.enabled,
        remote_url,
        remote_key_id: remote.key_id,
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
    let (cargo_home, cargo_home_source) = settings.cargo_home()?;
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
            "remote: {} ({}){}",
            profile.remote_tier,
            profile.remote_tier_source,
            if profile.remote_enabled {
                " — enabled"
            } else {
                " — disabled (no [remote] url)"
            }
        ),
    ));
    if let Some(url) = &profile.remote_url {
        checks.push(check(
            SEC_CONFIG,
            Level::Info,
            format!("remote endpoint: {url}"),
        ));
    }
    if let Some(key_id) = &profile.remote_key_id {
        checks.push(check(
            SEC_CONFIG,
            Level::Pass,
            format!(
                "remote publisher: {key_id} (pinned; obtain it from CI/admin, never the bucket)"
            ),
        ));
    }
    if profile.remote_enabled {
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
            match crate::remote::Credentials::load() {
                Ok(credentials) => {
                    let source = match credentials.source() {
                        crate::remote::CredentialSource::Environment => "environment",
                        crate::remote::CredentialSource::Profile { .. } => "shared profile",
                    };
                    checks.push(check(
                        SEC_CONFIG,
                        Level::Pass,
                        format!("remote credentials: {source} (secrets redacted)"),
                    ));
                }
                Err(err) => checks.push(check(
                    SEC_CONFIG,
                    Level::Warn,
                    format!("remote credentials unavailable: {err:#}"),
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
