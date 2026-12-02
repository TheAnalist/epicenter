//! CI-only publisher: turn one stored generation into a signed local index
//! tree and an ordered upload plan.
//!
//! This module deliberately stops before the network. It verifies the store,
//! selects publishable units, reuses the vault's stored blobs, signs the index
//! and writes a private staging tree. The transport layer only consumes the
//! returned [`Upload`] list.

use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{
    BlobRef, Compression, FileRole, IndexBody, IndexPointer, LocalEnvironment,
    MAX_INDEX_VALIDITY_SECS, PublisherMetadata, RemoteFile, RemotePointer, RemoteUnit,
    RemoteUnitKind, SCHEMA_VERSION, SignedIndex, SourceKind, UnitSource, Upload, make_index,
    now_secs, read_capped, sha256_hex, upload_plan, write_index_tree,
};
use crate::fingerprint;
use crate::lockfile::{LockIndex, LockSource};
use crate::settings::{self, RemoteTier};
use crate::vault::{self, StoredUnit};

const MAX_PUBLISHER_KEY_BYTES: u64 = 1024;
const ENV_KEY_FILE: &str = "EPICENTER_PUBLISHER_KEY_FILE";
const ENV_KEY: &str = "EPICENTER_PUBLISHER_KEY";

/// Serializes tests that read or mutate publisher environment variables.
#[cfg(test)]
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|err| err.into_inner())
}

#[cfg(test)]
thread_local! {
    static TEST_ENV: std::cell::RefCell<
        Option<std::collections::HashMap<String, std::ffi::OsString>>,
    > = const { std::cell::RefCell::new(None) };
}

fn env_os(name: &str) -> Option<std::ffi::OsString> {
    // Tests see only the map they install, so an ambient publisher seed or
    // state path can never make a managed-key test take the external path.
    #[cfg(test)]
    {
        TEST_ENV.with(|env| env.borrow().as_ref().and_then(|env| env.get(name).cloned()))
    }
    #[cfg(not(test))]
    {
        std::env::var_os(name)
    }
}

/// Everything one publish invocation needs. Paths are borrowed so the CLI can
/// keep its argument struct small.
pub struct PublishRequest<'a> {
    pub store_root: &'a Path,
    pub cwd: &'a Path,
    /// Storage endpoint the index is uploaded to (`s3://bucket/prefix`).
    pub url: &'a str,
    /// Reader-facing endpoint printed in the handoff. It is signed into the
    /// index together with `url`, so readers accept the index only at a URL
    /// the publisher intended.
    pub reader_url: &'a str,
    pub tier: RemoteTier,
    pub generation: Option<&'a str>,
    pub profile: Option<&'a str>,
    /// Rustup selector used for the build (`nightly`, `1.91.0`, ...).
    pub selector: Option<&'a str>,
    pub sequence: Option<u64>,
    /// The current remote pointer fetched by the transport. Local staging
    /// reads its own `index.json` when this is absent.
    pub current: Option<&'a RemotePointer>,
    /// Explicitly allow a missing remote index when the publisher state or a
    /// prior `publisher.json` says this bucket was published before.
    pub reset_sequence: bool,
    /// Local-only mode: read the last pointer from the private staging tree
    /// when the caller did not fetch a remote one. Network publishers must set
    /// this to false so a deleted remote index is never masked by stale staging.
    pub allow_staged_pointer: bool,
    pub valid_for: Duration,
    pub source_commit: &'a str,
    pub ci_job: &'a str,
    pub notes: &'a str,
    pub expect_key_id: Option<&'a str>,
    pub rotate_key: bool,
    pub publisher_state: Option<&'a Path>,
    pub out_dir: Option<&'a Path>,
    pub lockfile: Option<&'a Path>,
    /// Explicit 64-hex seed file (CLI `--publisher-key-file`). Highest
    /// precedence; an external key never reads or writes managed state.
    pub publisher_key_file: Option<&'a Path>,
    /// Fingerprint (or full public key) of the key that signed the current
    /// index. Required, together with `expect_fingerprint`, to rotate an
    /// external key without the old private key.
    pub previous_fingerprint: Option<&'a str>,
    /// Expected fingerprint (or full public key) of the new external key.
    pub expect_fingerprint: Option<&'a str>,
}

/// A completed local publish. `uploads` is the P3.6 transport input.
pub struct PublishOutcome {
    pub url: String,
    pub tier: RemoteTier,
    pub generation: String,
    pub units: usize,
    pub files: usize,
    pub bytes: u64,
    pub blobs: usize,
    pub skipped_workspace: usize,
    pub skipped_tier: usize,
    pub public_key: String,
    /// `ed25519:` + 32 hex. Public metadata for the CLI handoff; never the seed.
    pub fingerprint: String,
    /// `file`, `environment-file`, `environment`, or `managed`.
    pub key_source: &'static str,
    /// True when the key came from an external source; managed rotation does
    /// not apply and no managed key file was read or written.
    pub external_key: bool,
    pub identity_created: bool,
    /// A staged `--rotate-key` candidate, promoted only once the remote
    /// pointer confirms the index it signed. `None` for ordinary publishes.
    rotation: Option<PendingRotation>,
    pub publisher_state: PathBuf,
    pub out_dir: PathBuf,
    pub index: SignedIndex,
    pub uploads: Vec<Upload>,
}

struct PublisherIdentity {
    key: SigningKey,
    public_key: String,
    key_id: String,
    created: bool,
    rotation: Option<PendingRotation>,
}

/// A candidate identity written beside the active key but not yet trusted.
#[derive(Clone)]
struct PendingRotation {
    staged: PathBuf,
    active: PathBuf,
    key_id: String,
}

struct PublishUnit {
    remote: RemoteUnit,
    sources: Vec<PathBuf>,
}

/// Publish one store generation into a private local staging tree.
pub fn publish(request: &PublishRequest<'_>) -> Result<PublishOutcome> {
    let url = settings::normalize_remote_url(request.url)?;
    ensure!(
        url.split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("s3")),
        "the publisher requires an `s3://bucket/prefix` URL; `https://` is reader-only"
    );
    let valid_secs = request.valid_for.as_secs();
    ensure!(
        (1..=MAX_INDEX_VALIDITY_SECS).contains(&valid_secs),
        "index validity must be between 1 second and {MAX_INDEX_VALIDITY_SECS} seconds"
    );
    let reader_url = settings::normalize_remote_url(request.reader_url)?;
    // Sign both coordinates: the storage URL the publisher writes and the URL
    // readers are told to fetch. A reader at any other prefix rejects the
    // index even when the same signer publishes both prefixes.
    let mut endpoints = vec![url.clone()];
    if !super::same_endpoint(&url, &reader_url) {
        endpoints.push(reader_url);
    }

    let out_dir = match request.out_dir {
        Some(path) => path.to_path_buf(),
        None => crate::paths::state_dir()?
            .join("remote-publish")
            .join(staging_id(&url)),
    };
    ensure!(
        !out_dir.starts_with(request.store_root) && !request.store_root.starts_with(&out_dir),
        "publisher staging {} must be outside the store {}",
        out_dir.display(),
        request.store_root.display()
    );
    crate::util::create_private_dir_all(&out_dir)?;
    let out_real = fs::canonicalize(&out_dir).unwrap_or_else(|_| out_dir.clone());
    let store_real =
        fs::canonicalize(request.store_root).unwrap_or_else(|_| request.store_root.to_path_buf());
    ensure!(
        !out_real.starts_with(&store_real) && !store_real.starts_with(&out_real),
        "publisher staging {} resolves inside the store {}",
        out_dir.display(),
        request.store_root.display()
    );
    reject_seed_inside_staging(request.publisher_key_file, &out_real)?;

    let _publish_lock = crate::util::FileLock::acquire(&out_dir.join(".publish.lock"))?;
    let current = match request.current {
        Some(remote) => {
            remote.pointer.validate_shape()?;
            Some(remote.pointer.clone())
        }
        None if request.allow_staged_pointer => read_current_pointer(&out_dir)?,
        None => None,
    };
    let current_key_id = current.as_ref().map(|pointer| pointer.key_id.as_str());
    let state_dir = publisher_state_dir(request.publisher_state)?;
    crate::util::create_private_dir_all(&state_dir)?;
    let state_real = fs::canonicalize(&state_dir).unwrap_or_else(|_| state_dir.clone());
    ensure!(
        !state_real.starts_with(&store_real),
        "publisher identity directory {} must be outside the store {}",
        state_dir.display(),
        request.store_root.display()
    );
    ensure!(
        state_real != out_real,
        "publisher identity directory and staging directory must be different"
    );
    let previous = PublisherState::load(&state_dir, &url)?;
    if !request.reset_sequence
        && let Some(previous) = &previous
    {
        if let Some(current) = &current {
            ensure!(
                current.sequence >= previous.sequence,
                "remote index sequence {} is older than the publisher state sequence {}; \
                 refusing a rollback (use --reset-sequence only after investigating)",
                current.sequence,
                previous.sequence
            );
            ensure!(
                current.sequence != previous.sequence
                    || current.body_sha256 == previous.body_sha256,
                "remote index reuses sequence {} with different bytes; refusing equivocation",
                current.sequence
            );
        } else {
            anyhow::bail!(
                "the remote index is missing but publisher state records sequence {}; \
                 refusing to restart at 1 (use --reset-sequence only after investigating)",
                previous.sequence
            );
        }
    }
    let (identity, key_source) = match external_key_source(request.publisher_key_file)? {
        Some(external) => {
            ensure!(
                !request.rotate_key,
                "`--rotate-key` rotates the managed publisher identity; with an external seed, \
                 publish with the new key and pass --previous-fingerprint and --expect-fingerprint"
            );
            let identity = identity_from_key(external.key, false);
            validate_expectations(&identity, request)?;
            match &current {
                Some(pointer) => match pointer.verify_signature(&identity.public_key) {
                    Ok(()) => ensure!(
                        request.previous_fingerprint.is_none(),
                        "the current remote index is already signed by the configured publisher \
                         key; remove --previous-fingerprint"
                    ),
                    Err(_) => verify_external_rotation(pointer, request, &identity)?,
                },
                None => ensure!(
                    request.previous_fingerprint.is_none(),
                    "there is no current index to rotate from; remove --previous-fingerprint"
                ),
            }
            (identity, external.source)
        }
        None => {
            ensure!(
                request.previous_fingerprint.is_none(),
                "--previous-fingerprint rotates an external publisher key; provide the new key \
                 with --publisher-key-file, EPICENTER_PUBLISHER_KEY_FILE, or EPICENTER_PUBLISHER_KEY"
            );
            if request.rotate_key {
                ensure!(
                    request.expect_key_id.is_none() && request.expect_fingerprint.is_none(),
                    "`--rotate-key` cannot be combined with --expect-key-id or \
                     --expect-fingerprint; pin the new key after rotation"
                );
            }
            let expected = request
                .expect_key_id
                .map(|raw| KeyAnchor::parse(raw, "--expect-key-id"))
                .transpose()?;
            let allow_create = !request.rotate_key
                && current.is_none()
                && previous.is_none()
                && expected.is_none()
                && request.expect_fingerprint.is_none()
                && !ci_environment()
                && interactive();
            let identity = resolve_identity_with(
                &state_dir,
                &url,
                current_key_id,
                expected.as_ref().and_then(KeyAnchor::key_id).as_deref(),
                request.rotate_key,
                request.current.is_some(),
                allow_create,
            )?;
            validate_expectations(&identity, request)?;
            (identity, "managed")
        }
    };
    let rotation = identity.rotation.clone();
    if key_source == "managed"
        && let Some(pointer) = &current
        && !request.rotate_key
    {
        pointer
            .verify_signature(&identity.public_key)
            .context("the existing staging index does not match the publisher identity")?;
    }
    // A missing pointer must not restart at 1 when the local checkpoint is
    // already ahead: the upload would commit and only then be rejected.
    let sequence = choose_sequence(
        request.sequence,
        current.as_ref(),
        previous
            .as_ref()
            .map_or(1, |state| state.sequence.saturating_add(1)),
    )?;

    let lock = match request.lockfile {
        Some(path) => LockIndex::parse(path)
            .with_context(|| format!("reading Cargo.lock {}", path.display()))?,
        None => LockIndex::load(request.cwd, None).context(
            "publishing requires a Cargo.lock; run from the workspace or pass --lockfile",
        )?,
    };
    let generation = match request.generation {
        Some(generation) => generation.to_string(),
        None => vault::parity_key_of(request.selector)?,
    };
    let selection = select_units(
        vault::stored_units(request.store_root)?,
        &generation,
        request.profile,
        request.tier,
        &lock,
    )?;
    ensure!(
        !selection.units.is_empty(),
        "no publishable units in generation {generation}; run `epicenter exec --harvest` first, \
         check the Cargo.lock, or try --tier full"
    );

    let unit_count = selection.units.len();
    let files = selection
        .units
        .iter()
        .map(|unit| unit.remote.files.len())
        .sum();
    let bytes = selection
        .units
        .iter()
        .flat_map(|unit| &unit.remote.files)
        .map(|file| file.size)
        .sum();
    stage_blobs(&out_dir, &selection.units)?;

    let units: Vec<RemoteUnit> = selection
        .units
        .into_iter()
        .map(|unit| unit.remote)
        .collect();
    let compatibility =
        super::Compatibility::from_local(&LocalEnvironment::gather_for(request.selector)?, &units)?;
    let now = now_secs();
    let body = IndexBody {
        schema: SCHEMA_VERSION,
        key_id: identity.key_id.clone(),
        sequence,
        created: now,
        expires: now.saturating_add(valid_secs),
        tier: request.tier,
        endpoints,
        publisher: PublisherMetadata {
            tool: format!("epicenter-cli {}", env!("CARGO_PKG_VERSION")),
            source_commit: request.source_commit.to_string(),
            built_at: now,
            ci_job: request.ci_job.to_string(),
            notes: request.notes.to_string(),
        },
        compatibility,
        units,
    };
    let index = make_index(body, &identity.key, now)?;

    write_index_tree(&out_dir, &index)?;
    // Read our own output through the reader path before declaring success.
    super::read_index_tree(&out_dir, &identity.public_key, request.tier, &url, now)?;
    let uploads = upload_plan(&out_dir, &index)?;

    let blobs = uploads
        .iter()
        .filter(|upload| upload.key.starts_with("blobs/"))
        .count();
    let fingerprint = super::publisher_fingerprint(&identity.public_key)?;

    Ok(PublishOutcome {
        url,
        tier: request.tier,
        generation,
        units: unit_count,
        files,
        bytes,
        blobs,
        skipped_workspace: selection.skipped_workspace,
        skipped_tier: selection.skipped_tier,
        public_key: identity.public_key,
        fingerprint,
        key_source,
        external_key: key_source != "managed",
        identity_created: identity.created,
        rotation,
        publisher_state: state_dir,
        out_dir,
        index,
        uploads,
    })
}

fn bucket_name(url: &str) -> Result<&str> {
    let (_, rest) = url.split_once("://").context("remote URL has no scheme")?;
    let bucket = rest.split('/').next().unwrap_or(rest);
    ensure!(!bucket.is_empty(), "remote URL has no bucket");
    Ok(bucket)
}

fn bucket_id(bucket: &str) -> String {
    sha256_hex(bucket.as_bytes())[..16].to_string()
}

fn staging_id(url: &str) -> String {
    sha256_hex(url.as_bytes())[..16].to_string()
}

fn publisher_state_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Some(path) = env_os("EPICENTER_PUBLISHER_STATE")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    Ok(crate::paths::state_dir()?.join("publisher"))
}

struct ExternalKey {
    key: SigningKey,
    source: &'static str,
}

/// The publisher seed precedence above managed state: explicit file, then
/// `EPICENTER_PUBLISHER_KEY_FILE`, then `EPICENTER_PUBLISHER_KEY`. An external
/// source is authoritative and never reads or writes the managed key file.
fn external_key_source(explicit: Option<&Path>) -> Result<Option<ExternalKey>> {
    if let Some(path) = explicit {
        return Ok(Some(ExternalKey {
            key: seed_from_file(path, "--publisher-key-file")?,
            source: "file",
        }));
    }
    if let Some(path) = env_os(ENV_KEY_FILE).filter(|value| !value.is_empty()) {
        let path = PathBuf::from(path);
        return Ok(Some(ExternalKey {
            key: seed_from_file(&path, ENV_KEY_FILE)?,
            source: "environment-file",
        }));
    }
    if let Some(value) = env_os(ENV_KEY).filter(|value| !value.is_empty()) {
        return Ok(Some(ExternalKey {
            key: parse_seed(&value.to_string_lossy(), ENV_KEY)?,
            source: "environment",
        }));
    }
    Ok(None)
}

/// Staging replaces `publisher.json`; a seed file living there would be
/// overwritten by the public report, so refuse it before writing anything.
fn reject_seed_inside_staging(explicit: Option<&Path>, out_real: &Path) -> Result<()> {
    let seed = explicit.map(PathBuf::from).or_else(|| {
        env_os(ENV_KEY_FILE)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let Some(seed) = seed else {
        return Ok(());
    };
    let resolved = fs::canonicalize(&seed).unwrap_or_else(|_| seed.clone());
    ensure!(
        !resolved.starts_with(out_real),
        "the publisher seed file {} is inside the staging directory {}; move it outside \
         before publishing",
        seed.display(),
        out_real.display()
    );
    Ok(())
}

fn seed_from_file(path: &Path, source: &str) -> Result<SigningKey> {
    let text =
        crate::util::read_private_text(path, MAX_PUBLISHER_KEY_BYTES).with_context(|| {
            format!(
                "reading the publisher seed from {source} ({})",
                path.display()
            )
        })?;
    parse_seed(&text, source)
}

/// A seed is exactly 64 hex (32 bytes). Errors name the source, never the value.
fn parse_seed(text: &str, source: &str) -> Result<SigningKey> {
    let seed = text.trim();
    ensure!(
        seed.len() == 64 && seed.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{source} must be exactly 64 hex characters (a 32-byte seed); \
         generate one with `openssl rand -hex 32`"
    );
    let bytes = crate::vault::hex_decode(seed, source)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{source} must be a 32-byte seed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// `CI` or `GITHUB_ACTIONS`, matching the CI preset's truthiness.
fn ci_environment() -> bool {
    ["CI", "GITHUB_ACTIONS"].iter().any(|name| {
        env_os(name).is_some_and(|value| {
            let value = value.to_string_lossy().to_ascii_lowercase();
            !matches!(value.as_str(), "" | "0" | "false" | "no")
        })
    })
}

fn interactive() -> bool {
    std::io::stdin().is_terminal()
}

/// A pin accepted from `--expect-key-id` or a rotation flag: either a full
/// 64-hex public key or a 128-bit fingerprint (`ed25519:` + 32 hex). The
/// 16-hex display id is rejected as too short to be a trust anchor.
struct KeyAnchor {
    fingerprint: String,
    public_key: Option<String>,
}

impl KeyAnchor {
    fn parse(raw: &str, source: &str) -> Result<Self> {
        let text = raw.trim();
        let hex = text.strip_prefix("ed25519:").unwrap_or(text);
        if hex.len() == 64 {
            let public_key = settings::normalize_remote_publisher_key(hex)
                .with_context(|| format!("parsing {source} as a publisher public key"))?;
            return Ok(Self {
                fingerprint: super::publisher_fingerprint(&public_key)?,
                public_key: Some(public_key),
            });
        }
        let fingerprint = super::normalize_publisher_fingerprint(text)
            .with_context(|| format!("parsing {source}"))?;
        Ok(Self {
            fingerprint,
            public_key: None,
        })
    }

    fn key_id(&self) -> Option<String> {
        self.public_key
            .as_deref()
            .and_then(|key| settings::remote_key_id(key).ok())
    }

    fn validate(&self, public_key: &str, what: &str) -> Result<()> {
        let fingerprint = super::publisher_fingerprint(public_key)?;
        ensure!(
            fingerprint == self.fingerprint,
            "{what} has fingerprint {fingerprint}, but the configured pin is {}",
            self.fingerprint
        );
        if let Some(expected) = &self.public_key {
            let actual = settings::normalize_remote_publisher_key(public_key)?;
            ensure!(
                &actual == expected,
                "{what} is not the configured public key"
            );
        }
        Ok(())
    }
}

fn validate_expectations(identity: &PublisherIdentity, request: &PublishRequest<'_>) -> Result<()> {
    if let Some(raw) = request.expect_key_id {
        KeyAnchor::parse(raw, "--expect-key-id")?
            .validate(&identity.public_key, "the publisher key")?;
    }
    if let Some(raw) = request.expect_fingerprint {
        KeyAnchor::parse(raw, "--expect-fingerprint")?
            .validate(&identity.public_key, "the derived publisher key")?;
    }
    Ok(())
}

/// A key change with an external seed is verified from the key embedded in
/// the current pointer; the old private key is never read. `--previous-*` and
/// `--expect-*` must both name the intended old and new publishers.
fn verify_external_rotation(
    pointer: &IndexPointer,
    request: &PublishRequest<'_>,
    identity: &PublisherIdentity,
) -> Result<()> {
    let previous = request.previous_fingerprint.context(
        "the remote index is signed by a different publisher key; to rotate an external key, \
         pass --previous-fingerprint and --expect-fingerprint",
    )?;
    let previous = KeyAnchor::parse(previous, "--previous-fingerprint")?;
    if pointer.public_key.is_empty() {
        // Legacy pointers carry no embedded key: an explicit full public key
        // is the only way to verify without the old private key.
        let old = previous.public_key.as_deref().context(
            "the remote index does not carry its publisher public key; pass the previous public \
             key as --previous-fingerprint",
        )?;
        pointer
            .verify_signature(old)
            .context("the existing remote index does not verify with the previous publisher key")?;
        previous.validate(old, "the previous publisher key")?;
    } else {
        pointer
            .verify_self_signature()
            .context("the existing remote index failed its embedded-key self-check")?;
        previous.validate(&pointer.public_key, "the previous publisher key")?;
    }

    let expected = request
        .expect_fingerprint
        .or(request.expect_key_id)
        .context(
            "rotating an external publisher key requires --expect-fingerprint for the new key",
        )?;
    KeyAnchor::parse(expected, "--expect-fingerprint")?
        .validate(&identity.public_key, "the derived publisher key")?;
    ensure!(
        identity.key_id != pointer.key_id,
        "the remote index is already signed by the configured publisher key; no rotation is needed"
    );
    Ok(())
}

/// Active identity path, scoped to the full endpoint. One bucket can host
/// several prefixes that publish independently; a bucket-wide key would let a
/// rotation for one prefix replace the identity another pointer still names.
fn key_path(state_dir: &Path, url: &str) -> PathBuf {
    state_dir.join(format!("publisher-{}.key", staging_id(url)))
}

/// Pre-endpoint-scoping key file. Read-only migration source so existing
/// deployments keep signing with the key their committed pointers name.
fn legacy_key_path(state_dir: &Path, url: &str) -> Result<PathBuf> {
    Ok(state_dir.join(format!("publisher-{}.key", bucket_id(bucket_name(url)?))))
}

/// Public metadata for an externally configured publisher key. The CLI uses
/// this to verify a fetched pointer before staging without a reader pin; it
/// never exposes the seed.
pub struct PublisherKeyInfo {
    pub public_key: String,
    pub fingerprint: String,
    pub key_source: &'static str,
}

/// Resolve a publisher key to its public half without ever exposing the seed.
/// Used by `store key show` and by the CLI before staging.
fn key_info(public_key: String, key_source: &'static str) -> Result<PublisherKeyInfo> {
    Ok(PublisherKeyInfo {
        fingerprint: super::publisher_fingerprint(&public_key)?,
        public_key,
        key_source,
    })
}

/// Resolve the external seed (if any) and return only its public half.
pub fn external_publisher_key(explicit_file: Option<&Path>) -> Result<Option<PublisherKeyInfo>> {
    let Some(external) = external_key_source(explicit_file)? else {
        return Ok(None);
    };
    let identity = identity_from_key(external.key, false);
    Ok(Some(key_info(identity.public_key, external.source)?))
}

/// Resolve explicit seed file, environment, or the managed identity for `url`
/// and return only the derived public key and fingerprint. Read-only: it never
/// creates an identity or writes the managed key. `url` is required only for
/// the managed source; external sources resolve without it.
pub fn publisher_key_info(
    explicit_file: Option<&Path>,
    url: Option<&str>,
    explicit_state: Option<&Path>,
) -> Result<Option<PublisherKeyInfo>> {
    if let Some(external) = external_key_source(explicit_file)? {
        let identity = identity_from_key(external.key, false);
        return Ok(Some(key_info(identity.public_key, external.source)?));
    }
    let Some(url) = url else {
        return Ok(None);
    };
    let url = settings::normalize_remote_url(url)?;
    let state_dir = publisher_state_dir(explicit_state)?;
    let mut candidates = vec![key_path(&state_dir, &url)];
    if let Ok(legacy) = legacy_key_path(&state_dir, &url) {
        candidates.push(legacy);
    }
    for path in candidates {
        match read_key(&path) {
            Ok(key) => {
                let identity = identity_from_key(key, false);
                return Ok(Some(key_info(identity.public_key, "managed")?));
            }
            Err(err) if crate::util::is_not_found(&err) => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading publisher identity {}", path.display()));
            }
        }
    }
    Ok(None)
}

/// Public key for `key_id` from trusted local publisher state: the active
/// identity, or a staged rotation candidate that signed a committed pointer.
/// The publisher uses this to verify a fetched pointer when no pin is set.
pub fn publisher_public_key(
    url: &str,
    explicit_state: Option<&Path>,
    key_id: &str,
) -> Result<Option<String>> {
    let url = settings::normalize_remote_url(url)?;
    let state_dir = publisher_state_dir(explicit_state)?;
    let active = key_path(&state_dir, &url);
    let mut candidates = vec![active.clone(), rotation_path(&active, key_id)];
    if let Ok(legacy) = legacy_key_path(&state_dir, &url) {
        candidates.push(legacy.clone());
        candidates.push(rotation_path(&legacy, key_id));
    }
    for (index, path) in candidates.into_iter().enumerate() {
        match read_key(&path) {
            Ok(key) => {
                let identity = identity_from_key(key, false);
                if identity.key_id == key_id {
                    return Ok(Some(identity.public_key));
                }
            }
            Err(err) if crate::util::is_not_found(&err) => {}
            Err(err) if index == 0 => {
                return Err(err)
                    .with_context(|| format!("reading publisher identity {}", path.display()));
            }
            // A damaged staged candidate is inert; the active key or another
            // candidate may still match.
            Err(_) => {}
        }
    }
    // CI keeps the seed in the environment instead of managed state. Derive
    // the same public key so an unpinned publisher can authenticate a pointer.
    if let Some(external) = external_key_source(None)? {
        let identity = identity_from_key(external.key, false);
        if identity.key_id == key_id {
            return Ok(Some(identity.public_key));
        }
    }
    Ok(None)
}

/// Public key for a staged rotation candidate that signed a committed
/// pointer. Unlike [`publisher_public_key`], this never returns the active
/// identity: an ordinary publish may only recover a rotation from a candidate,
/// not silently switch to a different active key.
pub fn staged_rotation_public_key(
    url: &str,
    explicit_state: Option<&Path>,
    key_id: &str,
) -> Result<Option<String>> {
    let url = settings::normalize_remote_url(url)?;
    let state_dir = publisher_state_dir(explicit_state)?;
    let active = key_path(&state_dir, &url);
    let mut candidates = vec![rotation_path(&active, key_id)];
    if let Ok(legacy) = legacy_key_path(&state_dir, &url) {
        candidates.push(rotation_path(&legacy, key_id));
    }
    for path in candidates {
        match read_key(&path) {
            Ok(key) => {
                let identity = identity_from_key(key, false);
                if identity.key_id == key_id {
                    return Ok(Some(identity.public_key));
                }
            }
            Err(err) if crate::util::is_not_found(&err) => {}
            // A damaged candidate is inert; another candidate may still match.
            Err(_) => {}
        }
    }
    Ok(None)
}

/// Staged candidate file for one rotation. The key ID is part of the name, so
/// a concurrent rotation writes its own candidate instead of overwriting this
/// one; `ed25519:<hex>` folds to a portable file-name suffix. A candidate left
/// behind by a failed publish is inert: promotion only ever reads the path for
/// its own key ID.
fn rotation_path(path: &Path, key_id: &str) -> PathBuf {
    let suffix: String = key_id
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect();
    let mut staged = path.as_os_str().to_os_string();
    staged.push(format!(".next-{suffix}"));
    PathBuf::from(staged)
}

#[cfg(test)]
fn resolve_identity(
    state_dir: &Path,
    url: &str,
    current_key_id: Option<&str>,
    expected_key_id: Option<&str>,
    rotate: bool,
) -> Result<PublisherIdentity> {
    resolve_identity_confirmed(
        state_dir,
        url,
        current_key_id,
        expected_key_id,
        rotate,
        false,
    )
}

/// `confirmed_pointer` is true only for a pointer fetched from the remote
/// endpoint (and already authenticated there). A locally staged pointer may
/// select the next sequence but must never promote a candidate: no upload
/// confirmed it.
#[cfg(test)]
fn resolve_identity_confirmed(
    state_dir: &Path,
    url: &str,
    current_key_id: Option<&str>,
    expected_key_id: Option<&str>,
    rotate: bool,
    confirmed_pointer: bool,
) -> Result<PublisherIdentity> {
    resolve_identity_with(
        state_dir,
        url,
        current_key_id,
        expected_key_id,
        rotate,
        confirmed_pointer,
        true,
    )
}

/// `allow_create` is false unless this is a genuinely first, interactive
/// publish. CI and non-interactive runs must supply an existing or external
/// identity instead of minting a throwaway one.
fn resolve_identity_with(
    state_dir: &Path,
    url: &str,
    current_key_id: Option<&str>,
    expected_key_id: Option<&str>,
    rotate: bool,
    confirmed_pointer: bool,
    allow_create: bool,
) -> Result<PublisherIdentity> {
    crate::util::create_private_dir_all(state_dir)?;
    let path = key_path(state_dir, url);
    // Existing deployments kept one key per bucket. Adopt it under the
    // endpoint-scoped name so the key its committed pointers name survives.
    if matches!(read_key(&path), Err(ref err) if crate::util::is_not_found(err))
        && let Ok(legacy) = legacy_key_path(state_dir, url)
        && let Ok(key) = read_key(&legacy)
    {
        write_key(&path, &key, false)?;
    }
    // A committed pointer may name a candidate staged under the legacy bucket
    // name. Copy that candidate into endpoint scope without promoting it, and
    // leave the legacy source for other prefixes.
    if let Some(current) = current_key_id
        && let Ok(legacy) = legacy_key_path(state_dir, url)
        && let Ok(key) = read_key(&rotation_path(&legacy, current))
    {
        write_key(&rotation_path(&path, current), &key, false)?;
    }

    if rotate {
        ensure!(
            expected_key_id.is_none(),
            "`--rotate-key` and `--expect-key-id` are mutually exclusive; rotate first, then \
             update the pin"
        );
        let mut identity = new_identity()?;
        let staged = rotation_path(&path, &identity.key_id);
        write_key(&staged, &identity.key, true)?;
        let key_id = identity.key_id.clone();
        identity.rotation = Some(PendingRotation {
            staged,
            active: path,
            key_id,
        });
        return Ok(identity);
    }

    match read_key(&path) {
        Ok(key) => {
            let identity = identity_from_key(key, false);
            // A rotation can commit the remote pointer before the candidate is
            // promoted locally. The candidate is the only copy of the key that
            // signed that pointer, so an ordinary publish heals the split
            // state instead of demanding another rotation and reader re-pin.
            if confirmed_pointer
                && let Some(current) = current_key_id
                && identity.key_id != current
                && expected_key_id.is_none_or(|expected| expected == current)
                && let Some(recovered) = recover_interrupted_rotation(&path, current)?
            {
                validate_identity_pin(&recovered, &path, current_key_id, expected_key_id)?;
                return Ok(recovered);
            }
            validate_identity_pin(&identity, &path, current_key_id, expected_key_id)?;
            Ok(identity)
        }
        Err(err) if crate::util::is_not_found(&err) => {
            // The active key may be gone entirely while a committed pointer
            // names a staged candidate (first rotation interrupted, or the
            // state directory was restored without the active key).
            if confirmed_pointer
                && let Some(current) = current_key_id
                && expected_key_id.is_none_or(|expected| expected == current)
                && let Some(recovered) = recover_interrupted_rotation(&path, current)?
            {
                validate_identity_pin(&recovered, &path, current_key_id, expected_key_id)?;
                return Ok(recovered);
            }
            ensure!(
                current_key_id.is_none() && expected_key_id.is_none(),
                "publisher identity {} is missing, but {}; mount the publisher state directory \
                 on persistent private storage, set EPICENTER_PUBLISHER_STATE, or pass \
                 --rotate-key and re-pin readers",
                path.display(),
                current_key_id
                    .map(|key| format!("the existing index is signed by {key}"))
                    .or_else(|| expected_key_id.map(|key| format!("readers pin {key}")))
                    .unwrap_or_else(|| "a publisher identity is required".to_string())
            );
            ensure!(
                allow_create,
                "no publisher key is configured and automatic identity creation is disabled for \
                 CI and non-interactive runs; set {ENV_KEY} to a 64-hex seed, set {ENV_KEY_FILE}, \
                 or pass --publisher-key-file"
            );
            let identity = new_identity()?;
            let created = write_key(&path, &identity.key, false)?;
            // If another publisher won the create race, its key is the
            // identity that the index must use.
            let key = read_key(&path)?;
            let identity = identity_from_key(key, created);
            validate_identity_pin(&identity, &path, current_key_id, expected_key_id)?;
            Ok(identity)
        }
        Err(err) => {
            Err(err).with_context(|| format!("reading publisher identity {}", path.display()))
        }
    }
}

fn validate_identity_pin(
    identity: &PublisherIdentity,
    path: &Path,
    current_key_id: Option<&str>,
    expected_key_id: Option<&str>,
) -> Result<()> {
    if let Some(expected) = expected_key_id {
        ensure!(
            identity.key_id == expected,
            "publisher key {} is {}, but the configured pin is {expected}; refusing to sign \
             with an unexpected identity",
            path.display(),
            identity.key_id
        );
    }
    if let Some(current) = current_key_id {
        ensure!(
            identity.key_id == current,
            "publisher key {} is {}, but the existing index is signed by {current}; restore the \
             publisher state directory or pass --rotate-key and re-pin readers",
            path.display(),
            identity.key_id
        );
    }
    Ok(())
}

fn identity_from_key(key: SigningKey, created: bool) -> PublisherIdentity {
    let public_key = crate::vault::hex_encode(&key.verifying_key().to_bytes());
    let key_id = settings::remote_key_id(&public_key).expect("valid Ed25519 public key");
    PublisherIdentity {
        key,
        public_key,
        key_id,
        created,
        rotation: None,
    }
}

fn new_identity() -> Result<PublisherIdentity> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|err| anyhow::anyhow!("generating the publisher key: {err}"))?;
    let key = SigningKey::from_bytes(&seed);
    let public_key = crate::vault::hex_encode(&key.verifying_key().to_bytes());
    let key_id = settings::remote_key_id(&public_key)?;
    Ok(PublisherIdentity {
        key,
        public_key,
        key_id,
        created: true,
        rotation: None,
    })
}

fn read_key(path: &Path) -> Result<SigningKey> {
    let text = crate::util::read_private_text(path, MAX_PUBLISHER_KEY_BYTES)?;
    parse_key(&text)
}

fn parse_key(text: &str) -> Result<SigningKey> {
    let bytes = crate::vault::hex_decode(text.trim(), "publisher private key")?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("publisher private key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn write_key(path: &Path, key: &SigningKey, replace: bool) -> Result<bool> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    crate::util::create_private_dir_all(parent)?;
    let text = format!("{}\n", crate::vault::hex_encode(&key.to_bytes()));
    if replace {
        crate::util::write_atomic_private(path, text.as_bytes())?;
        return Ok(true);
    }
    // A fresh identity is only ever a complete, fsynced file: write a private
    // temp in the same directory, then publish it with an atomic no-overwrite
    // link. A concurrent creator that wins the race keeps its key.
    let (tmp, ()) = crate::util::with_temp_file(parent, "publisher-key", ".tmp", 0o600, |file| {
        file.write_all(text.as_bytes())
            .with_context(|| format!("writing publisher identity {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing publisher identity {}", path.display()))?;
        Ok(())
    })?;
    let created = match fs::hard_link(&tmp, path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => {
            Err(err).with_context(|| format!("creating publisher identity {}", path.display()))
        }
    };
    let _ = fs::remove_file(&tmp);
    created
}

/// Heal an interrupted `--rotate-key`: the remote pointer names `key_id`, so
/// the staged candidate with that id becomes the identity for this publish.
/// The candidate is *not* promoted here; the caller authenticates the pointer
/// with this key first, and `record_publish_state` promotes it after upload.
/// Returns `None` when there is no candidate (the key is genuinely lost).
fn recover_interrupted_rotation(active: &Path, key_id: &str) -> Result<Option<PublisherIdentity>> {
    let staged = rotation_path(active, key_id);
    let text = match crate::util::read_private_text(&staged, MAX_PUBLISHER_KEY_BYTES) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("inspecting staged publisher identity {}", staged.display())
            });
        }
    };
    let mut identity = identity_from_key(parse_key(&text)?, false);
    ensure!(
        identity.key_id == key_id,
        "staged publisher identity {} is {}, but the remote index is signed by {key_id}",
        staged.display(),
        identity.key_id
    );
    identity.rotation = Some(PendingRotation {
        staged,
        active: active.to_path_buf(),
        key_id: key_id.to_string(),
    });
    Ok(Some(identity))
}

/// Promote a staged `--rotate-key` candidate after the remote pointer carries
/// it. The candidate bytes are read once: the identity checked here is exactly
/// the bytes written to the active path, so nothing can swap the file between
/// the check and the promotion. The write itself is atomic.
fn promote_rotation(rotation: &PendingRotation) -> Result<()> {
    match fs::symlink_metadata(&rotation.staged) {
        Ok(meta) if meta.is_file() => {
            // Never install a candidate other than the one this pointer was
            // signed with; a replaced staged file must not hijack the identity.
            let text = crate::util::read_private_text(&rotation.staged, MAX_PUBLISHER_KEY_BYTES)?;
            let staged = identity_from_key(parse_key(&text)?, false);
            ensure!(
                staged.key_id == rotation.key_id,
                "staged publisher identity {} is {}, but the confirmed rotation signed with {}",
                rotation.staged.display(),
                staged.key_id,
                rotation.key_id
            );
            crate::util::write_atomic_private(&rotation.active, text.as_bytes()).with_context(
                || {
                    format!(
                        "promoting staged publisher identity {}",
                        rotation.staged.display()
                    )
                },
            )?;
            // The promotion succeeded; the candidate is no longer needed.
            let _ = fs::remove_file(&rotation.staged);
        }
        Ok(_) => anyhow::bail!(
            "staged publisher identity {} is not a regular file",
            rotation.staged.display()
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "inspecting staged publisher identity {}",
                    rotation.staged.display()
                )
            });
        }
    }
    let active = identity_from_key(read_key(&rotation.active)?, false);
    ensure!(
        active.key_id == rotation.key_id,
        "active publisher identity {} is {}, but the confirmed rotation signed with {}",
        rotation.active.display(),
        active.key_id,
        rotation.key_id
    );
    Ok(())
}

fn read_current_pointer(out_dir: &Path) -> Result<Option<IndexPointer>> {
    let path = out_dir.join(super::INDEX_FILE);
    if crate::util::probe_file(&path, "staged index")?.is_none() {
        return Ok(None);
    }
    let bytes = read_capped(&path, super::MAX_INDEX_POINTER_BYTES, "index pointer")?;
    let pointer: IndexPointer =
        serde_json::from_slice(&bytes).context("parsing the staged index pointer")?;
    pointer.validate_shape()?;
    Ok(Some(pointer))
}

/// Publisher-side rollback protection. This is not a reader trust anchor; it
/// prevents a lost/deleted remote pointer from silently restarting at 1.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublisherState {
    schema: u32,
    endpoint: String,
    key_id: String,
    sequence: u64,
    pointer_etag: Option<String>,
    body_sha256: String,
    updated: u64,
}

impl PublisherState {
    fn path(state_dir: &Path, url: &str) -> Result<PathBuf> {
        let id = sha256_hex(url.as_bytes());
        Ok(state_dir.join(format!("publish-{}.json", &id[..16])))
    }

    fn load(state_dir: &Path, url: &str) -> Result<Option<Self>> {
        let path = Self::path(state_dir, url)?;
        if crate::util::probe_file(&path, "publisher state")?.is_none() {
            return Ok(None);
        }
        let bytes = read_capped(&path, 8 * 1024, "publisher state")?;
        let state: Self = serde_json::from_slice(&bytes)
            .context("parsing the publisher state; remove it only after investigating")?;
        ensure!(
            state.schema == 1,
            "publisher state schema {} is not supported",
            state.schema
        );
        ensure!(
            state.endpoint == url,
            "publisher state belongs to a different endpoint"
        );
        ensure!(state.sequence > 0, "publisher state has no sequence");
        Ok(Some(state))
    }

    #[cfg(test)]
    fn record(
        state_dir: &Path,
        url: &str,
        pointer: &IndexPointer,
        pointer_etag: Option<String>,
    ) -> Result<()> {
        let state = Self {
            schema: 1,
            endpoint: url.to_string(),
            key_id: pointer.key_id.clone(),
            sequence: pointer.sequence,
            pointer_etag,
            body_sha256: pointer.body_sha256.clone(),
            updated: now_secs(),
        };
        Self::record_with(state_dir, url, state, |_| Ok(()))
    }

    /// Serialize checkpoint validation, the caller's promotion, and the state
    /// write under one endpoint lock. A rejected checkpoint returns before the
    /// promotion, so a split rotation keeps its staged candidate.
    fn record_with(
        state_dir: &Path,
        url: &str,
        state: Self,
        apply: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        let path = Self::path(state_dir, url)?;
        // A publisher that staged sequence 8 and paused must never lower the
        // checkpoint another writer advanced to 9, or the remote rollback guard
        // regresses.
        let _lock = crate::util::FileLock::acquire(&path.with_extension("json.lock"))?;
        if let Some(existing) = Self::load(state_dir, url)? {
            ensure!(
                state.sequence >= existing.sequence,
                "publisher state is already at sequence {}; refusing to record older sequence {} — the remote index may have rolled back",
                existing.sequence,
                state.sequence
            );
            ensure!(
                state.sequence != existing.sequence || state.body_sha256 == existing.body_sha256,
                "publisher state already records sequence {} with a different body; refusing equivocation",
                existing.sequence
            );
        }
        apply(&state)?;
        let bytes = serde_json::to_vec_pretty(&state)?;
        crate::util::write_atomic_private(&path, &bytes)
    }
}

/// Record a successful upload after the pointer was replaced. A staged
/// `--rotate-key` candidate is promoted first, because the confirmed pointer
/// is what makes it the active identity.
pub fn record_publish_state(outcome: &PublishOutcome, pointer_etag: Option<String>) -> Result<()> {
    let state = PublisherState {
        schema: 1,
        endpoint: outcome.url.clone(),
        key_id: outcome.index.pointer().key_id.clone(),
        sequence: outcome.index.pointer().sequence,
        pointer_etag,
        body_sha256: outcome.index.pointer().body_sha256.clone(),
        updated: now_secs(),
    };
    // The endpoint lock covers validation, promotion, and the checkpoint write:
    // a rejected sequence must not have promoted (or consumed) the candidate.
    PublisherState::record_with(
        &outcome.publisher_state,
        &outcome.url,
        state,
        |_| match &outcome.rotation {
            Some(rotation) => promote_rotation(rotation),
            None => Ok(()),
        },
    )
}

fn choose_sequence(
    explicit: Option<u64>,
    current: Option<&IndexPointer>,
    floor: u64,
) -> Result<u64> {
    let next = current
        .map(|pointer| {
            pointer
                .sequence
                .checked_add(1)
                .context("remote index sequence overflow")
        })
        .transpose()?
        .unwrap_or(floor);
    let sequence = explicit.unwrap_or(next);
    ensure!(sequence > 0, "sequence must start at 1");
    ensure!(
        sequence >= floor,
        "sequence {sequence} must advance past the publisher checkpoint; use at least {floor}"
    );
    if let Some(current) = current {
        ensure!(
            sequence > current.sequence,
            "sequence {sequence} would not advance past the staged sequence {}",
            current.sequence
        );
    }
    Ok(sequence)
}

struct Selection {
    units: Vec<PublishUnit>,
    skipped_workspace: usize,
    skipped_tier: usize,
}

fn select_units(
    stored_units: Vec<StoredUnit>,
    generation: &str,
    profile: Option<&str>,
    tier: RemoteTier,
    lock: &LockIndex,
) -> Result<Selection> {
    let mut units = Vec::new();
    let mut skipped_workspace = 0usize;
    let mut skipped_tier = 0usize;
    let mut profiles = HashSet::new();

    for stored in stored_units {
        if stored.generation != generation {
            continue;
        }
        let store_root = stored.store_root.as_path();
        if let Some(profile) = profile
            && stored.entry.profile != profile
        {
            continue;
        }
        let unit_dir = crate::util::metadata_nofollow(&stored.dir)
            .with_context(|| format!("inspecting stored unit {}", stored.dir.display()))?;
        ensure!(
            unit_dir.is_dir(),
            "stored unit {} is not a real directory",
            stored.dir.display()
        );

        let kind = RemoteUnitKind::from(fingerprint::classify_kind(&stored.entry.memo));
        if kind == RemoteUnitKind::Other
            || (tier == RemoteTier::Libraries && kind != RemoteUnitKind::Lib)
        {
            skipped_tier += 1;
            continue;
        }

        let package = stored
            .entry
            .name
            .rsplit_once('-')
            .map(|(package, _)| package)
            .unwrap_or(stored.entry.name.as_str());
        let source = match lock.resolve(package, stored.entry.version.as_deref())? {
            Some(LockSource::Registry { index, checksum }) => UnitSource {
                kind: SourceKind::Registry,
                id: index,
                checksum: Some(checksum),
            },
            Some(LockSource::Git { id }) => UnitSource {
                kind: SourceKind::Git,
                id,
                checksum: None,
            },
            Some(LockSource::Path) | None => {
                skipped_workspace += 1;
                continue;
            }
        };

        let json_name = format!("{}.json", stored.entry.memo);
        let json_path = stored.dir.join(&json_name);
        let json_rel = Path::new(&stored.generation)
            .join("units")
            .join(&stored.entry.name)
            .join(&json_name);
        crate::util::check_regular_chain(store_root, &json_rel)?;
        let text = crate::util::read_small_text(&json_path, 1024 * 1024)
            .with_context(|| format!("reading stored fingerprint {}", json_path.display()))?;
        let fingerprint = fingerprint::parse_fingerprint(&text)
            .with_context(|| format!("parsing stored fingerprint {}", json_path.display()))?;
        let compat = super::UnitCompatibility::from_fingerprint(&fingerprint);

        let mut files = Vec::new();
        for file in &stored.entry.files {
            let role = FileRole::try_from(file.role.as_str())
                .with_context(|| format!("unit {}", stored.entry.name))?;
            let (source_path, blob) = blob_for_file(store_root, &stored, file)?;
            files.push((
                RemoteFile {
                    path: file.path.clone(),
                    dest: file.dest.clone(),
                    size: file.size,
                    sha256: file.sha256.clone(),
                    role,
                    blob: blob.blob,
                    blob_size: blob.blob_size,
                    compression: blob.compression,
                },
                source_path,
            ));
        }
        files.sort_by(|left, right| left.0.path.cmp(&right.0.path));

        let (files, sources): (Vec<_>, Vec<_>) = files.into_iter().unzip();
        let remote = RemoteUnit {
            name: stored.entry.name.clone(),
            package: package.to_string(),
            version: stored.entry.version.clone(),
            profile: stored.entry.profile.clone(),
            memo: stored.entry.memo.clone(),
            hash: stored.entry.hash.clone(),
            stamp: stored.entry.stamp,
            layout: stored.entry.layout(),
            kind,
            source,
            compat,
            files,
        };
        if tier == RemoteTier::Libraries && remote.is_executable() {
            skipped_tier += 1;
            continue;
        }
        profiles.insert(remote.profile.clone());
        units.push(PublishUnit { remote, sources });
    }

    ensure!(
        profiles.len() <= 1,
        "generation {generation} has multiple profiles ({}); pass --profile to publish one",
        profiles.into_iter().collect::<Vec<_>>().join(", ")
    );
    units.sort_by(|left, right| left.remote.name.cmp(&right.remote.name));
    Ok(Selection {
        units,
        skipped_workspace,
        skipped_tier,
    })
}

fn blob_for_file(
    store_root: &Path,
    stored: &StoredUnit,
    file: &vault::FileEntry,
) -> Result<(PathBuf, BlobRef)> {
    if let Some(object) = &file.object {
        let source = store_root.join(&stored.generation).join(object);
        let object_rel = Path::new(&stored.generation).join(object);
        crate::util::check_regular_chain(store_root, &object_rel)?;
        let (decoded_size, decoded_hash) =
            crate::util::decompress_file_hashed(&source, false, file.size)
                .with_context(|| format!("verifying stored blob {}", source.display()))?;
        ensure!(
            decoded_size == file.size && decoded_hash == file.sha256,
            "stored blob {} does not match its recorded decoded size/hash",
            source.display()
        );
        let blob = crate::util::sha256_file(&source)?;
        let blob_size = crate::util::metadata_nofollow(&source)?.len();
        ensure!(
            blob_size > 0 && blob_size < file.size,
            "stored gzip blob {} is not smaller than its decoded size",
            source.display()
        );
        Ok((
            source,
            BlobRef {
                blob,
                blob_size,
                sha256: file.sha256.clone(),
                size: file.size,
                compression: Compression::Gzip,
            },
        ))
    } else {
        let source = stored.dir.join(&file.path);
        let rel = Path::new(&stored.generation)
            .join("units")
            .join(&stored.entry.name)
            .join(&file.path);
        crate::util::check_regular_chain(store_root, &rel)?;
        crate::util::verify_file_hash(&source, file.size, &file.sha256, "stored file")?;
        Ok((
            source,
            BlobRef {
                blob: file.sha256.clone(),
                blob_size: file.size,
                sha256: file.sha256.clone(),
                size: file.size,
                compression: Compression::Raw,
            },
        ))
    }
}

fn stage_blobs(out_dir: &Path, units: &[PublishUnit]) -> Result<()> {
    let mut seen = HashSet::new();
    for unit in units {
        for (file, source) in unit.remote.files.iter().zip(&unit.sources) {
            if !seen.insert(file.blob.as_str()) {
                continue;
            }
            let destination = super::blob_path(out_dir, &file.blob)?;
            stage_object(source, &destination, file.blob_size, &file.blob)?;
        }
    }
    Ok(())
}

fn stage_object(src: &Path, dst: &Path, size: u64, hash: &str) -> Result<()> {
    if crate::util::probe_file(dst, "staged blob")?.is_some() {
        return verify_object(dst, size, hash);
    }
    if let Some(parent) = dst.parent() {
        crate::util::create_private_dir_all(parent)?;
    }
    match fs::hard_link(src, dst) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => match crate::util::copy_file_verified_unowned(src, dst, size, hash) {
            Ok(_) => {}
            Err(err)
                if crate::util::io_error(&err)
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists) => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("staging blob {} -> {}", src.display(), dst.display())
                });
            }
        },
    }
    verify_object(dst, size, hash)
}

fn verify_object(path: &Path, size: u64, hash: &str) -> Result<()> {
    crate::util::verify_file_hash(path, size, hash, "staged blob")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::UnitLayout;
    use std::fs;
    use std::sync::MutexGuard;

    struct EnvGuard {
        _lock: MutexGuard<'static, ()>,
        previous: Option<std::collections::HashMap<String, std::ffi::OsString>>,
    }

    impl EnvGuard {
        fn new() -> Self {
            let lock = env_lock();
            // Isolate this thread from the shell and from other tests.
            let previous = TEST_ENV.with(|env| env.replace(Some(std::collections::HashMap::new())));
            Self {
                _lock: lock,
                previous,
            }
        }

        fn set(&self, name: &str, value: &str) {
            TEST_ENV.with(|env| {
                if let Some(env) = env.borrow_mut().as_mut() {
                    env.insert(name.to_string(), value.into());
                }
            });
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            TEST_ENV.with(|env| *env.borrow_mut() = self.previous.take());
        }
    }

    fn package_dir(root: &Path, generation: &str, name: &str) -> PathBuf {
        root.join(generation).join("units").join(name)
    }

    fn write_unit(root: &Path, generation: &str, name: &str, memo: &str) -> PathBuf {
        let dir = package_dir(root, generation, name);
        fs::create_dir_all(&dir).unwrap();
        let json = serde_json::json!({
            "rustc": "1",
            "features": "[]",
            "declared_features": "[]",
            "target": "2",
            "profile": "3",
            "path": "4",
            "config": "5",
            "deps": [],
            "rustflags": [],
            "compile_kind": "0"
        });
        fs::write(dir.join(format!("{memo}.json")), json.to_string()).unwrap();
        fs::write(dir.join(memo), b"aabbccddeeff0011").unwrap();
        dir
    }

    fn file_entry(path: &str, role: &str, bytes: &[u8]) -> vault::FileEntry {
        vault::FileEntry {
            path: path.to_string(),
            dest: format!("deps/{path}"),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            role: role.to_string(),
            object: None,
        }
    }

    fn stored_unit(
        root: &Path,
        generation: &str,
        name: &str,
        memo: &str,
        files: Vec<vault::FileEntry>,
    ) -> StoredUnit {
        StoredUnit {
            generation: generation.to_string(),
            entry: vault::UnitEntry {
                origin: None,
                name: name.to_string(),
                profile: "debug".to_string(),
                memo: memo.to_string(),
                hash: "aabbccddeeff0011".to_string(),
                version: Some("1.0.0".to_string()),
                stamp: 1,
                layout: Some(UnitLayout::Classic),
                superseded: Vec::new(),
                files,
            },
            dir: package_dir(root, generation, name),
            store_root: root.to_path_buf(),
        }
    }

    #[test]
    fn select_units_skips_workspace_and_respects_tiers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let generation = "gen";
        let lib_name = "serde-0011223344556677";
        let lib_dir = write_unit(root, generation, lib_name, "lib-serde");
        fs::write(lib_dir.join("libserde.rlib"), b"rlib")?;
        let lib = stored_unit(
            root,
            generation,
            lib_name,
            "lib-serde",
            vec![file_entry("libserde.rlib", "artifact", b"rlib")],
        );

        let build_name = "serde-8899aabbccddeeff";
        let build_dir = write_unit(root, generation, build_name, "build-script-build");
        fs::write(build_dir.join("build-script-build"), b"bin")?;
        let mut build = stored_unit(
            root,
            generation,
            build_name,
            "build-script-build",
            vec![file_entry("build-script-build", "artifact", b"bin")],
        );
        build.entry.version = lib.entry.version.clone();

        let local_name = "local-1111222233334444";
        let local_dir = write_unit(root, generation, local_name, "lib-local");
        fs::write(local_dir.join("liblocal.rlib"), b"local")?;
        let local = stored_unit(
            root,
            generation,
            local_name,
            "lib-local",
            vec![file_entry("liblocal.rlib", "artifact", b"local")],
        );

        let lock_path = root.join("Cargo.lock");
        fs::write(
            &lock_path,
            "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"abababababababababababababababababababababababababababababababab\"\n",
        )?;
        let lock = LockIndex::parse(&lock_path).expect("lock parses");

        let libraries = select_units(
            vec![lib.clone(), build.clone(), local.clone()],
            generation,
            None,
            RemoteTier::Libraries,
            &lock,
        )?;
        assert_eq!(libraries.units.len(), 1);
        assert_eq!(libraries.units[0].remote.name, lib_name);
        assert_eq!(libraries.skipped_tier, 1);
        assert_eq!(libraries.skipped_workspace, 1);

        let full = select_units(
            vec![lib, build, local],
            generation,
            None,
            RemoteTier::Full,
            &lock,
        )?;
        assert_eq!(full.units.len(), 2);
        assert_eq!(full.skipped_workspace, 1);
        assert!(
            full.units
                .iter()
                .any(|unit| unit.remote.kind == RemoteUnitKind::BuildScript)
        );
        Ok(())
    }

    #[test]
    fn identity_is_created_once_and_refuses_silent_rotation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        assert!(first.created);
        let second = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&first.key_id),
            None,
            false,
        )?;
        assert!(!second.created);
        assert_eq!(first.key_id, second.key_id);

        let rotated = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&first.key_id),
            None,
            true,
        )?;
        assert!(rotated.created);
        assert_ne!(rotated.key_id, first.key_id);
        // The rotation is only staged: the previous identity still signs.
        let still_first = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&first.key_id),
            None,
            false,
        )?;
        assert_eq!(still_first.key_id, first.key_id);
        promote_rotation(rotated.rotation.as_ref().expect("staged rotation"))?;
        let third = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&rotated.key_id),
            None,
            false,
        )?;
        assert_eq!(third.key_id, rotated.key_id);

        let other = tempfile::tempdir()?;
        let err = resolve_identity(
            other.path(),
            "s3://bucket/prefix",
            Some(&first.key_id),
            None,
            false,
        )
        .err()
        .expect("a missing identity with an existing pin must fail");
        assert!(format!("{err:#}").contains("missing"), "{err:#}");
        Ok(())
    }

    #[test]
    fn staged_rotation_keeps_the_active_key_until_promoted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;

        // A dry run or a failed upload stages the candidate and returns
        // without touching the identity readers already accept.
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;
        assert!(staged.created);
        assert_ne!(staged.key_id, active.key_id);
        assert_eq!(fs::read(&active_path)?, original);
        assert!(rotation_path(&active_path, &staged.key_id).is_file());

        // Retrying the ordinary publish still signs with the active identity.
        let retry = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            false,
        )?;
        assert_eq!(retry.key_id, active.key_id);

        // Confirming the pointer promotes the candidate exactly once; the
        // second call is a no-op that only verifies the active identity.
        let rotation = staged.rotation.as_ref().expect("staged rotation");
        promote_rotation(rotation)?;
        assert!(!rotation_path(&active_path, &staged.key_id).exists());
        assert_ne!(fs::read(&active_path)?, original);
        promote_rotation(rotation)?;
        assert_eq!(
            resolve_identity(
                dir.path(),
                "s3://bucket/prefix",
                Some(&staged.key_id),
                None,
                false
            )?
            .key_id,
            staged.key_id
        );
        Ok(())
    }

    #[test]
    fn promotion_refuses_a_replaced_candidate() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;

        // A different key at the staged path must never become the active
        // identity, even though the outcome believes the pointer confirmed it.
        let other = new_identity()?;
        write_key(
            &rotation_path(&active_path, &staged.key_id),
            &other.key,
            true,
        )?;
        let err = promote_rotation(staged.rotation.as_ref().expect("staged rotation"))
            .expect_err("a replaced candidate must not be promoted");
        assert!(format!("{err:#}").contains("signed with"), "{err:#}");
        assert_eq!(fs::read(&active_path)?, original);
        Ok(())
    }

    #[test]
    fn publisher_identity_is_scoped_to_the_endpoint() -> Result<()> {
        let _env = env_lock();
        let dir = tempfile::tempdir()?;
        let a = resolve_identity(dir.path(), "s3://bucket/a", None, None, false)?;
        let b = resolve_identity(dir.path(), "s3://bucket/b", None, None, false)?;
        assert_ne!(a.key_id, b.key_id);
        assert_ne!(
            key_path(dir.path(), "s3://bucket/a"),
            key_path(dir.path(), "s3://bucket/b")
        );

        let rotated = resolve_identity(dir.path(), "s3://bucket/a", Some(&a.key_id), None, true)?;
        promote_rotation(rotated.rotation.as_ref().expect("staged rotation"))?;
        assert_eq!(
            resolve_identity(dir.path(), "s3://bucket/b", Some(&b.key_id), None, false)?.key_id,
            b.key_id,
            "a rotation for one prefix must not replace another prefix's identity"
        );
        assert_eq!(
            publisher_public_key("s3://bucket/b", Some(dir.path()), &b.key_id)?.as_deref(),
            Some(b.public_key.as_str())
        );
        Ok(())
    }

    #[test]
    fn legacy_bucket_key_is_adopted_for_existing_pointers() -> Result<()> {
        let _env = env_lock();
        let dir = tempfile::tempdir()?;
        let url = "s3://bucket/prefix";
        let key = new_identity()?;
        write_key(&legacy_key_path(dir.path(), url)?, &key.key, true)?;

        let identity = resolve_identity(dir.path(), url, Some(&key.key_id), None, false)?;
        assert_eq!(identity.key_id, key.key_id);
        assert_eq!(
            publisher_public_key(url, Some(dir.path()), &key.key_id)?.as_deref(),
            Some(key.public_key.as_str())
        );
        assert!(
            key_path(dir.path(), url).is_file(),
            "the legacy key is adopted under the endpoint scope"
        );
        Ok(())
    }

    #[test]
    fn legacy_rotation_candidate_is_copied_without_promoting() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let url = "s3://bucket/prefix";
        let active = new_identity()?;
        let active_path = key_path(dir.path(), url);
        write_key(&active_path, &active.key, true)?;
        let active_bytes = fs::read(&active_path)?;
        let candidate = new_identity()?;
        let legacy_candidate = rotation_path(&legacy_key_path(dir.path(), url)?, &candidate.key_id);
        write_key(&legacy_candidate, &candidate.key, true)?;

        // A committed pointer already names the candidate staged under the
        // pre-scope bucket name: heal the split state without promoting it.
        let identity = resolve_identity_confirmed(
            dir.path(),
            url,
            Some(&candidate.key_id),
            None,
            false,
            true,
        )?;
        assert_eq!(identity.key_id, candidate.key_id);
        let scoped = rotation_path(&active_path, &candidate.key_id);
        assert!(
            scoped.is_file(),
            "the candidate is copied into endpoint scope"
        );
        assert_eq!(fs::read(&scoped)?, fs::read(&legacy_candidate)?);
        assert!(
            legacy_candidate.is_file(),
            "the legacy source stays available for other prefixes"
        );
        assert_eq!(
            fs::read(&active_path)?,
            active_bytes,
            "the active identity is untouched"
        );
        assert!(identity.rotation.is_some(), "promotion stays deferred");
        Ok(())
    }

    #[test]
    fn concurrent_rotations_keep_their_own_candidates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;

        let first = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;
        let first_path = rotation_path(&active_path, &first.key_id);
        let first_bytes = fs::read(&first_path)?;

        // A second rotation stages its own candidate instead of clobbering the
        // first, which may already be signed into a remote pointer.
        let second = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;
        assert_ne!(second.key_id, first.key_id);
        assert!(rotation_path(&active_path, &second.key_id).is_file());
        assert_eq!(
            fs::read(&first_path)?,
            first_bytes,
            "the first candidate must survive the second rotation"
        );

        promote_rotation(first.rotation.as_ref().expect("staged rotation"))?;
        assert_eq!(
            fs::read(&active_path)?,
            first_bytes,
            "the promoted bytes are exactly the staged bytes"
        );
        assert!(!first_path.exists(), "the promoted candidate is consumed");
        assert!(
            rotation_path(&active_path, &second.key_id).is_file(),
            "the other candidate is untouched"
        );
        assert_eq!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            first.key_id
        );
        Ok(())
    }

    #[test]
    fn interrupted_rotation_is_recovered_by_the_next_publish() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;

        // The pointer was committed with the candidate key, but the process
        // stopped before promotion: the active key is still the old identity.
        let recovered = resolve_identity_confirmed(
            dir.path(),
            "s3://bucket/prefix",
            Some(&staged.key_id),
            None,
            false,
            true,
        )?;
        assert_eq!(recovered.key_id, staged.key_id);
        assert!(!recovered.created);
        assert!(
            recovered.rotation.is_some(),
            "the recovered key is promoted only after the upload is confirmed"
        );
        assert_eq!(
            fs::read(&active_path)?,
            original,
            "resolution alone does not promote"
        );
        promote_rotation(recovered.rotation.as_ref().expect("pending rotation"))?;
        assert_eq!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            staged.key_id,
            "the candidate that signed the pointer becomes active"
        );
        assert!(!rotation_path(&active_path, &staged.key_id).exists());
        Ok(())
    }

    #[test]
    fn interrupted_first_rotation_without_an_active_key_is_recovered() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let staged = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, true)?;
        assert!(!active_path.exists());

        let recovered = resolve_identity_confirmed(
            dir.path(),
            "s3://bucket/prefix",
            Some(&staged.key_id),
            None,
            false,
            true,
        )?;
        assert_eq!(recovered.key_id, staged.key_id);
        assert!(recovered.rotation.is_some());
        assert!(!active_path.exists(), "promotion waits for the upload");
        promote_rotation(recovered.rotation.as_ref().expect("pending rotation"))?;
        assert!(active_path.is_file());
        Ok(())
    }

    #[test]
    fn persisted_identity_verifies_an_unpinned_pointer() -> Result<()> {
        let _env = env_lock();
        let dir = tempfile::tempdir()?;
        let identity = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        assert_eq!(
            publisher_public_key("s3://bucket/prefix", Some(dir.path()), &identity.key_id)?
                .expect("the active identity"),
            identity.public_key
        );
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&identity.key_id),
            None,
            true,
        )?;
        assert_eq!(
            publisher_public_key("s3://bucket/prefix", Some(dir.path()), &staged.key_id)?
                .expect("a staged candidate"),
            staged.public_key
        );
        assert!(
            publisher_public_key(
                "s3://bucket/prefix",
                Some(dir.path()),
                "ed25519:0000000000000000"
            )?
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn recovery_respects_an_explicit_pin() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;

        let err = resolve_identity_confirmed(
            dir.path(),
            "s3://bucket/prefix",
            Some(&staged.key_id),
            Some(&active.key_id),
            false,
            true,
        )
        .err()
        .expect("the configured pin still names the old key");
        assert!(format!("{err:#}").contains("existing index is signed by"));
        assert_eq!(fs::read(&active_path)?, original, "no promotion happened");
        assert!(rotation_path(&active_path, &staged.key_id).is_file());
        Ok(())
    }

    #[test]
    fn recovery_without_a_candidate_keeps_the_error() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;

        let err = resolve_identity_confirmed(
            dir.path(),
            "s3://bucket/prefix",
            Some("ed25519:0000000000000000"),
            None,
            false,
            true,
        )
        .err()
        .expect("a lost candidate cannot be recovered");
        assert!(format!("{err:#}").contains("existing index is signed by"));
        assert_eq!(fs::read(&active_path)?, original);
        assert_eq!(
            active.key_id,
            identity_from_key(read_key(&active_path)?, false).key_id
        );
        Ok(())
    }

    #[test]
    fn recovery_refuses_a_replaced_candidate() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let active_path = key_path(dir.path(), "s3://bucket/prefix");
        let active = resolve_identity(dir.path(), "s3://bucket/prefix", None, None, false)?;
        let original = fs::read(&active_path)?;
        let staged = resolve_identity(
            dir.path(),
            "s3://bucket/prefix",
            Some(&active.key_id),
            None,
            true,
        )?;

        let other = new_identity()?;
        write_key(
            &rotation_path(&active_path, &staged.key_id),
            &other.key,
            true,
        )?;
        let err = resolve_identity_confirmed(
            dir.path(),
            "s3://bucket/prefix",
            Some(&staged.key_id),
            None,
            false,
            true,
        )
        .err()
        .expect("a candidate with another key must not be promoted");
        assert!(format!("{err:#}").contains("signed by"), "{err:#}");
        assert_eq!(fs::read(&active_path)?, original);
        Ok(())
    }

    #[test]
    fn a_committed_rotation_pointer_is_recovered_on_retry() -> Result<()> {
        let _env = env_lock();
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");
        let base = || PublishRequest {
            store_root: &store,
            cwd: temp.path(),
            url: "s3://bucket/prefix",
            reader_url: "s3://bucket/prefix",
            tier: RemoteTier::Libraries,
            generation: Some("gen"),
            profile: Some("debug"),
            selector: None,
            sequence: None,
            current: None,
            reset_sequence: false,
            allow_staged_pointer: false,
            valid_for: Duration::from_secs(3_600),
            source_commit: "0123456789abcdef0123456789abcdef01234567",
            ci_job: "ci/test",
            notes: "",
            expect_key_id: None,
            rotate_key: false,
            publisher_state: Some(&publisher_state),
            out_dir: Some(&out_dir),
            lockfile: Some(&lock_path),
            publisher_key_file: None,
            previous_fingerprint: None,
            expect_fingerprint: None,
        };

        // A managed identity must exist before the non-interactive publish:
        // automatic creation is reserved for a genuine interactive first run.
        resolve_identity(&publisher_state, "s3://bucket/prefix", None, None, false)?;
        let first = publish(&base())?;
        let first_pointer = RemotePointer {
            pointer: first.index.pointer().clone(),
            etag: None,
        };
        let mut rotate = base();
        rotate.current = Some(&first_pointer);
        rotate.rotate_key = true;
        let rotation = publish(&rotate)?;
        let rotation_pointer = RemotePointer {
            pointer: rotation.index.pointer().clone(),
            etag: None,
        };
        let active_path = key_path(&publisher_state, "s3://bucket/prefix");
        assert_ne!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            rotation_pointer.pointer.key_id,
            "the crash window leaves the old key active"
        );

        // The upload committed the rotated pointer; the process died before
        // promotion/state recording. A plain retry heals the split state.
        let mut retry = base();
        retry.current = Some(&rotation_pointer);
        let recovered = publish(&retry)?;
        assert_eq!(
            recovered.index.pointer().key_id,
            rotation_pointer.pointer.key_id
        );
        assert_eq!(recovered.index.pointer().sequence, 3);
        assert_ne!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            rotation_pointer.pointer.key_id,
            "the key is promoted only when the state checkpoint accepts it"
        );
        record_publish_state(&recovered, None)?;
        assert_eq!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            rotation_pointer.pointer.key_id
        );
        assert!(
            !rotation_path(&active_path, &rotation_pointer.pointer.key_id).exists(),
            "the recovered candidate is consumed"
        );
        Ok(())
    }

    #[test]
    fn concurrent_first_identity_creation_converges() -> Result<()> {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir()?;
        let root = dir.path().to_path_buf();
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let root = root.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    resolve_identity(&root, "s3://bucket/prefix", None, None, false)
                })
            })
            .collect();

        let mut created = 0usize;
        let mut key_id = None;
        for handle in handles {
            let identity = handle.join().expect("identity thread panicked")?;
            created += usize::from(identity.created);
            match &key_id {
                Some(existing) => assert_eq!(identity.key_id, *existing),
                None => key_id = Some(identity.key_id),
            }
        }
        assert_eq!(created, 1, "exactly one publisher writes the identity");
        assert!(key_path(&root, "s3://bucket/prefix").is_file());
        Ok(())
    }

    #[test]
    fn sequence_advances_or_refuses_rollback() {
        let pointer = IndexPointer {
            schema: SCHEMA_VERSION,
            key_id: "ed25519:0000000000000000".to_string(),
            public_key: String::new(),
            sequence: 7,
            created: 1,
            expires: 2,
            body_sha256: "00".repeat(32),
            body_size: 1,
            signature: String::new(),
        };
        assert_eq!(choose_sequence(None, Some(&pointer), 1).unwrap(), 8);
        assert!(choose_sequence(Some(7), Some(&pointer), 1).is_err());
        assert_eq!(choose_sequence(Some(9), Some(&pointer), 1).unwrap(), 9);
        assert_eq!(choose_sequence(None, None, 8).unwrap(), 8);
        assert_eq!(choose_sequence(Some(8), None, 8).unwrap(), 8);
        assert!(choose_sequence(Some(7), None, 8).is_err());
    }

    #[test]
    fn raw_blob_is_the_decoded_hash_and_gzip_reuses_the_store_object() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let generation = "gen";
        let name = "serde-0011223344556677";
        let unit_dir = write_unit(root, generation, name, "lib-serde");
        fs::write(unit_dir.join("libserde.rlib"), b"rlib")?;
        let entry = stored_unit(
            root,
            generation,
            name,
            "lib-serde",
            vec![file_entry("libserde.rlib", "artifact", b"rlib")],
        );
        let (source, blob) = blob_for_file(root, &entry, &entry.entry.files[0])?;
        assert_eq!(blob.compression, Compression::Raw);
        assert_eq!(blob.blob, sha256_hex(b"rlib"));
        assert_eq!(source, unit_dir.join("libserde.rlib"));

        use flate2::Compression as GzipLevel;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let payload = vec![b'a'; 8192];
        let mut encoder = GzEncoder::new(Vec::new(), GzipLevel::fast());
        encoder.write_all(&payload)?;
        let gz = encoder.finish()?;
        let object = "blobs/aa/0011223344556677.gz";
        let object_path = root.join(generation).join(object);
        fs::create_dir_all(object_path.parent().unwrap())?;
        fs::write(&object_path, &gz)?;
        let compressed = stored_unit(
            root,
            generation,
            "zip-0011223344556677",
            "lib-zip",
            vec![vault::FileEntry {
                path: "libzip.rlib".to_string(),
                dest: "deps/libzip.rlib".to_string(),
                size: payload.len() as u64,
                sha256: sha256_hex(&payload),
                role: "artifact".to_string(),
                object: Some(object.to_string()),
            }],
        );
        let (source, blob) = blob_for_file(root, &compressed, &compressed.entry.files[0])?;
        assert_eq!(blob.compression, Compression::Gzip);
        assert_eq!(blob.sha256, sha256_hex(&payload));
        assert_eq!(blob.blob, sha256_hex(&gz));
        assert_eq!(blob.blob_size, gz.len() as u64);
        assert_eq!(source, object_path);
        Ok(())
    }

    #[test]
    fn fingerprint_json_is_available_from_the_store_copy() {
        let json = r#"{"rustc":1,"features":"[]","declared_features":"[]","target":2,
            "profile":3,"path":4,"config":5,"deps":[],"rustflags":[],"compile_kind":0}"#;
        assert!(fingerprint::parse_fingerprint(json).is_some());
    }

    #[test]
    fn publisher_state_records_sequence_and_endpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pointer = IndexPointer {
            schema: SCHEMA_VERSION,
            key_id: "ed25519:0123456789abcdef".into(),
            public_key: String::new(),
            sequence: 7,
            created: 1,
            expires: 2,
            body_sha256: "ab".repeat(32),
            body_size: 1,
            signature: "00".repeat(64),
        };
        PublisherState::record(
            dir.path(),
            "s3://bucket/prefix",
            &pointer,
            Some("etag".into()),
        )?;
        let loaded =
            PublisherState::load(dir.path(), "s3://bucket/prefix")?.expect("publisher state");
        assert_eq!(loaded.sequence, 7);
        assert_eq!(loaded.pointer_etag.as_deref(), Some("etag"));
        assert!(PublisherState::load(dir.path(), "s3://bucket/other")?.is_none());
        Ok(())
    }

    #[test]
    fn publisher_state_never_regresses_or_equivocates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pointer = |sequence: u64, body: &str| IndexPointer {
            schema: SCHEMA_VERSION,
            key_id: "ed25519:0123456789abcdef".into(),
            public_key: String::new(),
            sequence,
            created: 1,
            expires: 2,
            body_sha256: body.repeat(32),
            body_size: 1,
            signature: "00".repeat(64),
        };
        PublisherState::record(dir.path(), "s3://bucket/prefix", &pointer(9, "ab"), None)?;
        PublisherState::record(dir.path(), "s3://bucket/prefix", &pointer(9, "ab"), None)?;

        let err = PublisherState::record(dir.path(), "s3://bucket/prefix", &pointer(8, "ab"), None)
            .expect_err("an older sequence must not replace the checkpoint");
        assert!(format!("{err:#}").contains("older sequence"), "{err:#}");
        let err = PublisherState::record(dir.path(), "s3://bucket/prefix", &pointer(9, "cd"), None)
            .expect_err("a different body at one sequence is equivocation");
        assert!(format!("{err:#}").contains("equivocation"), "{err:#}");
        let loaded = PublisherState::load(dir.path(), "s3://bucket/prefix")?.expect("state");
        assert_eq!(loaded.sequence, 9);
        assert_eq!(loaded.body_sha256, "ab".repeat(32));

        PublisherState::record(dir.path(), "s3://bucket/prefix", &pointer(10, "cd"), None)?;
        assert_eq!(
            PublisherState::load(dir.path(), "s3://bucket/prefix")?
                .expect("state")
                .sequence,
            10
        );
        Ok(())
    }

    fn store_fixture(temp: &Path) -> Result<(PathBuf, PathBuf)> {
        let store = temp.join("store");
        let generation = "gen";
        let name = "serde-0011223344556677";
        let unit_dir = package_dir(&store, generation, name);
        fs::create_dir_all(&unit_dir)?;

        let json = br#"{"rustc":1,"features":"[]","declared_features":"[]","target":2,"profile":3,"path":4,"config":5,"deps":[],"rustflags":[],"compile_kind":0}"#;
        let memo = b"aabbccddeeff0011";
        let rlib = b"rlib";
        fs::write(unit_dir.join("lib-serde.json"), json)?;
        fs::write(unit_dir.join("lib-serde"), memo)?;
        fs::write(unit_dir.join("libserde.rlib"), rlib)?;

        let files = vec![
            vault::FileEntry {
                path: "lib-serde.json".to_string(),
                dest: format!(".fingerprint/{name}/lib-serde.json"),
                size: json.len() as u64,
                sha256: sha256_hex(json),
                role: "fingerprint".to_string(),
                object: None,
            },
            vault::FileEntry {
                path: "lib-serde".to_string(),
                dest: format!(".fingerprint/{name}/lib-serde"),
                size: memo.len() as u64,
                sha256: sha256_hex(memo),
                role: "memo".to_string(),
                object: None,
            },
            vault::FileEntry {
                path: "libserde.rlib".to_string(),
                dest: "deps/libserde.rlib".to_string(),
                size: rlib.len() as u64,
                sha256: sha256_hex(rlib),
                role: "artifact".to_string(),
                object: None,
            },
        ];
        let manifest = vault::Manifest {
            parity_key: generation.to_string(),
            toolchain: "rustc 1.91.0 (test)".to_string(),
            created: 1,
            updated: 1,
            units: vec![vault::UnitEntry {
                origin: None,
                name: name.to_string(),
                profile: "debug".to_string(),
                memo: "lib-serde".to_string(),
                hash: "aabbccddeeff0011".to_string(),
                version: Some("1.0.0".to_string()),
                stamp: 1,
                layout: Some(UnitLayout::Classic),
                superseded: Vec::new(),
                files,
            }],
            mac: String::new(),
            signature: String::new(),
        };
        vault::save_manifest(&store, generation, &manifest)?;

        let lock_path = temp.join("Cargo.lock");
        fs::write(
            &lock_path,
            "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"abababababababababababababababababababababababababababababababab\"\n",
        )?;
        Ok((store, lock_path))
    }

    #[test]
    fn publishes_a_store_generation_end_to_end() -> Result<()> {
        let _env = env_lock();
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let generation = "gen";

        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");
        let managed = resolve_identity(&publisher_state, "s3://bucket/prefix", None, None, false)?;
        let request = PublishRequest {
            store_root: &store,
            cwd: temp.path(),
            url: "s3://bucket/prefix",
            reader_url: "https://cache.example/prefix",
            tier: RemoteTier::Libraries,
            generation: Some(generation),
            profile: Some("debug"),
            selector: None,
            sequence: None,
            current: None,
            reset_sequence: false,
            allow_staged_pointer: true,
            valid_for: Duration::from_secs(3_600),
            source_commit: "0123456789abcdef0123456789abcdef01234567",
            ci_job: "ci/test",
            notes: "",
            expect_key_id: None,
            rotate_key: false,
            publisher_state: Some(&publisher_state),
            out_dir: Some(&out_dir),
            lockfile: Some(&lock_path),
            publisher_key_file: None,
            previous_fingerprint: None,
            expect_fingerprint: None,
        };
        let first = publish(&request)?;
        assert_eq!(first.units, 1);
        assert_eq!(first.files, 3);
        assert_eq!(first.index.pointer().sequence, 1);
        assert_eq!(
            first.index.body().endpoints,
            vec![
                "s3://bucket/prefix".to_string(),
                "https://cache.example/prefix".to_string()
            ],
            "the storage and reader endpoints are both signed"
        );
        assert_eq!(
            first.uploads.last().map(|upload| upload.key.as_str()),
            Some("index.json")
        );
        assert!(!first.identity_created);
        assert_eq!(first.index.pointer().key_id, managed.key_id);
        assert_eq!(first.key_source, "managed");

        let second = publish(&request)?;
        assert_eq!(second.index.pointer().sequence, 2);
        assert_eq!(second.index.pointer().key_id, first.index.pointer().key_id);
        assert!(!second.identity_created);
        Ok(())
    }

    #[test]
    fn rotation_signs_with_the_candidate_and_promotes_after_confirmation() -> Result<()> {
        let _env = env_lock();
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");
        let request = PublishRequest {
            store_root: &store,
            cwd: temp.path(),
            url: "s3://bucket/prefix",
            reader_url: "s3://bucket/prefix",
            tier: RemoteTier::Libraries,
            generation: Some("gen"),
            profile: Some("debug"),
            selector: None,
            sequence: None,
            current: None,
            reset_sequence: false,
            allow_staged_pointer: false,
            valid_for: Duration::from_secs(3_600),
            source_commit: "0123456789abcdef0123456789abcdef01234567",
            ci_job: "ci/test",
            notes: "",
            expect_key_id: None,
            rotate_key: true,
            publisher_state: Some(&publisher_state),
            out_dir: Some(&out_dir),
            lockfile: Some(&lock_path),
            publisher_key_file: None,
            previous_fingerprint: None,
            expect_fingerprint: None,
        };

        let staged = publish(&request)?;
        let active_path = key_path(&publisher_state, "s3://bucket/prefix");
        assert!(
            !active_path.exists(),
            "a rotation must not commit the active key before the pointer"
        );
        let candidate = identity_from_key(
            read_key(&rotation_path(&active_path, &staged.index.pointer().key_id))?,
            true,
        );
        assert_eq!(staged.index.pointer().key_id, candidate.key_id);
        assert_eq!(staged.public_key, candidate.public_key);

        record_publish_state(&staged, None)?;
        assert!(active_path.is_file());
        assert!(!rotation_path(&active_path, &candidate.key_id).exists());
        // A repeated finalize (for example after a state write retry) must not
        // promote again or rewrite the committed identity.
        let committed = fs::read(&active_path)?;
        record_publish_state(&staged, None)?;
        assert_eq!(fs::read(&active_path)?, committed);
        assert_eq!(
            resolve_identity(
                &publisher_state,
                "s3://bucket/prefix",
                Some(&candidate.key_id),
                None,
                false
            )?
            .key_id,
            candidate.key_id
        );
        Ok(())
    }

    #[test]
    fn state_rejection_keeps_the_staged_candidate() -> Result<()> {
        let _env = env_lock();
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");
        let request = PublishRequest {
            store_root: &store,
            cwd: temp.path(),
            url: "s3://bucket/prefix",
            reader_url: "s3://bucket/prefix",
            tier: RemoteTier::Libraries,
            generation: Some("gen"),
            profile: Some("debug"),
            selector: None,
            sequence: None,
            current: None,
            reset_sequence: false,
            allow_staged_pointer: false,
            valid_for: Duration::from_secs(3_600),
            source_commit: "0123456789abcdef0123456789abcdef01234567",
            ci_job: "ci/test",
            notes: "",
            expect_key_id: None,
            rotate_key: true,
            publisher_state: Some(&publisher_state),
            out_dir: Some(&out_dir),
            lockfile: Some(&lock_path),
            publisher_key_file: None,
            previous_fingerprint: None,
            expect_fingerprint: None,
        };
        let staged = publish(&request)?;
        let active_path = key_path(&publisher_state, "s3://bucket/prefix");
        let candidate = identity_from_key(
            read_key(&rotation_path(&active_path, &staged.index.pointer().key_id))?,
            true,
        );

        // A checkpoint ahead of this publish rejects the sequence before the
        // promotion runs, so the staged candidate must survive untouched.
        let mut ahead = staged.index.pointer().clone();
        ahead.sequence += 1;
        ahead.body_sha256 = "cd".repeat(32);
        PublisherState::record(&publisher_state, &staged.url, &ahead, None)?;

        let err = record_publish_state(&staged, None).expect_err("state write must fail");
        assert!(format!("{err:#}").contains("older sequence"), "{err:#}");
        assert!(
            !active_path.exists(),
            "a rejected checkpoint must not promote the candidate"
        );
        assert!(
            rotation_path(&active_path, &candidate.key_id).is_file(),
            "a rejected checkpoint must not consume the candidate"
        );

        // Retrying still fails without promoting.
        let err = record_publish_state(&staged, None).expect_err("state write must still fail");
        assert!(format!("{err:#}").contains("older sequence"), "{err:#}");
        assert!(!active_path.exists());

        // Clearing the obstruction lets the same finalize promote and record.
        fs::remove_file(PublisherState::path(&publisher_state, &staged.url)?)?;
        record_publish_state(&staged, None)?;
        assert_eq!(
            identity_from_key(read_key(&active_path)?, false).key_id,
            candidate.key_id
        );
        assert!(!rotation_path(&active_path, &candidate.key_id).exists());
        Ok(())
    }

    fn external_request<'a>(
        store: &'a Path,
        cwd: &'a Path,
        out: &'a Path,
        state: &'a Path,
        lock: &'a Path,
    ) -> PublishRequest<'a> {
        PublishRequest {
            store_root: store,
            cwd,
            url: "s3://bucket/prefix",
            reader_url: "s3://bucket/prefix",
            tier: RemoteTier::Libraries,
            generation: Some("gen"),
            profile: Some("debug"),
            selector: None,
            sequence: None,
            current: None,
            reset_sequence: false,
            allow_staged_pointer: false,
            valid_for: Duration::from_secs(3_600),
            source_commit: "0123456789abcdef0123456789abcdef01234567",
            ci_job: "ci/test",
            notes: "",
            expect_key_id: None,
            rotate_key: false,
            publisher_state: Some(state),
            out_dir: Some(out),
            lockfile: Some(lock),
            publisher_key_file: None,
            previous_fingerprint: None,
            expect_fingerprint: None,
        }
    }

    #[test]
    fn environment_seed_wins_over_managed_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");
        let managed = resolve_identity(&publisher_state, "s3://bucket/prefix", None, None, false)?;

        let guard = EnvGuard::new();
        guard.set(ENV_KEY, &crate::vault::hex_encode(&[9u8; 32]));
        let outcome = publish(&external_request(
            &store,
            temp.path(),
            &out_dir,
            &publisher_state,
            &lock_path,
        ))?;

        let expected = identity_from_key(SigningKey::from_bytes(&[9u8; 32]), false);
        assert_eq!(outcome.index.pointer().key_id, expected.key_id);
        assert_ne!(outcome.index.pointer().key_id, managed.key_id);
        assert_eq!(outcome.key_source, "environment");
        assert!(outcome.external_key);
        assert_eq!(
            identity_from_key(
                read_key(&key_path(&publisher_state, "s3://bucket/prefix"))?,
                false
            )
            .key_id,
            managed.key_id,
            "an external seed must not replace the managed identity"
        );
        Ok(())
    }

    #[test]
    fn ci_without_a_key_fails_before_staging_and_creates_nothing() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (store, lock_path) = store_fixture(temp.path())?;
        let out_dir = temp.path().join("out");
        let publisher_state = temp.path().join("publisher");

        let guard = EnvGuard::new();
        guard.set("CI", "true");
        let err = publish(&external_request(
            &store,
            temp.path(),
            &out_dir,
            &publisher_state,
            &lock_path,
        ))
        .err()
        .expect("CI without a key must fail closed");
        let text = format!("{err:#}");
        assert!(text.contains(ENV_KEY), "{text}");
        assert!(
            !key_path(&publisher_state, "s3://bucket/prefix").exists(),
            "CI must not create a publisher identity"
        );
        assert!(
            !rotation_path(
                &key_path(&publisher_state, "s3://bucket/prefix"),
                "ed25519:0000000000000000"
            )
            .exists(),
            "no staged candidate either"
        );
        assert!(
            !out_dir.join(super::super::INDEX_FILE).exists(),
            "the failure happens before the index is staged"
        );
        assert!(!out_dir.join(super::super::BLOBS_DIR).exists());
        Ok(())
    }

    #[test]
    fn key_info_resolves_external_and_managed_sources() -> Result<()> {
        let guard = EnvGuard::new();
        let temp = tempfile::tempdir()?;
        let publisher_state = temp.path().join("publisher");
        let managed = resolve_identity(&publisher_state, "s3://bucket/prefix", None, None, false)?;
        let info = publisher_key_info(None, Some("s3://bucket/prefix"), Some(&publisher_state))?
            .expect("the managed identity");
        assert_eq!(info.public_key, managed.public_key);
        assert_eq!(info.key_source, "managed");

        guard.set(ENV_KEY, &crate::vault::hex_encode(&[11u8; 32]));
        let external =
            publisher_key_info(None, None, Some(&publisher_state))?.expect("the environment seed");
        let expected = identity_from_key(SigningKey::from_bytes(&[11u8; 32]), false);
        assert_eq!(external.public_key, expected.public_key);
        assert_eq!(external.key_source, "environment");
        Ok(())
    }
}
