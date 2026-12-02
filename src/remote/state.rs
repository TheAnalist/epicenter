//! Per-endpoint replay/rollback state and `doctor` status.
//!
//! The accepted-sequence watermark is persisted outside the remote cache, next
//! to the vault keys. Its identity is the endpoint plus the full SHA-256 of the
//! actual publisher public key, never the 16-hex display id: two keys can never
//! share a watermark, so rotation cannot inherit a stale sequence.
//!
//! A valid signature is not enough: an older signed index is a rollback, and
//! two different bodies at the same sequence are equivocation. The sequence
//! floor (`min_sequence`) is enforced by the reader after the signature check,
//! before any body is imported or the accepted pointer is cached.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use super::{
    Compatibility, IndexPointer, PublisherMetadata, SCHEMA_VERSION, SignedIndex, ensure_sha256,
    read_capped, sha256_hex,
};
use crate::settings::RemotePolicy;

const MAX_STATE_BYTES: u64 = 1024 * 1024;

/// Persisted last-accepted index metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteState {
    pub schema: u32,
    pub endpoint: String,
    pub key_id: String,
    /// `ed25519:` + 128-bit fingerprint derived from the full key. A
    /// fingerprint-only pin can match this record without the full key. Absent
    /// in records written before the field existed and in the legacy mirror
    /// that older binaries still read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    pub sequence: u64,
    pub body_sha256: String,
    pub expires: u64,
    pub fetched_at: u64,
    pub publisher: PublisherMetadata,
    pub compatibility: Compatibility,
}

/// Advisory status for `doctor`; derived from a previously verified state.
#[derive(Debug, Clone, Serialize)]
pub struct IndexStatus {
    pub endpoint: String,
    pub key_id: String,
    pub sequence: u64,
    pub body_sha256: String,
    pub expires: u64,
    pub fetched_at: u64,
    pub publisher: PublisherMetadata,
    pub mismatches: Vec<super::Mismatch>,
}

impl IndexStatus {
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires < now
    }
}

/// Replay-state identity: the endpoint and the full SHA-256 of the actual
/// public key. The 16-hex display id is never used, so a rotation starts from a
/// fresh watermark instead of inheriting the previous key's sequence.
pub(crate) fn state_id(url: &str, public_key: &str) -> Result<String> {
    let key = crate::vault::hex_decode(public_key, "publisher public key")?;
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hasher.update([0u8]);
    hasher.update(&key);
    Ok(sha256_hex(hasher.finalize().as_slice()))
}

/// Stable directory name for the per-endpoint cache and, for a full-key pin,
/// the replay state. A fingerprint pin does not reveal the display id (or the
/// full key) before the fetch, so the cache uses an opaque digest of the
/// configured pins; the reader keys the replay state by the full key once the
/// pointer has been verified.
pub(crate) fn endpoint_id(remote: &RemotePolicy) -> Result<String> {
    let url = remote.url.as_deref().context("remote has no endpoint")?;
    if let Some(key) = remote.publisher_key.as_deref() {
        return state_id(url, key);
    }
    let mut pins: Vec<&str> = remote
        .publisher_key_fingerprints
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(single) = remote.publisher_key_fingerprint.as_deref() {
        pins.push(single);
    }
    pins.sort_unstable();
    pins.dedup();
    if !pins.is_empty() {
        return Ok(sha256_hex(
            format!("{url}\0fingerprint\0{}", pins.join("\0")).as_bytes(),
        ));
    }
    // Legacy key-id-only policies (for example `RemotePolicy::pin_only`).
    let key_id = remote
        .key_id
        .as_deref()
        .context("remote has no publisher pin")?;
    Ok(sha256_hex(format!("{url}\0{key_id}").as_bytes()))
}

/// `state_dir()/remote/<endpoint+full-key hash>.json`.
pub fn state_path(remote: &RemotePolicy) -> Result<PathBuf> {
    let (url, key) = policy_identity(remote)?;
    state_file_at(&crate::paths::state_dir()?, url, key)
}

fn policy_identity(remote: &RemotePolicy) -> Result<(&str, &str)> {
    let url = remote.url.as_deref().context("remote has no endpoint")?;
    let key = remote
        .publisher_key
        .as_deref()
        .context("remote has no publisher key")?;
    Ok((url, key))
}

fn state_file_at(root: &Path, url: &str, public_key: &str) -> Result<PathBuf> {
    Ok(root
        .join(super::STATE_DIR)
        .join(format!("{}.json", state_id(url, public_key)?)))
}

/// Pre-full-key replay path, keyed by the endpoint and 16-hex display id. It
/// is read and mirrored so both upgrade and downgrade keep the highest
/// watermark either binary wrote.
fn legacy_state_file_at(root: &Path, url: &str, key_id: &str) -> PathBuf {
    root.join(super::STATE_DIR).join(format!(
        "{}.json",
        sha256_hex(format!("{url}\0{key_id}").as_bytes())
    ))
}

/// Reject a rollback or same-sequence equivocation before downloading a body.
pub(crate) fn check_pointer_at(
    root: &Path,
    url: &str,
    public_key: &str,
    pointer: &IndexPointer,
) -> Result<()> {
    let existing = load_state_at(root, url, public_key)?;
    check_replay(existing.as_ref(), pointer)
}

/// Load and validate the last accepted state for the configured full-key pin.
pub fn load_state(remote: &RemotePolicy) -> Result<Option<RemoteState>> {
    let (url, key) = policy_identity(remote)?;
    load_state_at(&crate::paths::state_dir()?, url, key)
}

/// The current full-key record and the pre-upgrade display-id record. Both are
/// read and written so an upgrade or downgrade can never lose the higher
/// checkpoint.
fn state_paths(root: &Path, url: &str, public_key: &str) -> Result<(PathBuf, PathBuf)> {
    let canonical = state_file_at(root, url, public_key)?;
    let legacy = legacy_state_file_at(root, url, &crate::settings::remote_key_id(public_key)?);
    Ok((canonical, legacy))
}

fn lock_state_files(
    canonical: &Path,
    legacy: &Path,
) -> Result<(crate::util::FileLock, Option<crate::util::FileLock>)> {
    let canonical_lock = crate::util::FileLock::acquire(&canonical.with_extension("json.lock"))?;
    let legacy_lock = if legacy != canonical {
        Some(crate::util::FileLock::acquire(
            &legacy.with_extension("json.lock"),
        )?)
    } else {
        None
    };
    Ok((canonical_lock, legacy_lock))
}

fn read_state_file(path: &Path, url: &str, public_key: &str) -> Result<Option<RemoteState>> {
    if crate::util::probe_file(path, "remote state")?.is_none() {
        return Ok(None);
    }
    let bytes = read_capped(path, MAX_STATE_BYTES, "remote state")?;
    let state: RemoteState =
        serde_json::from_slice(&bytes).context("parsing the remote replay state")?;
    state.validate(url, public_key)?;
    Ok(Some(state))
}

/// Resolve two records for the same key. The highest sequence wins; at equal
/// sequence the canonical record (the one carrying a fingerprint) is
/// authoritative, which keeps a same-sequence body conflict from resurrecting
/// the losing variant.
fn prefer_state(a: RemoteState, b: RemoteState) -> RemoteState {
    match a.sequence.cmp(&b.sequence) {
        std::cmp::Ordering::Greater => a,
        std::cmp::Ordering::Less => b,
        std::cmp::Ordering::Equal => match (a.fingerprint.is_some(), b.fingerprint.is_some()) {
            (true, false) => a,
            (false, true) => b,
            _ if b.fetched_at > a.fetched_at => b,
            _ => a,
        },
    }
}

pub(crate) fn load_state_at(
    root: &Path,
    url: &str,
    public_key: &str,
) -> Result<Option<RemoteState>> {
    let (canonical, legacy) = state_paths(root, url, public_key)?;
    let mut state = read_state_file(&canonical, url, public_key)?;
    if legacy != canonical
        && let Some(found) = read_state_file(&legacy, url, public_key)?
    {
        // Equal sequence always resolves to the canonical path: only a higher
        // legacy sequence may override it, even when neither carries a
        // fingerprint and the legacy record was fetched later.
        state = Some(match state {
            Some(canonical) if canonical.sequence >= found.sequence => canonical,
            _ => found,
        });
    }
    Ok(state)
}

impl RemoteState {
    fn validate(&self, url: &str, public_key: &str) -> Result<()> {
        ensure!(
            self.schema == SCHEMA_VERSION,
            "remote state schema {} is not supported",
            self.schema
        );
        ensure!(
            self.endpoint == url,
            "remote state belongs to a different endpoint"
        );
        ensure!(
            self.key_id == crate::settings::remote_key_id(public_key)?,
            "remote state belongs to a different publisher key"
        );
        if let Some(fingerprint) = &self.fingerprint {
            ensure!(
                fingerprint == &super::publisher_fingerprint(public_key)?,
                "remote state belongs to a different publisher key fingerprint"
            );
        }
        ensure!(self.sequence > 0, "remote state has no sequence");
        ensure_sha256(&self.body_sha256, "state body SHA-256")?;
        ensure!(
            self.fetched_at > 0 && self.expires > 0,
            "remote state has no timestamps"
        );
        ensure!(
            self.expires >= self.fetched_at,
            "remote state was recorded after its index expired"
        );
        ensure!(
            self.publisher.built_at <= self.expires,
            "publisher timestamp is after the index expiry"
        );
        self.publisher.validate()?;
        self.compatibility.validate()?;
        Ok(())
    }
}

/// Check a verified index against the persisted sequence and, when it is new,
/// persist it atomically.
pub fn record_state(remote: &RemotePolicy, index: &SignedIndex, now: u64) -> Result<()> {
    let (url, key) = policy_identity(remote)?;
    record_state_at(&crate::paths::state_dir()?, url, key, index, now)
}

pub(crate) fn record_state_at(
    root: &Path,
    url: &str,
    public_key: &str,
    index: &SignedIndex,
    now: u64,
) -> Result<()> {
    with_accepted_state(root, url, public_key, index, now, || Ok(()))
}

/// The accepted-state transaction: lock, decisive replay check, durable
/// watermark, then `apply`. Callers run the pointer cache install and the unit
/// import inside `apply` so a rejected sequence never runs content and a
/// durable watermark always precedes the pointer install.
pub(crate) fn with_accepted_state<T>(
    root: &Path,
    url: &str,
    public_key: &str,
    index: &SignedIndex,
    now: u64,
    apply: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let (canonical, legacy) = state_paths(root, url, public_key)?;
    // Hold both identities' locks so a downgraded binary writing the legacy
    // record cannot race this transaction. The order is fixed and shared with
    // `clear_state_at`.
    let _locks = lock_state_files(&canonical, &legacy)?;
    // Decisive replay check: this happens while holding the locks.
    let existing = load_state_at(root, url, public_key)?;
    check_replay(existing.as_ref(), index.pointer())?;

    // Durable watermark write: failure prevents apply from running.
    record_state_while_locked(root, url, public_key, index, now, existing)?;
    // The lock remains held until the content operation completes.
    apply()
}

fn check_replay(existing: Option<&RemoteState>, pointer: &IndexPointer) -> Result<()> {
    let Some(existing) = existing else {
        return Ok(());
    };
    match pointer.sequence.cmp(&existing.sequence) {
        std::cmp::Ordering::Less => bail!(
            "remote index rolled back from sequence {} to {}; keeping the newer local state",
            existing.sequence,
            pointer.sequence
        ),
        std::cmp::Ordering::Equal if pointer.body_sha256 != existing.body_sha256 => bail!(
            "remote index reuses sequence {} with different bytes; refusing equivocation",
            pointer.sequence
        ),
        _ => Ok(()),
    }
}

fn write_state_durably(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::util::write_atomic_private(path, bytes)?;

    #[cfg(unix)]
    {
        let parent = path.parent().context("remote state path has no parent")?;
        let directory = std::fs::File::open(parent)
            .with_context(|| format!("opening state directory {}", parent.display()))?;
        directory
            .sync_all()
            .with_context(|| format!("syncing state directory {}", parent.display()))?;
    }

    Ok(())
}

fn record_state_while_locked(
    root: &Path,
    url: &str,
    public_key: &str,
    index: &SignedIndex,
    now: u64,
    existing: Option<RemoteState>,
) -> Result<()> {
    let pointer = index.pointer();
    let (canonical, legacy) = state_paths(root, url, public_key)?;
    let fingerprint = super::publisher_fingerprint(public_key)?;

    let mut state = match existing {
        // Reuse the accepted record so replaying the same index keeps its
        // original fetch time and migrates old records to the current shape.
        Some(state)
            if state.sequence == pointer.sequence && state.body_sha256 == pointer.body_sha256 =>
        {
            state
        }
        _ => RemoteState {
            schema: SCHEMA_VERSION,
            endpoint: url.to_string(),
            key_id: pointer.key_id.clone(),
            fingerprint: None,
            sequence: pointer.sequence,
            body_sha256: pointer.body_sha256.clone(),
            expires: pointer.expires,
            fetched_at: now,
            publisher: index.body().publisher.clone(),
            compatibility: index.body().compatibility.clone(),
        },
    };
    state.fingerprint = Some(fingerprint);

    state.validate(url, public_key)?;
    let bytes = serde_json::to_vec_pretty(&state)?;
    // The record must fit the same cap the reader applies and must parse back
    // into an equivalent state; otherwise fail before replacing a valid file.
    ensure!(
        bytes.len() as u64 <= MAX_STATE_BYTES,
        "remote replay state is {} bytes (cap {MAX_STATE_BYTES})",
        bytes.len()
    );
    let recorded: RemoteState =
        serde_json::from_slice(&bytes).context("round-tripping the remote replay state")?;
    recorded.validate(url, public_key)?;

    // The legacy mirror omits the new field so a downgraded binary (which
    // refuses unknown fields) still reads the highest accepted watermark.
    let mut legacy_state = state.clone();
    legacy_state.fingerprint = None;
    let legacy_bytes = serde_json::to_vec_pretty(&legacy_state)?;
    ensure!(
        legacy_bytes.len() as u64 <= MAX_STATE_BYTES,
        "remote replay state is {} bytes (cap {MAX_STATE_BYTES})",
        legacy_bytes.len()
    );

    if legacy != canonical {
        write_state_durably(&legacy, &legacy_bytes)?;
    }
    write_state_durably(&canonical, &bytes)
}

/// Advisory status for `doctor`: last verified sequence plus machine-level
/// compatibility mismatches. Does not contact the network.
pub fn status(remote: &RemotePolicy) -> Result<Option<IndexStatus>> {
    let (url, key) = policy_identity(remote)?;
    status_at(&crate::paths::state_dir()?, url, key)
}

/// Status for a fingerprint-only pin: the watermark is keyed by the full key,
/// which the pin does not reveal until a fetch. Scan the trusted local state
/// for a record whose display id matches the fingerprint digest.
pub fn status_fingerprint(remote: &RemotePolicy) -> Result<Option<IndexStatus>> {
    status_fingerprint_at(&crate::paths::state_dir()?, remote)
}

pub(crate) fn status_fingerprint_at(
    root: &Path,
    remote: &RemotePolicy,
) -> Result<Option<IndexStatus>> {
    let url = remote.url.as_deref().context("remote has no endpoint")?;
    let mut pins = Vec::new();
    if let Some(raw) = remote.publisher_key_fingerprint.as_deref() {
        pins.push(super::normalize_publisher_fingerprint(raw)?);
    }
    for raw in &remote.publisher_key_fingerprints {
        pins.push(super::normalize_publisher_fingerprint(raw)?);
    }
    pins.sort_unstable();
    pins.dedup();
    if pins.is_empty() {
        return Ok(None);
    }
    // Records written before the fingerprint field carry only the 16-hex
    // display id, which is the first 64 bits of the 128-bit fingerprint.
    let display_ids: std::collections::HashSet<String> = pins
        .iter()
        .map(|pin| {
            let hex = pin.strip_prefix("ed25519:").unwrap_or(pin);
            format!("ed25519:{}", &hex[..16])
        })
        .collect();
    let dir = root.join(super::STATE_DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(None);
    };
    let mut best: std::collections::BTreeMap<String, RemoteState> =
        std::collections::BTreeMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let Ok(bytes) = read_capped(&path, MAX_STATE_BYTES, "remote state") else {
            continue;
        };
        let Ok(state) = serde_json::from_slice::<RemoteState>(&bytes) else {
            continue;
        };
        if state.endpoint != url {
            continue;
        }
        let matched = match state.fingerprint.as_deref() {
            Some(fingerprint) => {
                let Ok(fingerprint) = super::normalize_publisher_fingerprint(fingerprint) else {
                    continue;
                };
                let hex = fingerprint.strip_prefix("ed25519:").unwrap_or(&fingerprint);
                state.key_id == format!("ed25519:{}", &hex[..16])
                    && pins.binary_search(&fingerprint).is_ok()
            }
            None => display_ids.contains(&state.key_id),
        };
        if !matched {
            continue;
        }
        best.entry(state.key_id.clone())
            .and_modify(|existing| *existing = prefer_state(existing.clone(), state.clone()))
            .or_insert(state);
    }
    let Some(state) = best.into_values().reduce(prefer_state) else {
        return Ok(None);
    };
    let local = super::LocalEnvironment::gather()?;
    Ok(Some(IndexStatus {
        endpoint: state.endpoint,
        key_id: state.key_id,
        sequence: state.sequence,
        body_sha256: state.body_sha256,
        expires: state.expires,
        fetched_at: state.fetched_at,
        mismatches: state.compatibility.compare_local(&local),
        publisher: state.publisher,
    }))
}

pub(crate) fn status_at(root: &Path, url: &str, public_key: &str) -> Result<Option<IndexStatus>> {
    let Some(state) = load_state_at(root, url, public_key)? else {
        return Ok(None);
    };
    let local = super::LocalEnvironment::gather()?;
    Ok(Some(IndexStatus {
        endpoint: state.endpoint.clone(),
        key_id: state.key_id.clone(),
        sequence: state.sequence,
        body_sha256: state.body_sha256.clone(),
        expires: state.expires,
        fetched_at: state.fetched_at,
        mismatches: state.compatibility.compare_local(&local),
        publisher: state.publisher,
    }))
}

/// Remove the local replay state for an endpoint/key. Admin/dev escape hatch;
/// a legitimate sequence reset requires re-pinning a new key instead.
pub fn clear_state(remote: &RemotePolicy) -> Result<()> {
    let (url, key) = policy_identity(remote)?;
    clear_state_at(&crate::paths::state_dir()?, url, key)
}

pub(crate) fn clear_state_at(root: &Path, url: &str, public_key: &str) -> Result<()> {
    let (canonical, legacy) = state_paths(root, url, public_key)?;
    // Serialize with record_state_at under the same two locks: a clear racing a
    // record must not leave the state half-removed/half-recreated.
    let _locks = lock_state_files(&canonical, &legacy)?;
    for candidate in [&canonical, &legacy] {
        match std::fs::remove_file(candidate) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("removing {}", candidate.display()));
            }
        }
    }
    Ok(())
}
