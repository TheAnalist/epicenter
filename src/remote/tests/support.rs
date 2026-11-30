use super::super::*;
use crate::fingerprint::UnitLayout;
use crate::settings;
use crate::settings::{RemoteTier, RemoteTransport, Source};
use anyhow::Result;
use ed25519_dalek::SigningKey;
use std::fs;

/// The endpoint every test index is signed for; matches `remote_policy`.
pub(super) const ENDPOINT: &str = "https://cache.example/root";

pub(super) fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn public_key(key: &SigningKey) -> String {
    crate::vault::hex_encode(&key.verifying_key().to_bytes())
}

/// The 128-bit reader pin derived from the key.
pub(super) fn fingerprint(key: &SigningKey) -> String {
    super::super::index::publisher_fingerprint(&public_key(key)).unwrap()
}

/// Re-sign the pointer without its carried public key, modelling an rc.0
/// pointer that only a full-key pin can verify.
pub(super) fn legacy_pointer(index: &SignedIndex, key: &SigningKey) -> Result<IndexPointer> {
    let mut pointer = index.pointer().clone();
    pointer.public_key.clear();
    pointer.sign(key)?;
    Ok(pointer)
}

pub(super) fn local_environment() -> LocalEnvironment {
    // Must be absolute on the host running the test: `/opt/...` is not an
    // absolute Windows path (it has no drive/UNC prefix).
    let cargo_home = if cfg!(windows) {
        r"C:\epicenter\cargo"
    } else {
        "/opt/epicenter/cargo"
    };
    LocalEnvironment {
        rustc: RustcIdentity {
            release: "1.91.0".to_string(),
            commit: "b940084d7".to_string(),
            host: "x86_64-unknown-linux-gnu".to_string(),
            llvm: "20.1.8".to_string(),
        },
        cargo: "cargo 1.91.0 (b940084d7 2026-01-01)".to_string(),
        target: "x86_64-unknown-linux-gnu".to_string(),
        cargo_home: cargo_home.to_string(),
        rustflags_digest: "1234abcd".to_string(),
        layout: "classic".to_string(),
        registry: RegistryIdentity {
            name: "crates-io".to_string(),
            index: "https://github.com/rust-lang/crates.io-index".to_string(),
            source_path_hash: source_path_hash(std::path::Path::new(cargo_home)),
        },
    }
}

pub(super) fn publisher(now: u64) -> PublisherMetadata {
    PublisherMetadata {
        tool: "epicenter-cli 0.1.0".to_string(),
        source_commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
        built_at: now,
        ci_job: "ci/123".to_string(),
        notes: String::new(),
    }
}

pub(super) fn body_for(
    key: &SigningKey,
    now: u64,
    sequence: u64,
    tier: RemoteTier,
    units: Vec<RemoteUnit>,
) -> IndexBody {
    IndexBody {
        schema: SCHEMA_VERSION,
        key_id: settings::remote_key_id(&public_key(key)).unwrap(),
        sequence,
        created: now.saturating_sub(60),
        expires: now + 86_400,
        tier,
        endpoints: vec![ENDPOINT.to_string()],
        publisher: publisher(now),
        compatibility: Compatibility::from_local(&local_environment(), &units).unwrap(),
        units,
    }
}

pub(super) fn test_unit(
    root: &std::path::Path,
    package: &str,
    kind: RemoteUnitKind,
    path: &str,
    role: FileRole,
    content: &[u8],
) -> RemoteUnit {
    let source = root.join(format!(".source-{package}"));
    fs::write(&source, content).unwrap();
    let blob = write_blob(&source, root).unwrap();
    let memo = match kind {
        RemoteUnitKind::Lib => "lib-test",
        RemoteUnitKind::BuildScript => "build-script-build",
        RemoteUnitKind::BuildRun => "run-build-script-build-script-build",
        RemoteUnitKind::Other => "probe",
    };
    RemoteUnit {
        name: format!("{package}-0011223344556677"),
        package: package.to_string(),
        version: None,
        profile: "release".to_string(),
        memo: memo.to_string(),
        hash: "aabbccddeeff0011".to_string(),
        stamp: 1,
        layout: UnitLayout::Classic,
        kind,
        source: UnitSource {
            kind: SourceKind::Registry,
            id: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
            checksum: Some("ab".repeat(32)),
        },
        compat: UnitCompatibility {
            rustc: "1".to_string(),
            target: "2".to_string(),
            profile: "3".to_string(),
            features: vec!["default".to_string()],
            rustflags: Vec::new(),
            config: "4".to_string(),
            path: "5".to_string(),
            compile_kind: "0".to_string(),
        },
        files: vec![RemoteFile {
            path: path.to_string(),
            dest: path.to_string(),
            size: content.len() as u64,
            sha256: sha256_hex(content),
            role,
            blob: blob.blob,
            blob_size: blob.blob_size,
            compression: blob.compression,
        }],
    }
}

pub(super) fn remote_policy(public: &str) -> settings::RemotePolicy {
    settings::RemotePolicy {
        tier: RemoteTier::Libraries,
        tier_source: Source::Global,
        source: Source::Global,
        enabled: true,
        url: Some("https://cache.example/root".to_string()),
        publisher_key: Some(public.to_string()),
        publisher_key_fingerprint: None,
        publisher_key_fingerprints: Vec::new(),
        min_sequence: None,
        key_id: Some(settings::remote_key_id(public).unwrap()),
        cache: std::path::PathBuf::from("/tmp/remote-cache"),
        transport: RemoteTransport::AnonymousHttps,
        region: None,
    }
}

pub(super) fn policy_at(public: &str, cache: &std::path::Path) -> settings::RemotePolicy {
    let mut policy = remote_policy(public);
    policy.cache = cache.to_path_buf();
    policy
}

pub(super) fn body_for_local(
    key: &SigningKey,
    now: u64,
    sequence: u64,
    tier: RemoteTier,
    units: Vec<RemoteUnit>,
    local: &LocalEnvironment,
) -> IndexBody {
    IndexBody {
        schema: SCHEMA_VERSION,
        key_id: settings::remote_key_id(&public_key(key)).unwrap(),
        sequence,
        created: now.saturating_sub(60),
        expires: now + 86_400,
        tier,
        endpoints: vec![ENDPOINT.to_string()],
        publisher: publisher(now),
        compatibility: Compatibility::from_local(local, &units).unwrap(),
        units,
    }
}

pub(super) fn remote_file(
    root: &std::path::Path,
    path: &str,
    dest: &str,
    role: FileRole,
    content: &[u8],
) -> Result<RemoteFile> {
    let source = root.join(format!(".source-{}", crate::util::temp_nonce()));
    fs::write(&source, content)?;
    let blob = write_blob(&source, root)?;
    Ok(RemoteFile {
        path: path.to_string(),
        dest: dest.to_string(),
        size: content.len() as u64,
        sha256: super::sha256_hex(content),
        role,
        blob: blob.blob,
        blob_size: blob.blob_size,
        compression: blob.compression,
    })
}

pub(super) fn lib_unit(root: &std::path::Path) -> Result<RemoteUnit> {
    lib_unit_with(root, b"artifact bytes")
}

pub(super) fn lib_unit_with(root: &std::path::Path, artifact: &[u8]) -> Result<RemoteUnit> {
    let memo = b"aabbccddeeff0011";
    Ok(RemoteUnit {
        name: "demo-0011223344556677".to_string(),
        package: "demo".to_string(),
        version: Some("0.1.0".to_string()),
        profile: "debug".to_string(),
        memo: "lib-demo".to_string(),
        hash: "aabbccddeeff0011".to_string(),
        stamp: now_secs(),
        layout: UnitLayout::Classic,
        kind: RemoteUnitKind::Lib,
        source: UnitSource {
            kind: SourceKind::Registry,
            id: "https://github.com/rust-lang/crates.io-index".to_string(),
            checksum: Some("ab".repeat(32)),
        },
        compat: UnitCompatibility {
            rustc: "1".to_string(),
            target: "2".to_string(),
            profile: "3".to_string(),
            features: vec!["default".to_string()],
            rustflags: Vec::new(),
            config: "4".to_string(),
            path: "5".to_string(),
            compile_kind: "0".to_string(),
        },
        files: vec![
            remote_file(
                root,
                "lib-demo",
                ".fingerprint/demo-0011223344556677/lib-demo",
                FileRole::Memo,
                memo,
            )?,
            remote_file(
                root,
                "deps/libdemo.rlib",
                "deps/libdemo.rlib",
                FileRole::Artifact,
                artifact,
            )?,
        ],
    })
}

pub(super) fn build_unit(root: &std::path::Path) -> Result<RemoteUnit> {
    Ok(RemoteUnit {
        name: "buildy-8899aabbccddeeff".to_string(),
        package: "buildy".to_string(),
        version: Some("0.1.0".to_string()),
        profile: "debug".to_string(),
        memo: "build-script-build".to_string(),
        hash: "1122334455667788".to_string(),
        stamp: now_secs(),
        layout: UnitLayout::Classic,
        kind: RemoteUnitKind::BuildScript,
        source: UnitSource {
            kind: SourceKind::Registry,
            id: "https://github.com/rust-lang/crates.io-index".to_string(),
            checksum: Some("cd".repeat(32)),
        },
        compat: UnitCompatibility {
            rustc: "1".to_string(),
            target: "2".to_string(),
            profile: "3".to_string(),
            features: vec!["default".to_string()],
            rustflags: Vec::new(),
            config: "4".to_string(),
            path: "5".to_string(),
            compile_kind: "0".to_string(),
        },
        files: vec![remote_file(
            root,
            "build/buildy/out/build-script-build",
            "build/buildy/out/build-script-build",
            FileRole::BuildTree,
            b"#!/bin/sh\nexit 0\n",
        )?],
    })
}

pub(super) struct FailingSource;

impl RemoteSource for FailingSource {
    fn fetch_pointer(&self) -> Result<Vec<u8>> {
        anyhow::bail!("offline")
    }

    fn fetch_body(&self, _sha256: &str, _max_bytes: u64) -> Result<Vec<u8>> {
        anyhow::bail!("offline")
    }

    fn fetch_blob(
        &self,
        _sha256: &str,
        _max_bytes: u64,
        _out: &mut dyn std::io::Write,
    ) -> Result<()> {
        anyhow::bail!("offline")
    }
}

pub(super) fn prepared_source<F>(
    key: &SigningKey,
    now: u64,
    tier: RemoteTier,
    local: &LocalEnvironment,
    build: F,
) -> Result<(tempfile::TempDir, SignedIndex)>
where
    F: FnOnce(&std::path::Path) -> Result<Vec<RemoteUnit>>,
{
    prepared_source_at(key, now, 1, tier, local, build)
}

pub(super) fn prepared_source_at<F>(
    key: &SigningKey,
    now: u64,
    sequence: u64,
    tier: RemoteTier,
    local: &LocalEnvironment,
    build: F,
) -> Result<(tempfile::TempDir, SignedIndex)>
where
    F: FnOnce(&std::path::Path) -> Result<Vec<RemoteUnit>>,
{
    let source = tempfile::tempdir()?;
    let units = build(source.path())?;
    let body = body_for_local(key, now, sequence, tier, units, local);
    let index = make_index(body, key, now)?;
    write_index_tree(source.path(), &index)?;
    Ok((source, index))
}

pub(super) struct PausedBlobSource<'a> {
    pub(super) inner: &'a DirSource,
    pub(super) reached: &'a std::sync::mpsc::SyncSender<()>,
    pub(super) release: &'a std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    pub(super) paused: std::sync::atomic::AtomicBool,
}

impl RemoteSource for PausedBlobSource<'_> {
    fn fetch_pointer(&self) -> Result<Vec<u8>> {
        self.inner.fetch_pointer()
    }

    fn fetch_body(&self, sha256: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.inner.fetch_body(sha256, max_bytes)
    }

    fn fetch_blob(&self, sha256: &str, max_bytes: u64, out: &mut dyn std::io::Write) -> Result<()> {
        if !self.paused.swap(true, std::sync::atomic::Ordering::SeqCst) {
            self.reached
                .send(())
                .map_err(|_| anyhow::anyhow!("replay test receiver disappeared"))?;
            self.release
                .lock()
                .map_err(|_| anyhow::anyhow!("replay test release lock was poisoned"))?
                .recv()
                .map_err(|_| anyhow::anyhow!("replay test release sender disappeared"))?;
        }
        self.inner.fetch_blob(sha256, max_bytes, out)
    }
}

pub(super) fn replay_lock_path(
    root: &std::path::Path,
    policy: &settings::RemotePolicy,
) -> Result<PathBuf> {
    Ok(root
        .join(STATE_DIR)
        .join(format!("{}.json", state::endpoint_id(policy)?))
        .with_extension("json.lock"))
}
