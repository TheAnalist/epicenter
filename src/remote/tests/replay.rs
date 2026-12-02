use super::super::*;
use super::support::*;
use crate::settings::RemoteTier;
use anyhow::Result;
use std::fs;
use std::path::Path;

fn record_state(
    root: &Path,
    remote: &crate::settings::RemotePolicy,
    index: &SignedIndex,
    now: u64,
) -> Result<()> {
    state::record_state_at(root, endpoint_of(remote), key_of(remote), index, now)
}

fn load_state(
    root: &Path,
    remote: &crate::settings::RemotePolicy,
) -> Result<Option<state::RemoteState>> {
    state::load_state_at(root, endpoint_of(remote), key_of(remote))
}

fn clear_state(root: &Path, remote: &crate::settings::RemotePolicy) -> Result<()> {
    state::clear_state_at(root, endpoint_of(remote), key_of(remote))
}

fn endpoint_of(remote: &crate::settings::RemotePolicy) -> &str {
    remote.url.as_deref().expect("policy endpoint")
}

fn key_of(remote: &crate::settings::RemotePolicy) -> &str {
    remote
        .publisher_key
        .as_deref()
        .expect("policy publisher key")
}

fn canonical_state_path(
    root: &Path,
    remote: &crate::settings::RemotePolicy,
) -> Result<std::path::PathBuf> {
    Ok(root.join(STATE_DIR).join(format!(
        "{}.json",
        state::state_id(endpoint_of(remote), key_of(remote))?
    )))
}

fn legacy_state_path(root: &Path, remote: &crate::settings::RemotePolicy) -> std::path::PathBuf {
    let key_id = crate::settings::remote_key_id(key_of(remote)).expect("key id");
    root.join(STATE_DIR).join(format!(
        "{}.json",
        sha256_hex(format!("{}\0{key_id}", endpoint_of(remote)).as_bytes())
    ))
}

#[test]
fn replay_state_rejects_rollback_and_equivocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let public = public_key(&key);
    let remote = remote_policy(&public);

    let body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    record_state(dir.path(), &remote, &index, now)?;
    let loaded = load_state(dir.path(), &remote)?.expect("state");
    assert_eq!(loaded.sequence, 7);

    let older = body_for(&key, now, 6, RemoteTier::Libraries, Vec::new());
    let older_index = make_index(older, &key, now)?;
    assert!(record_state(dir.path(), &remote, &older_index, now).is_err());

    let mut alternate = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    alternate.publisher.ci_job = "ci/other".to_string();
    let alternate_index = make_index(alternate, &key, now)?;
    assert!(record_state(dir.path(), &remote, &alternate_index, now).is_err());

    let newer = body_for(&key, now, 8, RemoteTier::Libraries, Vec::new());
    let newer_index = make_index(newer, &key, now)?;
    record_state(dir.path(), &remote, &newer_index, now)?;
    assert_eq!(load_state(dir.path(), &remote)?.expect("state").sequence, 8);
    Ok(())
}

#[test]
fn replay_state_isolates_endpoints_and_publisher_keys() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let remote = remote_policy(&public_key(&key));
    let mut other_endpoint = remote.clone();
    other_endpoint.url = Some("https://cache.example/other-root".into());
    let rotated_key = signing_key(8);
    let rotated_remote = remote_policy(&public_key(&rotated_key));

    for (policy, key, sequence) in [
        (&remote, &key, 7),
        (&other_endpoint, &key, 2),
        (&rotated_remote, &rotated_key, 1),
    ] {
        let mut body = body_for(key, now, sequence, RemoteTier::Libraries, Vec::new());
        body.endpoints = vec![endpoint_of(policy).to_string()];
        let index = make_index(body, key, now)?;
        record_state(dir.path(), policy, &index, now)?;
    }

    clear_state(dir.path(), &other_endpoint)?;
    assert!(load_state(dir.path(), &other_endpoint)?.is_none());
    for (policy, sequence) in [(&remote, 7), (&rotated_remote, 1)] {
        let saved = load_state(dir.path(), policy)?.expect("independent replay state");
        assert_eq!(saved.sequence, sequence);
    }
    Ok(())
}

#[test]
fn replay_state_accepts_expiry_exactly_at_now() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let public = public_key(&key);
    let remote = remote_policy(&public);
    let mut body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    body.expires = now;
    let index = make_index(body, &key, now)?;
    index.pointer().verify(&public, now)?;

    record_state(dir.path(), &remote, &index, now)?;
    let saved = load_state(dir.path(), &remote)?.expect("state at the expiry boundary");
    assert_eq!(saved.expires, now);
    assert_eq!(saved.fetched_at, now);
    Ok(())
}

#[test]
fn oversized_replay_state_fails_closed_and_keeps_the_old_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let remote = remote_policy(&public_key(&key));

    let original = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    let original = make_index(original, &key, now)?;
    record_state(dir.path(), &remote, &original, now)?;
    let before = load_state(dir.path(), &remote)?.expect("state");

    let mut oversized = body_for(&key, now, 8, RemoteTier::Libraries, Vec::new());
    oversized.compatibility.features = (0..super::schema::MAX_FEATURES)
        .map(|index| {
            format!(
                "{index:04}{}",
                "a".repeat(super::schema::MAX_FEATURE_BYTES - 4)
            )
        })
        .collect();
    let oversized = make_index(oversized, &key, now)?;
    let err = record_state(dir.path(), &remote, &oversized, now)
        .expect_err("an oversized replay record must fail closed");
    assert!(
        format!("{err:#}").contains("cap"),
        "unexpected error: {err:#}"
    );

    let after = load_state(dir.path(), &remote)?.expect("previous state");
    assert_eq!(after.sequence, 7);
    assert_eq!(after.body_sha256, before.body_sha256);
    Ok(())
}

#[test]
fn replaying_the_same_index_preserves_its_original_fetch_time() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let remote = remote_policy(&public_key(&key));
    let body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;

    record_state(dir.path(), &remote, &index, now)?;
    record_state(dir.path(), &remote, &index, now + 60)?;
    let saved = load_state(dir.path(), &remote)?.expect("replay state");
    assert_eq!(saved.fetched_at, now);
    assert_eq!(saved.body_sha256, index.pointer().body_sha256);
    Ok(())
}

#[test]
fn replay_state_serializes_concurrent_writers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let remote = remote_policy(&public_key(&key));

    let mut a = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    a.publisher.ci_job = "ci/a".to_string();
    let pa = make_index(a, &key, now)?;
    let mut b = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    b.publisher.ci_job = "ci/b".to_string();
    let pb = make_index(b, &key, now)?;

    let barrier = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let one = scope.spawn(|| {
            barrier.wait();
            record_state(dir.path(), &remote, &pa, now)
        });
        let two = scope.spawn(|| {
            barrier.wait();
            record_state(dir.path(), &remote, &pb, now)
        });
        (one.join().unwrap(), two.join().unwrap())
    });
    assert!(
        first.is_ok() != second.is_ok(),
        "exactly one writer wins a sequence: {first:?} / {second:?}"
    );
    let loaded = load_state(dir.path(), &remote)?.expect("state");
    let winner = if first.is_ok() { &pa } else { &pb };
    assert_eq!(loaded.body_sha256, winner.pointer().body_sha256);
    Ok(())
}

#[test]
fn status_reports_the_last_verified_index_and_compatibility() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let public = public_key(&key);
    let remote = remote_policy(&public);
    let local = LocalEnvironment::gather()?;
    let mut body = body_for(&key, now, 19, RemoteTier::Libraries, Vec::new());
    body.compatibility = Compatibility::from_local(&local, &[])?;
    let index = make_index(body, &key, now)?;
    record_state(dir.path(), &remote, &index, now)?;

    let status = state::status_at(dir.path(), endpoint_of(&remote), &public)?.expect("status");
    assert_eq!(status.sequence, 19);
    assert_eq!(status.key_id, remote.key_id.clone().unwrap());
    assert!(status.mismatches.is_empty(), "{:?}", status.mismatches);
    Ok(())
}

#[test]
fn replay_state_identity_is_the_full_key_not_the_display_id() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(41);
    let public = public_key(&key);
    let remote = remote_policy(&public);
    let url = endpoint_of(&remote);
    let index = make_index(
        body_for(&key, now, 5, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;

    let full = state::state_id(url, &public)?;
    let display =
        sha256_hex(format!("{url}\0{}", remote.key_id.as_deref().expect("key id")).as_bytes());
    assert_ne!(
        full, display,
        "the replay state identity must not reuse the 16-hex display id"
    );
    assert_eq!(
        full,
        state::endpoint_id(&remote)?,
        "the cache and a full-key replay state share the endpoint identity"
    );

    record_state(dir.path(), &remote, &index, now)?;
    assert_eq!(load_state(dir.path(), &remote)?.expect("state").sequence, 5);

    // A record at the pre-upgrade display-id path is still read, so an
    // upgrade cannot accept an older sequence the previous binary rejected.
    let state_dir = dir.path().join(STATE_DIR);
    fs::rename(
        state_dir.join(format!("{full}.json")),
        state_dir.join(format!("{display}.json")),
    )?;
    assert_eq!(
        load_state(dir.path(), &remote)?
            .expect("the legacy watermark must survive the upgrade")
            .sequence,
        5
    );
    let newer = make_index(
        body_for(&key, now, 6, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(dir.path(), &remote, &newer, now)?;
    assert_eq!(load_state(dir.path(), &remote)?.expect("state").sequence, 6);
    assert!(
        state_dir.join(format!("{full}.json")).is_file(),
        "the next accepted pointer is written under the full-key identity"
    );
    Ok(())
}

#[test]
fn rotation_does_not_inherit_replay_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let old_key = signing_key(42);
    let new_key = signing_key(43);
    let old_remote = remote_policy(&public_key(&old_key));
    let new_remote = remote_policy(&public_key(&new_key));

    let high = make_index(
        body_for(&old_key, now, 50, RemoteTier::Libraries, Vec::new()),
        &old_key,
        now,
    )?;
    record_state(dir.path(), &old_remote, &high, now)?;

    assert!(
        load_state(dir.path(), &new_remote)?.is_none(),
        "a rotated key must start from a fresh sequence, not inherit the old watermark"
    );
    let low = make_index(
        body_for(&new_key, now, 1, RemoteTier::Libraries, Vec::new()),
        &new_key,
        now,
    )?;
    record_state(dir.path(), &new_remote, &low, now)?;
    assert_eq!(
        load_state(dir.path(), &new_remote)?
            .expect("new key state")
            .sequence,
        1
    );
    assert_eq!(
        load_state(dir.path(), &old_remote)?
            .expect("old key state")
            .sequence,
        50
    );
    Ok(())
}

#[test]
fn mixed_version_replay_keeps_the_highest_legacy_and_full_key_watermark() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let donor = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(61);
    let remote = remote_policy(&public_key(&key));

    let canonical = make_index(
        body_for(&key, now, 9, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(dir.path(), &remote, &canonical, now)?;

    // A downgrade accepts 12 and writes only the legacy display-id record.
    let legacy_high = make_index(
        body_for(&key, now, 12, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(donor.path(), &remote, &legacy_high, now)?;
    fs::copy(
        legacy_state_path(donor.path(), &remote),
        legacy_state_path(dir.path(), &remote),
    )?;

    assert_eq!(
        load_state(dir.path(), &remote)?
            .expect("highest authenticated state")
            .sequence,
        12
    );
    let stale = make_index(
        body_for(&key, now, 10, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    assert!(
        record_state(dir.path(), &remote, &stale, now).is_err(),
        "the lower full-key record must not mask the legacy watermark"
    );

    // The next accepted pointer migrates both records forward.
    let newer = make_index(
        body_for(&key, now, 13, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(dir.path(), &remote, &newer, now)?;
    let canonical: state::RemoteState =
        serde_json::from_slice(&fs::read(canonical_state_path(dir.path(), &remote)?)?)?;
    let legacy: state::RemoteState =
        serde_json::from_slice(&fs::read(legacy_state_path(dir.path(), &remote))?)?;
    assert_eq!(canonical.sequence, 13);
    assert_eq!(legacy.sequence, 13);
    assert!(canonical.fingerprint.is_some());
    assert!(
        legacy.fingerprint.is_none(),
        "old binaries must still parse it"
    );
    Ok(())
}

#[test]
fn same_sequence_conflict_prefers_the_full_key_record_and_refuses_the_other_body() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let donor = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(62);
    let remote = remote_policy(&public_key(&key));

    let mut canonical_body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    canonical_body.publisher.ci_job = "ci/canonical".to_string();
    let canonical = make_index(canonical_body, &key, now)?;
    record_state(dir.path(), &remote, &canonical, now)?;

    let mut legacy_body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    legacy_body.publisher.ci_job = "ci/legacy".to_string();
    let legacy = make_index(legacy_body, &key, now)?;
    record_state(donor.path(), &remote, &legacy, now)?;
    fs::copy(
        legacy_state_path(donor.path(), &remote),
        legacy_state_path(dir.path(), &remote),
    )?;

    let loaded = load_state(dir.path(), &remote)?.expect("resolved state");
    assert_eq!(loaded.body_sha256, canonical.pointer().body_sha256);
    assert!(
        record_state(dir.path(), &remote, &legacy, now).is_err(),
        "the losing same-sequence body stays refused"
    );
    Ok(())
}

#[test]
fn same_sequence_conflict_keeps_a_fingerprintless_canonical_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let donor = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(64);
    let remote = remote_policy(&public_key(&key));

    let mut canonical_body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    canonical_body.publisher.ci_job = "ci/canonical".to_string();
    let canonical = make_index(canonical_body, &key, now)?;
    record_state(dir.path(), &remote, &canonical, now)?;

    // Model a canonical record written before the fingerprint field existed.
    let canonical_path = canonical_state_path(dir.path(), &remote)?;
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&canonical_path)?)?;
    value
        .as_object_mut()
        .expect("state object")
        .remove("fingerprint");
    fs::write(&canonical_path, serde_json::to_vec_pretty(&value)?)?;

    // The legacy mirror carries a different body at the same sequence and a
    // newer fetch time.
    let mut legacy_body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    legacy_body.publisher.ci_job = "ci/legacy".to_string();
    let legacy = make_index(legacy_body, &key, now)?;
    record_state(donor.path(), &remote, &legacy, now + 10)?;
    fs::copy(
        legacy_state_path(donor.path(), &remote),
        legacy_state_path(dir.path(), &remote),
    )?;

    let loaded = load_state(dir.path(), &remote)?.expect("resolved state");
    assert_eq!(loaded.body_sha256, canonical.pointer().body_sha256);
    assert_eq!(loaded.fetched_at, now);
    assert!(
        record_state(dir.path(), &remote, &legacy, now + 10).is_err(),
        "the losing same-sequence body stays refused"
    );
    Ok(())
}

#[test]
fn fingerprint_status_resolves_duplicate_records_to_the_highest_sequence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let donor = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(63);
    let public = public_key(&key);
    let remote = remote_policy(&public);
    let fingerprint = publisher_fingerprint(&public)?;

    let lower = make_index(
        body_for(&key, now, 4, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(dir.path(), &remote, &lower, now)?;
    let higher = make_index(
        body_for(&key, now, 11, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(donor.path(), &remote, &higher, now)?;
    fs::copy(
        legacy_state_path(donor.path(), &remote),
        legacy_state_path(dir.path(), &remote),
    )?;

    let mut pinned = remote.clone();
    pinned.publisher_key = None;
    pinned.key_id = None;
    pinned.publisher_key_fingerprint = Some(fingerprint);
    pinned.publisher_key_fingerprints = Vec::new();

    let status = state::status_fingerprint_at(dir.path(), &pinned)?.expect("resolved status");
    assert_eq!(status.sequence, 11);
    assert_eq!(status.key_id, crate::settings::remote_key_id(&public)?);
    Ok(())
}

#[test]
fn fingerprint_only_status_reads_the_local_watermark() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(51);
    let public = public_key(&key);
    let mut remote = remote_policy(&public);
    let index = make_index(
        body_for(&key, now, 12, RemoteTier::Libraries, Vec::new()),
        &key,
        now,
    )?;
    record_state(dir.path(), &remote, &index, now)?;

    let fingerprint = publisher_fingerprint(&public)?;
    remote.publisher_key = None;
    remote.key_id = None;
    remote.publisher_key_fingerprint = Some(fingerprint.clone());
    remote.publisher_key_fingerprints = vec![fingerprint];
    let status = state::status_fingerprint_at(dir.path(), &remote)?
        .expect("the cached watermark is visible through a fingerprint pin");
    assert_eq!(status.sequence, 12);
    assert_eq!(status.key_id, crate::settings::remote_key_id(&public)?);
    Ok(())
}
