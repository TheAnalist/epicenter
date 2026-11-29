use super::super::*;
use super::support::*;
use crate::settings::RemoteTier;
use anyhow::Result;

#[test]
fn replay_state_rejects_rollback_and_equivocation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let public = public_key(&key);
    let remote = remote_policy(&public);

    let body = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    state::record_state_at(dir.path(), &remote, &index, now)?;
    let loaded = state::load_state_at(dir.path(), &remote)?.expect("state");
    assert_eq!(loaded.sequence, 7);

    let older = body_for(&key, now, 6, RemoteTier::Libraries, Vec::new());
    let older_index = make_index(older, &key, now)?;
    assert!(state::record_state_at(dir.path(), &remote, &older_index, now).is_err());

    let mut alternate = body_for(&key, now, 7, RemoteTier::Libraries, Vec::new());
    alternate.publisher.ci_job = "ci/other".to_string();
    let alternate_index = make_index(alternate, &key, now)?;
    assert!(state::record_state_at(dir.path(), &remote, &alternate_index, now).is_err());

    let newer = body_for(&key, now, 8, RemoteTier::Libraries, Vec::new());
    let newer_index = make_index(newer, &key, now)?;
    state::record_state_at(dir.path(), &remote, &newer_index, now)?;
    assert_eq!(
        state::load_state_at(dir.path(), &remote)?
            .expect("state")
            .sequence,
        8
    );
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
        body.endpoints = vec![policy.url.clone().expect("policy endpoint")];
        let index = make_index(body, key, now)?;
        state::record_state_at(dir.path(), policy, &index, now)?;
    }

    state::clear_state_at(dir.path(), &other_endpoint)?;
    assert!(state::load_state_at(dir.path(), &other_endpoint)?.is_none());
    for (policy, sequence) in [(&remote, 7), (&rotated_remote, 1)] {
        let saved = state::load_state_at(dir.path(), policy)?.expect("independent replay state");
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

    state::record_state_at(dir.path(), &remote, &index, now)?;
    let saved = state::load_state_at(dir.path(), &remote)?.expect("state at the expiry boundary");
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
    state::record_state_at(dir.path(), &remote, &original, now)?;
    let before = state::load_state_at(dir.path(), &remote)?.expect("state");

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
    let err = state::record_state_at(dir.path(), &remote, &oversized, now)
        .expect_err("an oversized replay record must fail closed");
    assert!(
        format!("{err:#}").contains("cap"),
        "unexpected error: {err:#}"
    );

    let after = state::load_state_at(dir.path(), &remote)?.expect("previous state");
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

    state::record_state_at(dir.path(), &remote, &index, now)?;
    state::record_state_at(dir.path(), &remote, &index, now + 60)?;
    let saved = state::load_state_at(dir.path(), &remote)?.expect("replay state");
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
            state::record_state_at(dir.path(), &remote, &pa, now)
        });
        let two = scope.spawn(|| {
            barrier.wait();
            state::record_state_at(dir.path(), &remote, &pb, now)
        });
        (one.join().unwrap(), two.join().unwrap())
    });
    assert!(
        first.is_ok() != second.is_ok(),
        "exactly one writer wins a sequence: {first:?} / {second:?}"
    );
    let loaded = state::load_state_at(dir.path(), &remote)?.expect("state");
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
    state::record_state_at(dir.path(), &remote, &index, now)?;

    let status = state::status_at(dir.path(), &remote)?.expect("status");
    assert_eq!(status.sequence, 19);
    assert_eq!(status.key_id, remote.key_id.clone().unwrap());
    assert!(status.mismatches.is_empty(), "{:?}", status.mismatches);
    Ok(())
}
