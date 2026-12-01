use super::super::*;
use super::support::*;
use crate::settings;
use crate::settings::RemoteTier;
use anyhow::Result;
use std::fs;

#[test]
fn reader_does_not_import_when_replay_state_cannot_be_recorded() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(25);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;

    // The advisory pre-check does not take the lock, so the fetch reaches the
    // accepted-state transaction. A directory at the lock path makes durable
    // state recording fail there, before any unit can be imported.
    let lock_path = replay_lock_path(state.path(), &policy)?;
    fs::create_dir_all(lock_path.parent().expect("lock parent"))?;
    fs::create_dir(&lock_path)?;

    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;

    assert_eq!(report.imported, 0);
    let reason = report.fallback.as_deref().expect("a fallback reason");
    assert!(reason.contains("lock"), "unexpected reason: {reason}");
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    assert!(state::load_state_at(state.path(), ENDPOINT, &public_key(&key))?.is_none());

    // Removing only the obstruction lets the same request import.
    fs::remove_dir(&lock_path)?;
    let retry = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(retry.imported, 1, "{:?}", retry.fallback);
    assert!(retry.fallback.is_none());
    Ok(())
}

#[test]
fn older_concurrent_fetch_cannot_import_after_newer_sequence_is_accepted() -> Result<()> {
    use std::sync::Mutex;
    use std::sync::mpsc;
    use std::time::Duration;

    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(26);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _older_index) =
        prepared_source_at(&key, now, 8, RemoteTier::Libraries, &local, |root| {
            Ok(vec![lib_unit(root)?])
        })?;
    let dir_source = DirSource::new(source.path());
    let (reached_tx, reached_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let paused = PausedBlobSource {
        inner: &dir_source,
        reached: &reached_tx,
        release: &release_rx,
        paused: std::sync::atomic::AtomicBool::new(false),
    };

    let newer_body = body_for_local(&key, now, 9, RemoteTier::Libraries, Vec::new(), &local);
    let newer_index = make_index(newer_body, &key, now)?;

    let report = std::thread::scope(|scope| -> Result<FetchReport> {
        let handle = scope.spawn(|| {
            fetch_and_import(&FetchRequest {
                remote: &policy,
                source: &paused,
                store_root: store.path(),
                state_root: Some(state.path()),
                packages: None,
                selector: None,
                layout: None,
                profile: None,
                unit_filter: None,
                local: Some(&local),
                generation: Some(&generation),
                now,
                dry_run: false,
            })
        });

        // The older fetch has passed pointer verification and the advisory
        // pre-check and is paused before importing.
        if let Err(err) = reached_rx.recv_timeout(Duration::from_secs(10)) {
            let _ = release_tx.send(());
            let _ = handle.join();
            return Err(anyhow::anyhow!(
                "older fetch did not reach blob import: {err}"
            ));
        }
        let accepted =
            state::record_state_at(state.path(), ENDPOINT, &public_key(&key), &newer_index, now);
        let _ = release_tx.send(());
        let report = handle
            .join()
            .map_err(|_| anyhow::anyhow!("older fetch panicked"))??;
        accepted?;
        Ok(report)
    })?;

    assert_eq!(report.imported, 0, "{report:?}");
    assert!(
        report
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("rolled back")),
        "{report:?}"
    );
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    assert_eq!(
        state::load_state_at(state.path(), ENDPOINT, &public_key(&key))?
            .expect("accepted sequence")
            .sequence,
        9
    );
    Ok(())
}

#[test]
fn reader_keeps_the_watermark_ahead_when_import_fails() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(27);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) =
        prepared_source_at(&key, now, 8, RemoteTier::Libraries, &local, |root| {
            Ok(vec![lib_unit(root)?])
        })?;

    // A conflicting regular file at the final unit path makes the content
    // import fail after the accepted sequence has been recorded.
    let units = crate::vault::units_dir(store.path(), &generation);
    fs::create_dir_all(&units)?;
    fs::write(units.join("demo-0011223344556677"), b"not a directory")?;

    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;

    assert_eq!(report.imported, 0, "{report:?}");
    assert!(
        report
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("import failed")),
        "{report:?}"
    );
    assert!(crate::vault::stored_units(store.path())?.is_empty());

    assert_eq!(
        state::load_state_at(state.path(), ENDPOINT, &public_key(&key))?
            .expect("watermark survives an import failure")
            .sequence,
        8
    );

    let older_body = body_for_local(&key, now, 7, RemoteTier::Libraries, Vec::new(), &local);
    let older_index = make_index(older_body, &key, now)?;
    let mut applied = false;
    let result = state::with_accepted_state(
        state.path(),
        ENDPOINT,
        &public_key(&key),
        &older_index,
        now,
        || {
            applied = true;
            Ok(())
        },
    );
    assert!(result.is_err(), "the older sequence must stay rejected");
    assert!(!applied, "rejected content must never run");
    Ok(())
}

#[test]
fn reader_imports_and_restores_verified_units() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let view = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(11);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1, "{:?}", report.fallback);
    assert!(report.fallback.is_none());
    assert!(report.cache_store.is_none());

    let reports = crate::vault::verify(store.path())?;
    assert!(
        reports.iter().all(|report| report.problems.is_empty()),
        "{:?}",
        reports
            .iter()
            .flat_map(|report| report.problems.iter())
            .collect::<Vec<_>>()
    );
    let restore = crate::vault::restore(view.path(), store.path(), None, None, false)?;
    assert_eq!(restore.errors, 0);
    assert_eq!(restore.fatal_errors, 0);
    assert_eq!(
        fs::read(view.path().join("debug/deps/libdemo.rlib"))?,
        b"artifact bytes"
    );
    Ok(())
}

#[test]
fn restore_skips_units_imported_under_a_revoked_key() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let view = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(30);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1, "{:?}", report.fallback);

    let pinned = policy.key_id.clone().expect("policy key id");
    let first = crate::vault::restore_with(
        view.path(),
        store.path(),
        None,
        None,
        None,
        None,
        None,
        false,
        crate::settings::LinkPolicy::Copy,
        Some(&pinned),
        &[],
    )?;
    assert_eq!(first.units_linked, 1);
    assert_eq!(first.units_revoked, 0);
    let manifest = crate::vault::load_manifest(store.path(), &generation)?.expect("manifest");
    let unit = manifest.units.first().expect("imported unit");
    let file = unit
        .files
        .iter()
        .find(|file| file.role == "artifact")
        .expect("artifact file");
    let artifact = view.path().join(&unit.profile).join(&file.dest);
    assert!(artifact.is_file(), "the first restore seeds the artifact");

    let second = crate::vault::restore_with(
        view.path(),
        store.path(),
        None,
        None,
        None,
        None,
        None,
        false,
        crate::settings::LinkPolicy::Copy,
        Some("ed25519:ffffffffffffffff"),
        &[],
    )?;
    assert_eq!(second.units_linked, 0);
    assert_eq!(second.units_revoked, 1);
    assert!(
        !artifact.exists(),
        "the revoked artifact is removed from the reused view"
    );
    Ok(())
}

#[test]
fn reader_tier_filter_skips_executable_units() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(12);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Full, &local, |root| {
        Ok(vec![lib_unit(root)?, build_unit(root)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1);
    let stored = crate::vault::stored_units(store.path())?;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].entry.name, "demo-0011223344556677");
    Ok(())
}

#[test]
fn reader_profile_filter_is_a_miss_not_an_error() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(13);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        let mut unit = lib_unit(root)?;
        unit.profile = "release".to_string();
        Ok(vec![unit])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: Some("debug"),
        unit_filter: None,
        local: Some(&local),
        generation: Some("generation"),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.candidates, 0);
    assert_eq!(report.imported, 0);
    assert!(report.fallback.is_none());
    Ok(())
}

#[test]
fn reader_offline_reuses_a_valid_cached_index() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(14);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let dir_source = DirSource::new(source.path());
    let online = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &dir_source,
        store_root: first.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(online.imported, 1);
    let offline = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &FailingSource,
        store_root: second.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert!(offline.offline);
    assert_eq!(offline.imported, 1, "{:?}", offline.fallback);
    assert!(offline.fallback.is_none());
    Ok(())
}

#[test]
fn reader_rejects_a_tampered_pointer_without_importing() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(15);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let pointer = fs::read(source.path().join(INDEX_FILE))?;
    let mut tampered = pointer.clone();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    fs::write(source.path().join(INDEX_FILE), tampered)?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some("generation"),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 0);
    assert!(report.warning.is_some());
    assert!(report.fallback.is_some());
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    Ok(())
}

#[test]
fn reader_rejects_an_index_below_the_minimum_sequence() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(31);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let public = public_key(&key);
    let mut policy = policy_at(&public, cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) =
        prepared_source_at(&key, now, 1, RemoteTier::Libraries, &local, |root| {
            Ok(vec![lib_unit(root)?])
        })?;

    // A fresh reader has no watermark; the floor alone rejects the replay.
    policy.min_sequence = Some(5);
    let rejected = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(rejected.imported, 0, "{rejected:?}");
    assert!(
        rejected
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("minimum sequence")),
        "{rejected:?}"
    );
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    assert!(state::load_state_at(state.path(), ENDPOINT, &public)?.is_none());

    // The same index is accepted once it meets the configured floor.
    policy.min_sequence = Some(1);
    let accepted = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(accepted.imported, 1, "{:?}", accepted.fallback);
    Ok(())
}

#[test]
fn reader_accepts_a_matching_fingerprint_pin() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(32);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let public = public_key(&key);
    let mut policy = policy_at(&public, cache.path());
    policy.publisher_key = None;
    policy.key_id = None;
    policy.publisher_key_fingerprint = Some(publisher_fingerprint(&public)?);
    let generation = crate::vault::parity_key()?;
    let (source, index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;

    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1, "{:?}", report.fallback);
    assert_eq!(report.key_id, index.pointer().key_id);
    assert_eq!(report.key_id, crate::settings::remote_key_id(&public)?);
    Ok(())
}

#[test]
fn reader_rejects_a_substituted_publisher_key_under_a_fingerprint_pin() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let trusted = signing_key(33);
    let attacker = signing_key(34);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let trusted_public = public_key(&trusted);
    let mut policy = policy_at(&trusted_public, cache.path());
    policy.publisher_key = None;
    policy.key_id = None;
    policy.publisher_key_fingerprint = Some(publisher_fingerprint(&trusted_public)?);
    let generation = crate::vault::parity_key()?;
    // The bucket serves an index signed by a different key; the fingerprint
    // pin must reject it before the signature is even considered.
    let (source, _index) =
        prepared_source(&attacker, now, RemoteTier::Libraries, &local, |root| {
            Ok(vec![lib_unit(root)?])
        })?;

    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 0, "{report:?}");
    assert!(
        report
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("fingerprint")),
        "{report:?}"
    );
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    Ok(())
}

#[test]
fn reader_rejects_a_pointer_without_its_public_key_under_a_fingerprint_pin() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(35);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let public = public_key(&key);
    let mut policy = policy_at(&public, cache.path());
    policy.publisher_key = None;
    policy.key_id = None;
    policy.publisher_key_fingerprint = Some(publisher_fingerprint(&public)?);
    let generation = crate::vault::parity_key()?;
    let (source, index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;

    // Rewrite the pointer in the pre-embedded-key format: the signature is
    // valid, but a fingerprint pin has nothing to compare against.
    let mut pointer = index.pointer().clone();
    pointer.public_key.clear();
    pointer.sign(&key)?;
    fs::write(
        source.path().join(INDEX_FILE),
        serde_json::to_vec(&pointer)?,
    )?;

    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 0, "{report:?}");
    assert!(
        report
            .warning
            .as_deref()
            .is_some_and(|warning| warning.contains("public key")),
        "{report:?}"
    );
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn reader_uses_the_cache_store_when_the_main_store_is_read_only() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let view = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(16);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o555))?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    });
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o755))?;
    let report = report?;
    let cache_store = report.cache_store.expect("read-only main store uses cache");
    assert_eq!(report.imported, 1, "{:?}", report.fallback);
    let stored = crate::vault::stored_units(&cache_store)?;
    assert_eq!(stored.len(), 1);
    let restore = crate::vault::restore(view.path(), &cache_store, None, None, false)?;
    assert_eq!(restore.errors, 0);
    assert_eq!(
        fs::read(view.path().join("debug/deps/libdemo.rlib"))?,
        b"artifact bytes"
    );
    Ok(())
}

#[test]
fn reader_lock_filter_requires_the_matching_source() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(17);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let lock_path = cache.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB\"\n",
    )?;
    let lock = crate::lockfile::LockIndex::parse(&lock_path).expect("lock parses");
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: Some(&lock),
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some("generation"),
        now,
        dry_run: true,
    })?;
    assert_eq!(report.candidates, 1);
    assert!(report.fallback.is_none());
    Ok(())
}

#[test]
fn mixed_layout_indexes_are_accepted_and_filtered_per_unit() -> Result<()> {
    let key = signing_key(18);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let source = tempfile::tempdir()?;
    let unit = lib_unit(source.path())?;
    let mut body = body_for_local(&key, now, 1, RemoteTier::Libraries, vec![unit], &local);
    body.compatibility.layout = "mixed".to_string();
    body.validate_for_local(RemoteTier::Libraries, &local)?;
    Ok(())
}

#[test]
fn reader_preserves_compressed_blobs_and_verify_is_clean() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let view = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(19);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let artifact = vec![b'x'; 64 * 1024];
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit_with(root, &artifact)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1, "{:?}", report.fallback);
    let stored = crate::vault::stored_units(store.path())?;
    let artifact = stored[0]
        .entry
        .files
        .iter()
        .find(|file| file.path == "deps/libdemo.rlib")
        .expect("artifact");
    assert!(artifact.object.is_some(), "large artifact is a gzip object");
    let reports = crate::vault::verify(store.path())?;
    assert!(
        reports.iter().all(|report| report.problems.is_empty()),
        "{:?}",
        reports
            .iter()
            .flat_map(|report| report.problems.iter())
            .collect::<Vec<_>>()
    );
    let restore = crate::vault::restore(view.path(), store.path(), None, None, false)?;
    assert_eq!(restore.errors, 0);
    assert_eq!(
        fs::read(view.path().join("debug/deps/libdemo.rlib"))?.len(),
        64 * 1024
    );
    Ok(())
}

#[test]
fn reader_dry_run_writes_nothing() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(20);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some("generation"),
        now,
        dry_run: true,
    })?;
    assert_eq!(report.candidates, 1);
    assert_eq!(report.imported, 0);
    assert!(report.fallback.is_none());
    assert!(!super::cache::endpoint_root(&policy)?.exists());
    assert!(crate::vault::stored_units(store.path())?.is_empty());
    Ok(())
}

#[test]
fn reader_rejects_a_poisoned_cached_blob() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(21);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let dir_source = DirSource::new(source.path());
    let online = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &dir_source,
        store_root: first.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(online.imported, 1);
    let blob = &index.body().units[0].files[0].blob;
    let cached = super::cache::endpoint_root(&policy)?
        .join(BLOBS_DIR)
        .join(blob);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cached, fs::Permissions::from_mode(0o644))?;
    }
    fs::write(&cached, b"poison")?;
    let offline = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &FailingSource,
        store_root: second.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(offline.imported, 0);
    assert!(offline.fallback.is_some());
    assert!(crate::vault::stored_units(second.path())?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn reader_copies_across_filesystems() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let shm = std::path::Path::new("/dev/shm");
    if !shm.is_dir() {
        return Ok(());
    }
    let cache = match tempfile::Builder::new()
        .prefix("epicenter-remote-")
        .tempdir_in(shm)
    {
        Ok(dir) => dir,
        // A read-only or inaccessible /dev/shm is an unavailable prerequisite,
        // not a failure of the code under test.
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::ReadOnlyFilesystem
                    | std::io::ErrorKind::NotFound
            ) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err.into()),
    };
    let store = tempfile::tempdir()?;
    if fs::metadata(cache.path())?.dev() == fs::metadata(store.path())?.dev() {
        return Ok(());
    }
    let state = tempfile::tempdir()?;
    let key = signing_key(22);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let report = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &DirSource::new(source.path()),
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(report.imported, 1, "{:?}", report.fallback);
    assert_eq!(crate::vault::stored_units(store.path())?.len(), 1);
    Ok(())
}

struct NoBlobSource<'a> {
    inner: &'a DirSource,
}

impl RemoteSource for NoBlobSource<'_> {
    fn fetch_pointer(&self) -> Result<Vec<u8>> {
        self.inner.fetch_pointer()
    }

    fn fetch_body(&self, sha256: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.inner.fetch_body(sha256, max_bytes)
    }

    fn fetch_blob(
        &self,
        _sha256: &str,
        _max_bytes: u64,
        _out: &mut dyn std::io::Write,
    ) -> Result<()> {
        anyhow::bail!("a warm generation must not fetch blobs")
    }
}

#[test]
fn reader_skips_blobs_when_the_generation_is_already_present() -> Result<()> {
    let cache = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let key = signing_key(23);
    let local = LocalEnvironment::gather()?;
    let now = now_secs();
    let policy = policy_at(&public_key(&key), cache.path());
    let generation = crate::vault::parity_key()?;
    let (source, _index) = prepared_source(&key, now, RemoteTier::Libraries, &local, |root| {
        Ok(vec![lib_unit(root)?])
    })?;
    let dir_source = DirSource::new(source.path());
    assert_eq!(
        fetch_and_import(&FetchRequest {
            remote: &policy,
            source: &dir_source,
            store_root: store.path(),
            state_root: Some(state.path()),
            packages: None,
            selector: None,
            layout: None,
            profile: None,
            unit_filter: None,
            local: Some(&local),
            generation: Some(&generation),
            now,
            dry_run: false,
        })?
        .imported,
        1
    );
    // The warm path must not depend on cached blobs either.
    let endpoint = crate::remote::cache::endpoint_root(&policy)?;
    let blobs = endpoint.join(BLOBS_DIR);
    if blobs.is_dir() {
        fs::remove_dir_all(&blobs)?;
    }
    let warm = fetch_and_import(&FetchRequest {
        remote: &policy,
        source: &NoBlobSource { inner: &dir_source },
        store_root: store.path(),
        state_root: Some(state.path()),
        packages: None,
        selector: None,
        layout: None,
        profile: None,
        unit_filter: None,
        local: Some(&local),
        generation: Some(&generation),
        now,
        dry_run: false,
    })?;
    assert_eq!(warm.imported, 0);
    assert_eq!(warm.skipped, 1);
    assert!(warm.fallback.is_none(), "{:?}", warm.fallback);
    Ok(())
}

#[cfg(unix)]
#[test]
fn reader_rejects_symlinked_cache_roots() -> Result<()> {
    use std::os::unix::fs::symlink;
    let key = signing_key(24);
    let public = public_key(&key);
    let store = tempfile::tempdir()?;
    let state = tempfile::tempdir()?;
    let now = now_secs();

    let case = |policy: &settings::RemotePolicy| {
        fetch_and_import(&FetchRequest {
            remote: policy,
            source: &FailingSource,
            store_root: store.path(),
            state_root: Some(state.path()),
            packages: None,
            selector: None,
            layout: None,
            profile: None,
            unit_filter: None,
            local: None,
            generation: Some("generation"),
            now,
            dry_run: false,
        })
    };

    // Symlinked cache root.
    let base = tempfile::tempdir()?;
    let victim = tempfile::tempdir()?;
    let cache = base.path().join("cache");
    symlink(victim.path(), &cache)?;
    let policy = policy_at(&public, &cache);
    assert!(case(&policy).is_err());

    // Symlinked endpoint.
    let cache = tempfile::tempdir()?;
    let policy = policy_at(&public, cache.path());
    let endpoint = super::cache::endpoint_root(&policy)?;
    fs::create_dir_all(cache.path())?;
    symlink(victim.path(), &endpoint)?;
    assert!(case(&policy).is_err());

    // Symlinked cache store.
    let cache = tempfile::tempdir()?;
    let policy = policy_at(&public, cache.path());
    let endpoint = super::cache::endpoint_root(&policy)?;
    fs::create_dir_all(&endpoint)?;
    symlink(victim.path(), endpoint.join("store"))?;
    assert!(case(&policy).is_err());
    Ok(())
}
