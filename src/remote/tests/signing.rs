use super::super::*;
use super::support::*;
use crate::settings;
use crate::settings::RemoteTier;
use anyhow::Result;

#[test]
fn index_round_trip_is_canonical_and_verified() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let body = body_for(&key, now, 3, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    assert_eq!(index.body().canonical_bytes()?, index.body_bytes());
    write_index_tree(dir.path(), &index)?;
    assert!(dir.path().join(PUBLISHER_FILE).is_file());

    let verified = read_index_tree(
        dir.path(),
        &public_key(&key),
        RemoteTier::Libraries,
        ENDPOINT,
        now,
    )?;
    assert_eq!(verified.pointer().sequence, 3);
    assert_eq!(verified.body().tier, RemoteTier::Libraries);
    assert_eq!(verified.body_bytes(), index.body_bytes());
    assert!(index.pointer().signature.len() == 128);
    Ok(())
}

#[test]
fn an_index_is_only_valid_at_the_endpoint_it_names() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let body = body_for(&key, now, 21, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    write_index_tree(dir.path(), &index)?;
    let pinned = public_key(&key);

    // Accepted at the signed endpoint, including its trailing-slash spelling.
    assert!(read_index_tree(dir.path(), &pinned, RemoteTier::Libraries, ENDPOINT, now).is_ok());
    let slash = format!("{ENDPOINT}/");
    assert!(read_index_tree(dir.path(), &pinned, RemoteTier::Libraries, &slash, now).is_ok());

    // The same key can sign another prefix, but this index must not verify
    // there: serving it at a different endpoint is a cross-prefix replay.
    let other = "https://cache.example/other-root";
    let err = read_index_tree(dir.path(), &pinned, RemoteTier::Libraries, other, now)
        .expect_err("cross-prefix replay must fail");
    assert!(format!("{err:#}").contains("signed for"), "{err:#}");
    Ok(())
}

#[test]
fn an_index_without_an_endpoint_is_refused() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);

    let mut body = body_for(&key, now, 22, RemoteTier::Libraries, Vec::new());
    body.endpoints.clear();
    let err = make_index(body, &key, now).expect_err("an unbound index must not be signed");
    assert!(format!("{err:#}").contains("signed endpoint"), "{err:#}");

    // A body written by an older publisher has no `endpoints` field at all.
    let mut legacy = body_for(&key, now, 23, RemoteTier::Libraries, Vec::new());
    legacy.endpoints.clear();
    let bytes = serde_json::to_vec(&legacy)?;
    assert!(
        !bytes.windows(9).any(|window| window == b"endpoints"),
        "the empty list serializes as absent"
    );
    let parsed: IndexBody = serde_json::from_slice(&bytes)?;
    assert!(parsed.endpoints.is_empty());
    let err = parsed
        .validate_shape()
        .expect_err("an unbound body must be refused");
    assert!(format!("{err:#}").contains("signed endpoint"), "{err:#}");
    Ok(())
}

#[test]
fn endpoint_binding_rejects_duplicates_and_bad_urls() {
    let now = now_secs();
    let key = signing_key(7);
    let mut body = body_for(&key, now, 24, RemoteTier::Libraries, Vec::new());

    body.endpoints = vec![ENDPOINT.to_string(), format!("{ENDPOINT}/")];
    assert!(
        format!("{:#}", body.validate_shape().unwrap_err()).contains("duplicate"),
        "trailing-slash spellings are one endpoint"
    );

    body.endpoints = vec!["http://cache.example/root".to_string()];
    assert!(body.validate_shape().is_err(), "TLS is mandatory");

    body.endpoints = vec![
        ENDPOINT.to_string(),
        "https://cache.example/two".to_string(),
        "https://cache.example/three".to_string(),
    ];
    assert!(
        body.validate_shape().is_err(),
        "the endpoint list is bounded"
    );
}

#[test]
fn signature_and_pinned_key_are_enforced() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);
    let other = signing_key(8);
    let body = body_for(&key, now, 1, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    let pointer = index.pointer();
    pointer.verify(&public_key(&key), now)?;
    assert!(pointer.verify(&public_key(&other), now).is_err());

    let mut tampered = pointer.clone();
    tampered.sequence += 1;
    assert!(tampered.verify(&public_key(&key), now).is_err());

    let mut bad_signature = pointer.clone();
    bad_signature.signature = "00".repeat(64);
    assert!(bad_signature.verify(&public_key(&key), now).is_err());

    let mut wrong_id = pointer.clone();
    wrong_id.key_id = settings::remote_key_id(&public_key(&other))?;
    assert!(wrong_id.verify(&public_key(&key), now).is_err());
    Ok(())
}

#[test]
fn body_hash_size_and_canonical_form_are_enforced() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);
    let body = body_for(&key, now, 2, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, now)?;
    let pointer = index.pointer();
    let bytes = index.body_bytes();

    let mut flipped = bytes.to_vec();
    flipped[0] = b' ';
    assert!(verify_body(pointer, &flipped, now).is_err());

    let short = &bytes[..bytes.len() - 1];
    assert!(verify_body(pointer, short, now).is_err());

    let pretty = serde_json::to_vec_pretty(index.body())?;
    let mut pretty_pointer = pointer.clone();
    pretty_pointer.body_size = pretty.len() as u64;
    pretty_pointer.body_sha256 = sha256_hex(&pretty);
    let err = verify_body(&pretty_pointer, &pretty, now)
        .expect_err("a pretty-printed body must reach the canonical check");
    assert!(
        format!("{err:#}").contains("canonical form"),
        "unexpected error: {err:#}"
    );

    assert!(
        verify_index(
            bytes,
            bytes,
            &public_key(&key),
            RemoteTier::Libraries,
            ENDPOINT,
            now
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn expiry_future_clock_and_validity_cap_are_enforced() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);

    let mut stale = body_for(&key, now, 4, RemoteTier::Libraries, Vec::new());
    stale.created = now.saturating_sub(1_000);
    stale.expires = now.saturating_sub(1);
    stale.publisher.built_at = now.saturating_sub(500);
    let index = make_index(stale, &key, now.saturating_sub(500))?;
    let pointer = index.pointer();
    assert!(pointer.verify(&public_key(&key), now).is_err());
    assert!(
        pointer.verify_signature(&public_key(&key)).is_ok(),
        "a publisher may read the sequence from an expired index"
    );

    let future = now + MAX_CLOCK_SKEW_SECS + 100;
    let body = body_for(&key, future, 5, RemoteTier::Libraries, Vec::new());
    let index = make_index(body, &key, future)?;
    let pointer = index.pointer();
    assert!(pointer.verify(&public_key(&key), now).is_err());

    let mut future_publisher = body_for(&key, now, 5, RemoteTier::Libraries, Vec::new());
    future_publisher.publisher.built_at = now + MAX_CLOCK_SKEW_SECS + 1;
    assert!(make_index(future_publisher, &key, now).is_err());

    let mut too_long = body_for(&key, now, 6, RemoteTier::Libraries, Vec::new());
    too_long.expires = too_long.created + MAX_INDEX_VALIDITY_SECS + 1;
    assert!(too_long.validate_shape().is_err());
    Ok(())
}

#[test]
fn key_rotation_requires_a_new_pin() -> Result<()> {
    let now = now_secs();
    let old = signing_key(7);
    let new = signing_key(8);
    let old_body = body_for(&old, now, 7, RemoteTier::Libraries, Vec::new());
    let old_index = make_index(old_body, &old, now)?;
    let old_pointer = old_index.pointer();
    old_pointer.verify(&public_key(&old), now)?;
    assert!(old_pointer.verify(&public_key(&new), now).is_err());

    let new_body = body_for(&new, now, 8, RemoteTier::Libraries, Vec::new());
    let new_index = make_index(new_body, &new, now)?;
    let new_pointer = new_index.pointer();
    new_pointer.verify(&public_key(&new), now)?;
    assert!(new_pointer.verify(&public_key(&old), now).is_err());
    assert_ne!(
        settings::remote_key_id(&public_key(&old))?,
        settings::remote_key_id(&public_key(&new))?
    );
    Ok(())
}

#[test]
fn compatibility_mismatches_name_the_field() -> Result<()> {
    let local = local_environment();
    let compatibility = Compatibility::from_local(&local, &[])?;
    assert!(compatibility.compare_local(&local).is_empty());

    let mut other = local.clone();
    other.rustc.commit = "different".to_string();
    other.cargo_home = "/different/cargo".to_string();
    other.target = "aarch64-unknown-linux-gnu".to_string();
    let mismatches = compatibility.compare_local(&other);
    let fields: Vec<&str> = mismatches
        .iter()
        .map(|mismatch| mismatch.field.as_str())
        .collect();
    assert!(fields.contains(&"rustc commit"));
    assert!(fields.contains(&"cargo home"));
    assert!(fields.contains(&"target"));

    let mut unsorted = compatibility.clone();
    unsorted.profiles = vec!["release".to_string(), "debug".to_string()];
    assert!(unsorted.validate().is_err());

    let mut credential = compatibility.clone();
    credential.registry.index = "https://token@cache.example/index".to_string();
    assert!(credential.validate().is_err());

    let mut oversize = compatibility;
    oversize.features = vec!["x".repeat(super::schema::MAX_FEATURE_BYTES + 1)];
    assert!(oversize.validate().is_err());
    Ok(())
}

#[cfg(not(windows))]
#[test]
fn unix_path_key_keeps_backslash_distinct() {
    let local = local_environment();
    let mut compatibility = Compatibility::from_local(&local, &[]).unwrap();
    compatibility.cargo_home = "/srv/cache/team".to_string();

    let mut backslash = local;
    backslash.cargo_home = "/srv/cache\\team".to_string();
    let mismatches = compatibility.compare_local(&backslash);
    assert!(
        mismatches
            .iter()
            .any(|mismatch| mismatch.field == "cargo home"),
        "{mismatches:?}"
    );
}

#[test]
fn local_compatibility_gate_checks_the_machine_tuple() -> Result<()> {
    let local = local_environment();
    let now = now_secs();
    let key = signing_key(7);
    let mut body = body_for(&key, now, 20, RemoteTier::Libraries, Vec::new());
    body.compatibility = Compatibility::from_local(&local, &[])?;
    assert!(
        body.validate_for_local(RemoteTier::Libraries, &local)
            .is_ok()
    );

    let mut other = local;
    other.rustc.host = "aarch64-unknown-linux-gnu".to_string();
    other.target = "aarch64-unknown-linux-gnu".to_string();
    assert!(
        body.validate_for_local(RemoteTier::Libraries, &other)
            .is_err()
    );
    Ok(())
}

#[test]
fn publisher_metadata_rejects_control_characters_and_oversize_text() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);
    let mut body = body_for(&key, now, 21, RemoteTier::Libraries, Vec::new());
    body.publisher.notes = "\u{1b}[31mred".to_string();
    assert!(body.validate_shape().is_err());

    body.publisher.notes = "\u{202e}evil".to_string();
    assert!(body.validate_shape().is_err());

    body.publisher.notes.clear();
    body.publisher.ci_job = "https://token@ci.example/job".to_string();
    assert!(body.validate_shape().is_err());

    body.publisher.ci_job.clear();
    body.publisher.notes =
        "first https://ci.example/job then https://user:pass@mirror.example/index".to_string();
    assert!(
        body.validate_shape().is_err(),
        "credentials in a later URL must be rejected"
    );

    body.publisher.notes =
        "first https://ci.example/job then https://mirror.example/index".to_string();
    assert!(body.validate_shape().is_ok());

    body.publisher.notes.clear();
    body.publisher.tool = "x".repeat(super::index::MAX_TOOL_BYTES + 1);
    assert!(body.validate_shape().is_err());
    Ok(())
}

#[test]
fn file_roles_are_typed_and_round_trip() -> Result<()> {
    let role: FileRole = serde_json::from_str("\"build-tree\"")?;
    assert_eq!(role, FileRole::BuildTree);
    assert_eq!(serde_json::to_string(&role)?, "\"build-tree\"");
    assert!(serde_json::from_str::<FileRole>("\"executable\"").is_err());
    Ok(())
}

#[test]
fn publisher_report_mirrors_the_signed_metadata() -> Result<()> {
    let now = now_secs();
    let key = signing_key(7);
    let body = body_for(&key, now, 17, RemoteTier::Full, Vec::new());
    let index = make_index(body, &key, now)?;
    let bytes = publisher_report(&index)?;
    let report: PublisherReport = serde_json::from_slice(&bytes)?;
    assert_eq!(report.sequence, 17);
    assert_eq!(report.key_id, index.pointer().key_id);
    assert_eq!(report.tier, RemoteTier::Full);
    assert_eq!(report.endpoints, vec![ENDPOINT.to_string()]);
    assert_eq!(report.body_sha256, index.pointer().body_sha256);
    Ok(())
}
