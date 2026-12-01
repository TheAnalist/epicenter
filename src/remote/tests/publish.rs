use super::super::*;
use super::support::*;
use crate::fingerprint::UnitLayout;
use crate::settings::RemoteTier;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[test]
fn tier_gate_rejects_executables_in_libraries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let build_script = test_unit(
        dir.path(),
        "buildy",
        RemoteUnitKind::BuildScript,
        "build/buildy/out/build-script-build",
        FileRole::BuildTree,
        b"executable",
    );
    let body = body_for(&key, now, 9, RemoteTier::Full, vec![build_script.clone()]);
    assert!(
        body.validate_for(RemoteTier::Full).is_ok(),
        "{:?}",
        body.validate_for(RemoteTier::Full)
            .err()
            .map(|err| format!("{err:#}"))
    );
    assert!(
        body.validate_for(RemoteTier::Libraries).is_ok(),
        "a libraries reader accepts a full index and filters at import"
    );
    assert!(!build_script.importable_for(RemoteTier::Libraries));
    assert!(build_script.importable_for(RemoteTier::Full));

    let index = make_index(body, &key, now)?;
    let pointer_bytes = serde_json::to_vec(index.pointer())?;
    let bytes = index.body_bytes();
    assert!(
        verify_index(
            &pointer_bytes,
            bytes,
            &public_key(&key),
            RemoteTier::Libraries,
            ENDPOINT,
            now
        )
        .is_ok(),
        "the pointer/body tier gate is the index tier, not the reader filter"
    );
    assert!(
        verify_index(
            &pointer_bytes,
            bytes,
            &public_key(&key),
            RemoteTier::Full,
            ENDPOINT,
            now
        )
        .is_ok()
    );

    let mut mislabeled = index.body().clone();
    mislabeled.tier = RemoteTier::Libraries;
    assert!(mislabeled.validate_for(RemoteTier::Libraries).is_err());

    let proc_macro = test_unit(
        dir.path(),
        "macros",
        RemoteUnitKind::Lib,
        "deps/libmacros.so",
        FileRole::Artifact,
        b"shared object",
    );
    let body = body_for(&key, now, 10, RemoteTier::Libraries, vec![proc_macro]);
    assert!(body.validate_for(RemoteTier::Libraries).is_err());

    let binary = test_unit(
        dir.path(),
        "probe",
        RemoteUnitKind::Other,
        "deps/probe",
        FileRole::Artifact,
        b"extensionless binary",
    );
    let body = body_for(&key, now, 18, RemoteTier::Libraries, vec![binary]);
    assert!(body.validate_for(RemoteTier::Libraries).is_err());
    Ok(())
}

#[test]
fn executable_destinations_are_classified_without_a_benign_staging_path() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (path, dest, role, expected) in [
        (
            "deps/libdemo.rlib",
            "deps/libdemo.rlib",
            FileRole::Artifact,
            false,
        ),
        (
            "deps/libdemo.rlib",
            "deps/libdemo.so",
            FileRole::Artifact,
            true,
        ),
        (
            "deps/libdemo.rlib",
            "deps/libdemo.DLL",
            FileRole::Artifact,
            true,
        ),
        (
            "deps/libdemo.rlib",
            "deps/libdemo.dylib",
            FileRole::Artifact,
            true,
        ),
        (
            "deps/libdemo.rlib",
            "deps/libdemo.exe",
            FileRole::Artifact,
            true,
        ),
        // An executable staged name must still count when the destination
        // happens to be extensionless.
        ("deps/libmacros.so", "deps/libmacros", FileRole::Extra, true),
        // Extensionless artifacts are binaries regardless of destination.
        ("deps/probe", "deps/probe", FileRole::Artifact, true),
        // Anything installed into Cargo's build tree may execute during a
        // build, even when neither path carries an executable extension.
        (
            "deps/libdemo.rlib",
            "build/demo/out/tool",
            FileRole::Extra,
            true,
        ),
        (
            "deps/libdemo.rlib",
            "build/demo/out/helper.rlib",
            FileRole::Extra,
            true,
        ),
        // Windows-produced manifests use `\`; the canonical destination is
        // still Cargo's build tree, so a libraries reader must reject it.
        (
            "deps/libdemo.rlib",
            "build\\demo\\out\\tool",
            FileRole::Extra,
            true,
        ),
    ] {
        let file = remote_file(dir.path(), path, dest, role, b"content")?;
        assert_eq!(
            file.is_executable(),
            expected,
            "staging path {path:?} -> destination {dest:?} ({role:?})"
        );
    }
    Ok(())
}

#[test]
fn libraries_tier_filters_units_by_executable_destination() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(28);

    let mut unit = test_unit(
        dir.path(),
        "demo",
        RemoteUnitKind::Lib,
        "deps/libdemo.rlib",
        FileRole::Artifact,
        b"rlib bytes",
    );
    unit.files[0].dest = "deps/libdemo.so".to_string();

    assert!(unit.executable_file().is_some());
    assert!(!unit.importable_for(RemoteTier::Libraries));
    assert!(unit.importable_for(RemoteTier::Full));

    let body = body_for(&key, now, 20, RemoteTier::Libraries, vec![unit.clone()]);
    let err = body
        .validate_for(RemoteTier::Libraries)
        .expect_err("a libraries index must reject an executable destination");
    assert!(
        format!("{err:#}").contains("executable unit"),
        "unexpected error: {err:#}"
    );
    let full_body = body_for(&key, now, 21, RemoteTier::Full, vec![unit.clone()]);
    assert!(full_body.validate_for(RemoteTier::Full).is_ok());

    unit.files[0].dest = "deps/libdemo.rlib".to_string();
    assert!(!unit.is_executable());
    assert!(unit.importable_for(RemoteTier::Libraries));
    let body = body_for(&key, now, 22, RemoteTier::Libraries, vec![unit]);
    assert!(body.validate_for(RemoteTier::Libraries).is_ok());
    Ok(())
}

#[test]
fn path_workspace_and_path_traversal_are_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);

    let mut local = test_unit(
        dir.path(),
        "local",
        RemoteUnitKind::Lib,
        "deps/liblocal.rlib",
        FileRole::Artifact,
        b"rlib",
    );
    local.source.kind = SourceKind::Path;
    local.source.id = "/work/local".to_string();
    local.source.checksum = None;
    let body = body_for(&key, now, 11, RemoteTier::Libraries, vec![local]);
    assert!(body.validate_shape().is_err());

    let mut credential = test_unit(
        dir.path(),
        "credential",
        RemoteUnitKind::Lib,
        "deps/libcredential.rlib",
        FileRole::Artifact,
        b"rlib",
    );
    credential.source.id = "registry+https://user:pass@cache.example/index".to_string();
    let body = body_for(&key, now, 11, RemoteTier::Libraries, vec![credential]);
    assert!(body.validate_shape().is_err());

    let mut escape = test_unit(
        dir.path(),
        "escape",
        RemoteUnitKind::Lib,
        "deps/libescape.rlib",
        FileRole::Artifact,
        b"rlib",
    );
    escape.files[0].path = "../escape".to_string();
    let body = body_for(&key, now, 12, RemoteTier::Libraries, vec![escape]);
    assert!(body.validate_shape().is_err());

    let mut oversized = test_unit(
        dir.path(),
        "oversized",
        RemoteUnitKind::Lib,
        "deps/liboversized.rlib",
        FileRole::Artifact,
        b"rlib",
    );
    oversized.files[0].size = MAX_BLOB_BYTES + 1;
    let body = body_for(&key, now, 13, RemoteTier::Libraries, vec![oversized]);
    assert!(body.validate_shape().is_err());

    let huge_pointer = vec![b' '; MAX_INDEX_POINTER_BYTES as usize + 1];
    assert!(
        verify_index(
            &huge_pointer,
            b"{}",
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
fn duplicate_destinations_and_bad_names_are_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let first = test_unit(
        dir.path(),
        "one",
        RemoteUnitKind::Lib,
        "deps/libsame.rlib",
        FileRole::Artifact,
        b"one",
    );
    let mut second = test_unit(
        dir.path(),
        "two",
        RemoteUnitKind::Lib,
        "deps/libsame.rlib",
        FileRole::Artifact,
        b"two",
    );
    second.files[0].dest = first.files[0].dest.clone();
    let body = body_for(
        &key,
        now,
        14,
        RemoteTier::Libraries,
        vec![first.clone(), second],
    );
    assert!(body.validate_shape().is_err());

    for spelling in [
        "deps//libsame.rlib",
        "deps/./libsame.rlib",
        "./deps/libsame.rlib",
    ] {
        let duplicate = test_unit(
            dir.path(),
            "three",
            RemoteUnitKind::Lib,
            spelling,
            FileRole::Artifact,
            b"three",
        );
        let body = body_for(&key, now, 16, RemoteTier::Libraries, vec![duplicate]);
        assert!(
            body.validate_shape().is_err(),
            "noncanonical spelling {spelling:?} must be rejected"
        );
    }

    let mut bad_name = first;
    bad_name.package = "different".to_string();
    let body = body_for(&key, now, 15, RemoteTier::Libraries, vec![bad_name]);
    assert!(body.validate_shape().is_err());
    Ok(())
}

#[test]
fn blob_round_trip_is_put_if_absent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let payload = vec![b'a'; 256 * 1024];
    let source = dir.path().join("artifact.rlib");
    fs::write(&source, &payload)?;

    let blob = write_blob(&source, dir.path())?;
    assert_eq!(blob.compression, Compression::Gzip);
    assert!(blob.blob_size < blob.size);
    verify_blob(dir.path(), &blob)?;
    assert_eq!(read_blob(dir.path(), &blob)?, payload);
    let mut streamed = Vec::new();
    decode_blob(dir.path(), &blob, &mut streamed)?;
    assert_eq!(streamed, payload);

    let mut too_big = blob.clone();
    too_big.size = MAX_IN_MEMORY_BLOB_BYTES + 1;
    assert!(read_blob(dir.path(), &too_big).is_err());
    let mut short = blob.clone();
    short.size -= 1;
    assert!(decode_blob(dir.path(), &short, &mut Vec::new()).is_err());

    let again = write_blob(&source, dir.path())?;
    assert_eq!(blob, again, "an identical blob must reuse the CAS object");

    let small = dir.path().join("small.meta");
    fs::write(&small, b"tiny")?;
    let raw = write_blob(&small, dir.path())?;
    assert_eq!(raw.compression, Compression::Raw);
    assert_eq!(raw.blob, raw.sha256);
    assert_eq!(read_blob(dir.path(), &raw)?, b"tiny");

    fs::write(blob_path(dir.path(), &blob.blob)?, b"corrupt")?;
    assert!(
        write_blob(&source, dir.path()).is_err(),
        "a published blob must never be overwritten"
    );
    Ok(())
}

#[test]
fn upload_plan_replaces_the_pointer_last() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let now = now_secs();
    let key = signing_key(7);
    let unit = test_unit(
        dir.path(),
        "upload",
        RemoteUnitKind::Lib,
        "deps/libupload.rlib",
        FileRole::Artifact,
        b"payload",
    );
    let body = body_for(&key, now, 16, RemoteTier::Libraries, vec![unit]);
    let index = make_index(body, &key, now)?;
    write_index_tree(dir.path(), &index)?;
    let uploads = upload_plan(dir.path(), &index)?;
    assert_eq!(uploads.last().expect("pointer").key, INDEX_FILE);
    assert!(
        uploads.iter().any(
            |upload| upload.key.starts_with("blobs/") && upload.mode == UploadMode::PutIfAbsent
        )
    );
    assert!(
        uploads
            .iter()
            .any(|upload| upload.key.starts_with("indexes/")
                && upload.mode == UploadMode::PutIfAbsent)
    );
    assert_eq!(
        uploads
            .iter()
            .find(|upload| upload.key == PUBLISHER_FILE)
            .expect("report")
            .mode,
        UploadMode::Replace
    );
    assert_eq!(
        uploads
            .iter()
            .find(|upload| upload.key == INDEX_FILE)
            .expect("pointer")
            .mode,
        UploadMode::Replace
    );
    Ok(())
}

fn seed_file(root: &Path, name: &str, byte: u8) -> Result<PathBuf> {
    let path = root.join(name);
    let text = crate::vault::hex_encode(&[byte; 32]);
    crate::util::write_atomic_private(&path, text.as_bytes())?;
    Ok(path)
}

fn publish_request<'a>(
    store: &'a Path,
    cwd: &'a Path,
    out: &'a Path,
    state: &'a Path,
    lock: &'a Path,
    seed: Option<&'a Path>,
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
        publisher_key_file: seed,
        previous_fingerprint: None,
        expect_fingerprint: None,
    }
}

fn store_fixture(temp: &Path) -> Result<(PathBuf, PathBuf)> {
    let store = temp.join("store");
    let generation = "gen";
    let name = "serde-0011223344556677";
    let unit_dir = store.join(generation).join("units").join(name);
    fs::create_dir_all(&unit_dir)?;

    let json = br#"{"rustc":1,"features":"[]","declared_features":"[]","target":2,"profile":3,"path":4,"config":5,"deps":[],"rustflags":[],"compile_kind":0}"#;
    let memo = b"aabbccddeeff0011";
    let rlib = b"rlib";
    fs::write(unit_dir.join("lib-serde.json"), json)?;
    fs::write(unit_dir.join("lib-serde"), memo)?;
    fs::write(unit_dir.join("libserde.rlib"), rlib)?;

    let files = vec![
        crate::vault::FileEntry {
            path: "lib-serde.json".to_string(),
            dest: format!(".fingerprint/{name}/lib-serde.json"),
            size: json.len() as u64,
            sha256: sha256_hex(json),
            role: "fingerprint".to_string(),
            object: None,
        },
        crate::vault::FileEntry {
            path: "lib-serde".to_string(),
            dest: format!(".fingerprint/{name}/lib-serde"),
            size: memo.len() as u64,
            sha256: sha256_hex(memo),
            role: "memo".to_string(),
            object: None,
        },
        crate::vault::FileEntry {
            path: "libserde.rlib".to_string(),
            dest: "deps/libserde.rlib".to_string(),
            size: rlib.len() as u64,
            sha256: sha256_hex(rlib),
            role: "artifact".to_string(),
            object: None,
        },
    ];
    let manifest = crate::vault::Manifest {
        parity_key: generation.to_string(),
        toolchain: "rustc 1.91.0 (test)".to_string(),
        created: 1,
        updated: 1,
        units: vec![crate::vault::UnitEntry {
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
    crate::vault::save_manifest(&store, generation, &manifest)?;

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
fn two_fresh_publishes_with_the_same_seed_keep_the_id_and_increment() -> Result<()> {
    let _env = super::super::publish::env_lock();
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let seed = seed_file(temp.path(), "seed", 7)?;
    let key = signing_key(7);
    let fingerprint = publisher_fingerprint(&public_key(&key))?;

    let out_a = temp.path().join("out-a");
    let state_a = temp.path().join("state-a");
    let first = publish(&publish_request(
        &store,
        temp.path(),
        &out_a,
        &state_a,
        &lock_path,
        Some(&seed),
    ))?;
    assert_eq!(first.index.pointer().sequence, 1);
    assert_eq!(
        first.index.pointer().key_id,
        crate::settings::remote_key_id(&public_key(&key))?
    );
    assert_eq!(first.fingerprint, fingerprint);
    assert_eq!(first.key_source, "file");
    assert!(first.external_key);
    assert!(!first.identity_created);
    assert!(
        !fs::read_dir(&state_a)?.any(|entry| entry
            .map(|entry| entry.file_name().to_string_lossy().ends_with(".key"))
            .unwrap_or(false)),
        "an external seed must not write a managed key"
    );

    let current = RemotePointer {
        pointer: first.index.pointer().clone(),
        etag: None,
    };
    let out_b = temp.path().join("out-b");
    let state_b = temp.path().join("state-b");
    let mut second = publish_request(
        &store,
        temp.path(),
        &out_b,
        &state_b,
        &lock_path,
        Some(&seed),
    );
    second.current = Some(&current);
    let second = publish(&second)?;
    assert_eq!(second.index.pointer().sequence, 2);
    assert_eq!(second.index.pointer().key_id, first.index.pointer().key_id);
    assert_eq!(second.fingerprint, fingerprint);
    Ok(())
}

#[test]
fn a_different_seed_without_rotation_flags_is_refused() -> Result<()> {
    let _env = super::super::publish::env_lock();
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let seed_a = seed_file(temp.path(), "seed-a", 7)?;
    let seed_b = seed_file(temp.path(), "seed-b", 8)?;
    let out_a = temp.path().join("out-a");
    let state_a = temp.path().join("state-a");
    let first = publish(&publish_request(
        &store,
        temp.path(),
        &out_a,
        &state_a,
        &lock_path,
        Some(&seed_a),
    ))?;
    let current = RemotePointer {
        pointer: first.index.pointer().clone(),
        etag: None,
    };

    let out_b = temp.path().join("out-b");
    let state_b = temp.path().join("state-b");
    let mut request = publish_request(
        &store,
        temp.path(),
        &out_b,
        &state_b,
        &lock_path,
        Some(&seed_b),
    );
    request.current = Some(&current);
    let err = publish(&request)
        .err()
        .expect("a key change needs explicit rotation flags");
    let text = format!("{err:#}");
    assert!(text.contains("different publisher key"), "{text}");
    assert!(
        !text.contains(&crate::vault::hex_encode(&[8u8; 32])),
        "{text}"
    );
    assert!(!out_b.join(INDEX_FILE).exists());
    Ok(())
}

#[test]
fn external_rotation_overlaps_the_old_and_new_fingerprints() -> Result<()> {
    let _env = super::super::publish::env_lock();
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let seed_a = seed_file(temp.path(), "seed-a", 7)?;
    let seed_b = seed_file(temp.path(), "seed-b", 8)?;
    let key_a = signing_key(7);
    let key_b = signing_key(8);
    let public_b = public_key(&key_b);
    let fingerprint_b = publisher_fingerprint(&public_b)?;
    let (previous, expected) = (public_key(&key_a), fingerprint_b.clone());

    let out_a = temp.path().join("out-a");
    let state_a = temp.path().join("state-a");
    let first = publish(&publish_request(
        &store,
        temp.path(),
        &out_a,
        &state_a,
        &lock_path,
        Some(&seed_a),
    ))?;
    let current = RemotePointer {
        pointer: first.index.pointer().clone(),
        etag: None,
    };

    let out_b = temp.path().join("out-b");
    let state_b = temp.path().join("state-b");
    let mut rotate = publish_request(
        &store,
        temp.path(),
        &out_b,
        &state_b,
        &lock_path,
        Some(&seed_b),
    );
    rotate.current = Some(&current);
    rotate.previous_fingerprint = Some(&previous);
    rotate.expect_fingerprint = Some(&expected);
    let rotated = publish(&rotate)?;
    assert_eq!(rotated.index.pointer().sequence, 2);
    assert_eq!(
        rotated.index.pointer().key_id,
        crate::settings::remote_key_id(&public_b)?
    );
    assert_eq!(rotated.fingerprint, fingerprint_b);
    assert_eq!(rotated.index.pointer().public_key, public_b);

    // The new key continues the sequence like any ordinary publish.
    let rotated_current = RemotePointer {
        pointer: rotated.index.pointer().clone(),
        etag: None,
    };
    let out_c = temp.path().join("out-c");
    let state_c = temp.path().join("state-c");
    let mut next = publish_request(
        &store,
        temp.path(),
        &out_c,
        &state_c,
        &lock_path,
        Some(&seed_b),
    );
    next.current = Some(&rotated_current);
    let next = publish(&next)?;
    assert_eq!(next.index.pointer().sequence, 3);
    assert_eq!(next.index.pointer().key_id, rotated.index.pointer().key_id);
    Ok(())
}

#[test]
fn expect_key_id_rejects_the_short_display_id() -> Result<()> {
    let _env = super::super::publish::env_lock();
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let seed = seed_file(temp.path(), "seed", 7)?;
    let key = signing_key(7);
    let full = public_key(&key);
    let fingerprint = publisher_fingerprint(&full)?;

    let out = temp.path().join("out");
    let state = temp.path().join("state");
    let short = "ed25519:0123456789abcdef";
    let mut request = publish_request(&store, temp.path(), &out, &state, &lock_path, Some(&seed));
    request.expect_key_id = Some(short);
    let err = publish(&request)
        .err()
        .expect("a 16-hex display id is not a pin");
    let text = format!("{err:#}");
    assert!(text.contains("display label"), "{text}");

    let out_full = temp.path().join("out-full");
    let mut full_request = publish_request(
        &store,
        temp.path(),
        &out_full,
        &state,
        &lock_path,
        Some(&seed),
    );
    full_request.expect_key_id = Some(&full);
    assert!(publish(&full_request).is_ok());

    let out_fp = temp.path().join("out-fp");
    let mut fp_request = publish_request(
        &store,
        temp.path(),
        &out_fp,
        &state,
        &lock_path,
        Some(&seed),
    );
    fp_request.expect_key_id = Some(&fingerprint);
    assert!(publish(&fp_request).is_ok());
    Ok(())
}

#[test]
fn seed_material_never_appears_in_errors_or_outcomes() -> Result<()> {
    let _env = super::super::publish::env_lock();
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;

    let bad = temp.path().join("bad-seed");
    let bad_text = "ab".repeat(31);
    crate::util::write_atomic_private(&bad, bad_text.as_bytes())?;
    let out = temp.path().join("out");
    let state = temp.path().join("state");
    let err = publish(&publish_request(
        &store,
        temp.path(),
        &out,
        &state,
        &lock_path,
        Some(&bad),
    ))
    .err()
    .expect("a short seed must be refused");
    let text = format!("{err:#}");
    assert!(text.contains("64 hex"), "{text}");
    assert!(!text.contains(&bad_text), "{text}");

    let seed = seed_file(temp.path(), "seed", 7)?;
    let outcome = publish(&publish_request(
        &store,
        temp.path(),
        &out,
        &state,
        &lock_path,
        Some(&seed),
    ))?;
    let seed_hex = crate::vault::hex_encode(&[7u8; 32]);
    assert_ne!(outcome.public_key, seed_hex);
    assert_ne!(outcome.fingerprint, seed_hex);
    assert!(!outcome.public_key.contains(&seed_hex));
    Ok(())
}

#[test]
fn a_seed_file_inside_staging_is_refused() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let out = temp.path().join("out");
    fs::create_dir_all(&out)?;
    let seed = seed_file(&out, "seed", 7)?;
    let err = match publish(&publish_request(
        &store,
        temp.path(),
        &out,
        &temp.path().join("publisher"),
        &lock_path,
        Some(&seed),
    )) {
        Ok(_) => panic!("a seed inside the staging directory must be refused"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("staging directory"), "{err:#}");
    assert!(!out.join(super::super::INDEX_FILE).exists());
    Ok(())
}

#[test]
fn managed_rotation_rejects_an_expectation_before_staging() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (store, lock_path) = store_fixture(temp.path())?;
    let publisher_state = temp.path().join("publisher");
    let out = temp.path().join("out");
    let mut request = publish_request(
        &store,
        temp.path(),
        &out,
        &publisher_state,
        &lock_path,
        None,
    );
    request.rotate_key = true;
    let expected = publisher_fingerprint(&public_key(&signing_key(7)))?;
    request.expect_fingerprint = Some(&expected);
    let err = match publish(&request) {
        Ok(_) => panic!("a staged rotation with a pin must be refused"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("cannot be combined"), "{err:#}");
    let keys = fs::read_dir(&publisher_state)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().contains(".key"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        keys, 0,
        "no candidate is written before the flags are validated"
    );
    Ok(())
}
