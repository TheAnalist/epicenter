use super::super::*;
use super::support::*;
use crate::settings::RemoteTier;
use anyhow::Result;
use std::fs;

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
