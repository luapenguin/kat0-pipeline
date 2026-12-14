// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

fn req<'a>(
    run_id: &'a str,
    job_id: &'a str,
    name: &'a str,
    original_rel_path: &'a str,
    created_at_ms: u64,
    ttl_secs: Option<u64>,
) -> ArtifactPutRequest<'a> {
    ArtifactPutRequest {
        run_id,
        job_id,
        name,
        original_rel_path,
        created_at_ms,
        ttl_secs,
    }
}

#[test]
fn round_trips_deduplicates_and_verifies_sha256_integrity() {
    let store_dir = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    fs::create_dir_all(workspace.path().join("dist")).unwrap();
    fs::write(workspace.path().join("dist/app.bin"), b"binary-payload-v1").unwrap();

    let desc1 = store
        .upload_from_workspace(
            req(
                "run-1",
                "build",
                "app-bin",
                "dist/app.bin",
                10_000,
                Some(3600),
            ),
            workspace.path(),
        )
        .unwrap();
    // Same payload uploaded from a second job deduplicates to the exact same blob.
    let desc2 = store
        .upload_from_workspace(
            req(
                "run-1",
                "package",
                "app-copy",
                "dist/app.bin",
                10_500,
                Some(3600),
            ),
            workspace.path(),
        )
        .unwrap();
    assert_eq!(desc1.sha256, desc2.sha256);
    assert_eq!(store.list_run_artifacts("run-1").unwrap().len(), 2);
    assert_eq!(
        store
            .find_artifact("run-1", "build", "app-bin")
            .unwrap()
            .unwrap(),
        desc1
    );

    let downloaded = store
        .download_to_workspace(&desc1, workspace.path(), "out/sub/app.bin")
        .unwrap();
    assert_eq!(fs::read(&downloaded).unwrap(), b"binary-payload-v1");

    // Idempotent retry download into the same destination succeeds when contents match.
    store
        .download_to_workspace(&desc1, workspace.path(), "out/sub/app.bin")
        .unwrap();

    // Conflicting destination file must NOT be clobbered.
    fs::write(workspace.path().join("out/sub/conflict.bin"), b"other").unwrap();
    assert!(
        store
            .download_to_workspace(&desc1, workspace.path(), "out/sub/conflict.bin")
            .is_err()
    );

    // Tampering with the CAS blob on disk is detected on read.
    let blob_path = store.blob_path(&desc1.sha256);
    fs::write(&blob_path, b"corrupted-bytes!!").unwrap();
    assert!(store.get_bytes(&desc1.sha256).is_err());
}

#[test]
fn enforces_artifact_and_run_quotas() {
    let store_dir = tempfile::tempdir().unwrap();
    let quota = ArtifactQuota {
        max_artifact_bytes: 8,
        max_run_bytes: 12,
        max_artifacts_per_job: 2,
        max_artifacts_per_run: 3,
    };
    let store = LocalCasStore::open(store_dir.path(), quota).unwrap();

    // Single artifact exceeding max_artifact_bytes is rejected.
    assert!(
        store
            .put_bytes(
                req("run-q", "j1", "too-big", "a.bin", 1_000, None),
                b"123456789"
            )
            .is_err()
    );

    store
        .put_bytes(req("run-q", "j1", "a1", "a1.bin", 1_000, None), b"123456")
        .unwrap();
    store
        .put_bytes(req("run-q", "j1", "a2", "a2.bin", 1_000, None), b"123456")
        .unwrap();
    // Exceeding max_artifacts_per_job is rejected.
    assert!(
        store
            .put_bytes(req("run-q", "j1", "a3", "a3.bin", 1_000, None), b"1")
            .is_err()
    );
    // Exceeding max_run_bytes across another job is rejected.
    assert!(
        store
            .put_bytes(req("run-q", "j2", "b1", "b1.bin", 1_000, None), b"1")
            .is_err()
    );
}

#[test]
fn rejects_path_traversal_and_symlink_escape() {
    let store_dir = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    assert!(
        store
            .upload_from_workspace(
                req("run-sec", "job", "escape", "../secret.txt", 1_000, None),
                workspace.path(),
            )
            .is_err()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, b"top-secret").unwrap();
        symlink(&secret, workspace.path().join("link.txt")).unwrap();
        assert!(
            store
                .upload_from_workspace(
                    req("run-sec", "job", "sym", "link.txt", 1_000, None),
                    workspace.path(),
                )
                .is_err()
        );

        let desc = store
            .put_bytes(req("run-sec", "job", "ok", "ok.txt", 1_000, None), b"safe")
            .unwrap();
        symlink(outside.path(), workspace.path().join("out_link")).unwrap();
        assert!(
            store
                .download_to_workspace(&desc, workspace.path(), "out_link/escape.txt")
                .is_err()
        );
    }
}

#[test]
fn prunes_expired_artifacts_and_garbage_collects_unreferenced_blobs() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    let shared = store
        .put_bytes(
            req("run-old", "j1", "shared", "s.bin", 1_000, Some(10)),
            b"shared-data",
        )
        .unwrap();
    let old_only = store
        .put_bytes(
            req("run-old", "j1", "old", "o.bin", 1_000, Some(10)),
            b"old-only",
        )
        .unwrap();
    let keep = store
        .put_bytes(
            req("run-new", "j1", "shared", "s.bin", 50_000, Some(600)),
            b"shared-data",
        )
        .unwrap();
    assert_eq!(shared.sha256, keep.sha256);

    // At t = 20_000 ms, run-old artifacts expired (created 1_000 + 10_000 <= 20_000).
    // `old_only` blob must be deleted, while `shared` blob must be retained for `run-new`.
    let pruned = store.prune_expired(20_000).unwrap();
    assert_eq!(pruned, 1);
    assert!(store.get_bytes(&old_only.sha256).is_err());
    assert_eq!(store.get_bytes(&keep.sha256).unwrap(), b"shared-data");
    assert!(store.list_run_artifacts("run-old").unwrap().is_empty());
    assert_eq!(store.list_run_artifacts("run-new").unwrap().len(), 1);
}

#[test]
fn streaming_upload_and_download_multi_chunk_and_tamper_never_publishes() {
    let store_dir = tempfile::tempdir().unwrap();
    let ws = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    // 200 KiB payload (> 3 × 64 KiB streaming chunks).
    let payload: Vec<u8> = (0usize..(200 * 1024))
        .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
        .collect();
    fs::write(ws.path().join("big.bin"), &payload).unwrap();

    let desc = store
        .upload_from_workspace(
            req("run-stream", "build", "big", "big.bin", 1_000, None),
            ws.path(),
        )
        .unwrap();
    assert_eq!(desc.size_bytes, payload.len() as u64);

    let dest = store
        .download_to_workspace(&desc, ws.path(), "out/big_copy.bin")
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), payload);

    // Corrupt 1 byte of the CAS blob on disk; streaming download must fail and NEVER publish
    // unverified bytes to the destination path.
    let blob_path = store.blob_path(&desc.sha256);
    let mut tampered = fs::read(&blob_path).unwrap();
    tampered[100_000] ^= 0xff;
    fs::write(&blob_path, &tampered).unwrap();

    let err = store
        .download_to_workspace(&desc, ws.path(), "out/tampered.bin")
        .unwrap_err();
    assert!(
        err.to_string().contains("integrity mismatch"),
        "expected integrity mismatch error, got: {err}"
    );
    assert!(
        !ws.path().join("out/tampered.bin").exists(),
        "corrupted CAS blob must never publish bytes into workspace"
    );
}

#[test]
fn concurrent_put_same_blob_handles_already_exists_cleanly() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(
        LocalCasStore::open(store_dir.path().join("cas_root"), ArtifactQuota::default()).unwrap(),
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let root_mode = fs::metadata(store_dir.path().join("cas_root"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(root_mode, 0o700, "newly created CAS root must be 0700");
        let blobs_mode = fs::metadata(store_dir.path().join("cas_root/blobs"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            blobs_mode, 0o700,
            "newly created CAS blobs dir must be 0700"
        );
    }

    let handles: Vec<_> = (0..6)
        .map(|i| {
            let store = std::sync::Arc::clone(&store);
            std::thread::spawn(move || {
                store
                    .put_bytes(
                        req(
                            &format!("run-c-{i}"),
                            "build",
                            "shared",
                            "shared.bin",
                            1_000,
                            None,
                        ),
                        b"identical-concurrent-payload",
                    )
                    .unwrap()
            })
        })
        .collect();

    let mut digests = Vec::new();
    for handle in handles {
        digests.push(handle.join().unwrap().sha256);
    }
    assert!(digests.windows(2).all(|w| w[0] == w[1]));
    let (mut file, len) = store.open_verified_blob(&digests[0]).unwrap();
    assert_eq!(len, b"identical-concurrent-payload".len() as u64);
    let mut read_back = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut read_back).unwrap();
    assert_eq!(read_back, b"identical-concurrent-payload");
}

#[cfg(unix)]
#[test]
fn open_verified_blob_rejects_symlink_atomically() {
    use std::os::unix::fs::symlink;

    let store_dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    let desc = store
        .put_bytes(
            req("run-sym", "j1", "art", "a.txt", 1_000, None),
            b"real-payload",
        )
        .unwrap();
    let blob_path = store.blob_path(&desc.sha256);
    let outside_file = outside.path().join("other.bin");
    fs::write(&outside_file, b"real-payload").unwrap();

    fs::remove_file(&blob_path).unwrap();
    symlink(&outside_file, &blob_path).unwrap();

    let err = store
        .open_verified_blob(&desc.sha256)
        .expect_err("symlinked CAS blob must be rejected via O_NOFOLLOW");
    assert!(
        err.to_string().contains("symlinks"),
        "expected symlink rejection error, got: {err}"
    );
}
