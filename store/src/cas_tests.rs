// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::time::UNIX_EPOCH;

use super::prune::ORPHAN_STAGING_BLOB_MAX_AGE_MS;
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

#[test]
fn swapped_manifest_run_id_is_rejected_without_mutating_either_run() {
    let store_dir = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    let desc_a = store
        .put_bytes(
            req("run-A", "j1", "art-a", "a.bin", 1_000, Some(10)),
            b"payload-run-a",
        )
        .unwrap();
    let desc_b = store
        .put_bytes(
            req("run-B", "j1", "art-b", "b.bin", 50_000, Some(3600)),
            b"payload-run-b",
        )
        .unwrap();

    let manifest_b_path = store.run_manifest_path("run-B");
    let manifest_b_before = fs::read(&manifest_b_path).unwrap();
    // Overwrite run-A's manifest with run-B's manifest (swapped `run_id` attack).
    fs::write(store.run_manifest_path("run-A"), &manifest_b_before).unwrap();

    fs::write(workspace.path().join("extra.bin"), b"extra-payload").unwrap();

    for (label, result) in [
        (
            "list_run_artifacts",
            store.list_run_artifacts("run-A").map(|_| ()),
        ),
        (
            "put_bytes",
            store
                .put_bytes(
                    req("run-A", "j1", "new-art", "new.bin", 2_000, None),
                    b"new-bytes",
                )
                .map(|_| ()),
        ),
        (
            "upload_from_workspace",
            store
                .upload_from_workspace(
                    req("run-A", "j1", "up-art", "extra.bin", 2_000, None),
                    workspace.path(),
                )
                .map(|_| ()),
        ),
        ("prune_expired", store.prune_expired(99_999_999).map(|_| ())),
    ] {
        let err = result.expect_err(&format!("{label} must reject swapped manifest run_id"));
        assert!(
            err.to_string().contains("run_id mismatch"),
            "{label} returned unexpected error: {err}"
        );
    }

    // Both `run-B` and `run-A`'s blob must remain completely untouched after rejection.
    assert_eq!(fs::read(&manifest_b_path).unwrap(), manifest_b_before);
    assert_eq!(
        store.list_run_artifacts("run-B").unwrap(),
        vec![desc_b.clone()]
    );
    assert_eq!(store.get_bytes(&desc_b.sha256).unwrap(), b"payload-run-b");
    assert_eq!(store.get_bytes(&desc_a.sha256).unwrap(), b"payload-run-a");
}

#[test]
fn corrupt_manifest_entries_duplicates_and_quota_violations_are_rejected() {
    let store_dir = tempfile::tempdir().unwrap();
    let quota = ArtifactQuota {
        max_artifact_bytes: 16,
        max_run_bytes: 20,
        max_artifacts_per_job: 2,
        max_artifacts_per_run: 3,
    };
    let store = LocalCasStore::open(store_dir.path(), quota).unwrap();
    let valid_sha = sha256::hex_prefix(b"hello", 32);

    let write_raw_manifest = |run_id: &str, artifacts: Vec<ArtifactDescriptor>| {
        let manifest = RunArtifactsManifest {
            schema_version: RUN_ARTIFACTS_MANIFEST_SCHEMA_VERSION,
            run_id: run_id.to_owned(),
            artifacts,
        };
        let dir = store.run_dir(run_id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            store.run_manifest_path(run_id),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    };

    let make_desc = |job_id: &str, name: &str, sha: &str, size_bytes: u64| ArtifactDescriptor {
        name: name.to_owned(),
        sha256: sha.to_owned(),
        size_bytes,
        original_rel_path: "out/file.bin".to_owned(),
        job_id: job_id.to_owned(),
        created_at_ms: 1_000,
        ttl_secs: None,
    };

    // Duplicate `(job_id, name)`.
    write_raw_manifest(
        "run-dup",
        vec![
            make_desc("j1", "same", &valid_sha, 5),
            make_desc("j1", "same", &valid_sha, 5),
        ],
    );
    assert!(
        store
            .list_run_artifacts("run-dup")
            .unwrap_err()
            .to_string()
            .contains("Duplicate artifact entry")
    );

    // Invalid SHA-256 hex.
    write_raw_manifest("run-bad-sha", vec![make_desc("j1", "a", "not-a-sha", 5)]);
    assert!(store.list_run_artifacts("run-bad-sha").is_err());

    // Invalid job_id.
    write_raw_manifest(
        "run-bad-job",
        vec![make_desc("../escape", "a", &valid_sha, 5)],
    );
    assert!(store.list_run_artifacts("run-bad-job").is_err());

    // Invalid artifact name.
    write_raw_manifest(
        "run-bad-name",
        vec![make_desc("j1", ".hidden", &valid_sha, 5)],
    );
    assert!(store.list_run_artifacts("run-bad-name").is_err());

    // Run byte quota exceeded.
    write_raw_manifest(
        "run-over-quota",
        vec![
            make_desc("j1", "a1", &valid_sha, 12),
            make_desc("j2", "a2", &valid_sha, 12),
        ],
    );
    assert!(
        store
            .list_run_artifacts("run-over-quota")
            .unwrap_err()
            .to_string()
            .contains("exceed run quota")
    );
}

#[test]
fn concurrent_instances_put_upload_and_prune_preserve_all_live_blobs() {
    use std::sync::{Arc, Barrier};

    let store_dir = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let root = store_dir.path().join("shared-cas");
    let _bootstrap = LocalCasStore::open(&root, ArtifactQuota::default()).unwrap();

    for i in 0..12_usize {
        fs::write(
            workspace.path().join(format!("up-{i}.bin")),
            format!("workspace-upload-payload-{i}-unique"),
        )
        .unwrap();
    }

    let barrier = Arc::new(Barrier::new(3));

    // Thread 1: independent LocalCasStore instance performing `put_bytes` and `upload_from_workspace`.
    let b1 = Arc::clone(&barrier);
    let root1 = root.clone();
    let ws1 = workspace.path().to_path_buf();
    let uploader = std::thread::spawn(move || {
        let store = LocalCasStore::open(&root1, ArtifactQuota::default()).unwrap();
        let mut live = Vec::new();
        b1.wait();
        for i in 0..12_usize {
            let run_id = format!("live-run-{i}");
            let payload = format!("live-put-payload-{i}-unique").into_bytes();
            let desc_put = store
                .put_bytes(
                    req(&run_id, "build", "put-art", "put.bin", 100_000, Some(3600)),
                    &payload,
                )
                .unwrap();
            live.push((run_id.clone(), desc_put, payload));

            let rel = format!("up-{i}.bin");
            let desc_up = store
                .upload_from_workspace(
                    req(&run_id, "build", "up-art", &rel, 100_000, Some(3600)),
                    &ws1,
                )
                .unwrap();
            let expected_up = format!("workspace-upload-payload-{i}-unique").into_bytes();
            live.push((run_id, desc_up, expected_up));
        }
        live
    });

    // Thread 2: second independent LocalCasStore instance inserting expired runs and pruning.
    let b2 = Arc::clone(&barrier);
    let root2 = root.clone();
    let pruner = std::thread::spawn(move || {
        let store = LocalCasStore::open(&root2, ArtifactQuota::default()).unwrap();
        b2.wait();
        for i in 0..12_usize {
            let expired_run = format!("expired-run-{i}");
            let payload = format!("expired-payload-{i}").into_bytes();
            store
                .put_bytes(
                    req(&expired_run, "build", "tmp", "tmp.bin", 1_000, Some(1)),
                    &payload,
                )
                .unwrap();
            store.prune_expired(100_000).unwrap();
        }
    });

    // Thread 3: third independent LocalCasStore instance concurrently reading manifests.
    let b3 = Arc::clone(&barrier);
    let root3 = root.clone();
    let reader = std::thread::spawn(move || {
        let store = LocalCasStore::open(&root3, ArtifactQuota::default()).unwrap();
        b3.wait();
        for i in 0..24_usize {
            let run_id = format!("live-run-{}", i % 12);
            let _ = store.list_run_artifacts(&run_id).unwrap();
        }
    });

    let live_entries = uploader.join().unwrap();
    pruner.join().unwrap();
    reader.join().unwrap();

    // Every live artifact and its content-addressed blob must have survived concurrent pruning.
    let verifier = LocalCasStore::open(&root, ArtifactQuota::default()).unwrap();
    for (run_id, desc, expected_bytes) in live_entries {
        let listed = verifier.list_run_artifacts(&run_id).unwrap();
        assert!(
            listed.contains(&desc),
            "live descriptor missing from manifest for {run_id}"
        );
        assert_eq!(
            verifier.get_bytes(&desc.sha256).unwrap(),
            expected_bytes,
            "live blob disappeared or corrupted under concurrent prune for {run_id}"
        );
    }
}

#[test]
fn prune_expired_garbage_collects_stale_orphan_blob_staging_files_only() {
    let store_dir = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    let live = store
        .put_bytes(
            req("run-live", "j1", "keep", "k.bin", 1_000, None),
            b"live-blob-content",
        )
        .unwrap();

    let orphan_root = store.root().join("blobs").join(".blob-orphan-root");
    let bucket_dir = store
        .root()
        .join("blobs")
        .join(live.sha256.get(..2).unwrap());
    let orphan_bucket = bucket_dir.join(".blob-orphan-bucket");
    fs::write(&orphan_root, b"partial-upload").unwrap();
    fs::write(&orphan_bucket, b"partial-put").unwrap();

    let mtime_ms: u64 = fs::metadata(&orphan_root)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();

    // Recent `.blob-*` files (< 24h old) must be preserved so active uploads are not disrupted.
    let pruned_early = store.prune_expired(mtime_ms.saturating_add(1_000)).unwrap();
    assert_eq!(pruned_early, 0);
    assert!(orphan_root.exists());
    assert!(orphan_bucket.exists());

    // Once `now_ms - mtime >= 24h`, both orphaned `.blob-*` files must be removed while live
    // blobs remain intact.
    let stale_now = mtime_ms
        .saturating_add(ORPHAN_STAGING_BLOB_MAX_AGE_MS)
        .saturating_add(1_000);
    let pruned_stale = store.prune_expired(stale_now).unwrap();
    assert_eq!(pruned_stale, 0);
    assert!(
        !orphan_root.exists(),
        "stale root .blob-* must be collected"
    );
    assert!(
        !orphan_bucket.exists(),
        "stale bucket .blob-* must be collected"
    );
    assert_eq!(store.get_bytes(&live.sha256).unwrap(), b"live-blob-content");
}

#[cfg(unix)]
#[test]
fn unix_fifo_and_symlink_lock_are_rejected_without_blocking() {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::time::{Duration, Instant};

    let store_dir = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let store = LocalCasStore::open(store_dir.path(), ArtifactQuota::default()).unwrap();

    // 1. FIFO in workspace must be rejected immediately without blocking `upload_from_workspace`.
    let ws_fifo = workspace.path().join("pipe.fifo");
    let status = Command::new("mkfifo").arg(&ws_fifo).status().unwrap();
    assert!(status.success(), "mkfifo failed for workspace FIFO");

    let started = Instant::now();
    let err = store
        .upload_from_workspace(
            req("run-fifo", "j1", "fifo-art", "pipe.fifo", 1_000, None),
            workspace.path(),
        )
        .expect_err("FIFO upload source must be rejected");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "upload_from_workspace blocked on FIFO: {:?}",
        started.elapsed()
    );
    assert!(
        err.to_string().contains("non-regular"),
        "expected non-regular file rejection, got: {err}"
    );

    // 2. FIFO replacing a CAS blob must be rejected immediately in `get_bytes`,
    // `open_verified_blob`, and `download_to_workspace`.
    let desc = store
        .put_bytes(
            req("run-fifo", "j1", "ok", "ok.bin", 1_000, None),
            b"regular-content",
        )
        .unwrap();
    let blob_path = store.blob_path(&desc.sha256);
    fs::remove_file(&blob_path).unwrap();
    let status = Command::new("mkfifo").arg(&blob_path).status().unwrap();
    assert!(status.success(), "mkfifo failed for CAS blob FIFO");

    let started = Instant::now();
    assert!(store.get_bytes(&desc.sha256).is_err());
    assert!(store.open_verified_blob(&desc.sha256).is_err());
    assert!(
        store
            .download_to_workspace(&desc, workspace.path(), "out/from_fifo.bin")
            .is_err()
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "CAS blob reads blocked on FIFO: {:?}",
        started.elapsed()
    );

    // 3. Symlinked `.cas.lock` must be rejected atomically.
    let outside = tempfile::tempdir().unwrap();
    let lock_target = outside.path().join("victim.lock");
    fs::write(&lock_target, b"victim").unwrap();
    let lock_path = store.lock_path();
    let _ = fs::remove_file(&lock_path);
    symlink(&lock_target, &lock_path).unwrap();

    let err = store
        .list_run_artifacts("run-fifo")
        .expect_err("symlinked .cas.lock must be rejected");
    assert!(
        err.to_string().contains("symlinks rejected"),
        "expected lock symlink rejection, got: {err}"
    );
}
