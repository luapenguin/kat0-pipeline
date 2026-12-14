// SPDX-License-Identifier: AGPL-3.0-only

//! Atomic archive packaging (`tar -czf` on Unix, `tar -a -c -f` on Windows) and per-archive
//! `.sha256` sidecar generation using `kat0_pipeline_engine::sha256`.

use std::fs;

use kat0_pipeline_engine::{ReleaseArchiveFormat, ci_export::release_layout};

use super::{
    build,
    command::run_command,
    model::{
        ReleasePaths, ReleaseResult, read_workspace_version, sha256_file_hex,
        write_atomic_noclobber,
    },
};

/// Packages the built release binary, `LICENSE`, and `README.md` into `target/kat0-release/dist/`
/// and writes the matching `.sha256` sidecar atomically (`persist_noclobber`).
pub(super) fn run(paths: &ReleasePaths) -> ReleaseResult {
    let version = read_workspace_version(paths)?;
    let tag = version.expected_tag();
    let target = build::resolve_target(paths)?;
    let format = resolve_archive_format(&target)?;

    let root = paths.workspace_root();
    let binary_name = target.binary_filename();
    let binary_src = root
        .join("target")
        .join(target.as_str())
        .join("release")
        .join(binary_name);
    if !binary_src.is_file() {
        return Err(format!(
            "Release binary missing at {} (run `xtask release build` first)",
            binary_src.display()
        )
        .into());
    }

    let stage_dir = tempfile::Builder::new()
        .prefix("kat0-release-stage-")
        .tempdir()?;
    fs::copy(&binary_src, stage_dir.path().join(binary_name))?;
    fs::copy(root.join("LICENSE"), stage_dir.path().join("LICENSE"))?;
    fs::copy(root.join("README.md"), stage_dir.path().join("README.md"))?;

    let archive_name =
        release_layout::release_archive_filename(tag.as_str(), target.as_str(), format.as_str());
    let dist_dir = paths.dist_dir();
    fs::create_dir_all(&dist_dir)?;
    let archive_dest = dist_dir.join(&archive_name);

    let stage_out = tempfile::Builder::new()
        .prefix(".kat0-arch-")
        .tempdir_in(&dist_dir)?;
    let staged_archive = stage_out.path().join(&archive_name);
    let stage_dir_str = stage_dir
        .path()
        .to_str()
        .ok_or("Staging directory path is not valid UTF-8")?;
    let staged_archive_str = staged_archive
        .to_str()
        .ok_or("Staged archive path is not valid UTF-8")?;

    match format {
        ReleaseArchiveFormat::TarGz => {
            run_command(
                root,
                "tar",
                &[
                    "-C",
                    stage_dir_str,
                    "-czf",
                    staged_archive_str,
                    binary_name,
                    "LICENSE",
                    "README.md",
                ],
                &[],
            )?;
        }
        ReleaseArchiveFormat::Zip => {
            run_command(
                root,
                "tar",
                &[
                    "-C",
                    stage_dir_str,
                    "-a",
                    "-c",
                    "-f",
                    staged_archive_str,
                    binary_name,
                    "LICENSE",
                    "README.md",
                ],
                &[],
            )?;
        }
    }

    let archive_bytes = fs::read(&staged_archive)?;
    write_atomic_noclobber(&archive_dest, &archive_bytes)?;

    let digest = sha256_file_hex(&archive_dest)?;
    let sidecar_name = release_layout::release_digest_filename(&archive_name);
    let sidecar_path = dist_dir.join(&sidecar_name);
    let sidecar_content = release_layout::format_checksum_line(&digest, &archive_name);
    write_atomic_noclobber(&sidecar_path, sidecar_content.as_bytes())?;

    println!(
        "Packaged {} ({} bytes, sha256:{})",
        archive_dest.display(),
        archive_bytes.len(),
        digest.get(..12).unwrap_or(&digest)
    );
    Ok(())
}

fn resolve_archive_format(
    target: &super::model::TargetTriple,
) -> ReleaseResult<ReleaseArchiveFormat> {
    match std::env::var("KAT0_RELEASE_ARCHIVE") {
        Ok(raw) if !raw.trim().is_empty() => {
            ReleaseArchiveFormat::parse(&raw).map_err(|err| err.to_string().into())
        }
        _ => Ok(target.default_archive_format()),
    }
}
