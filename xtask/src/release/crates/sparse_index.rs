// SPDX-License-Identifier: AGPL-3.0-only

//! crates.io sparse index client (RFC 2789) backed by `curl` over HTTPS without `-f`.

use std::{collections::BTreeMap, path::Path, thread, time::Duration};

use serde::Deserialize;

use crate::ci::PUBLISHABLE_CRATES;

use super::super::{
    command::{CommandRunner, format_command_failure},
    model::ReleaseResult,
};

const SPARSE_INDEX_BASE_URL: &str = "https://index.crates.io";

/// Bounded backoff schedule for transient HTTP 5xx / transport failures against `index.crates.io`.
pub(in crate::release) const DEFAULT_INDEX_RETRY_DELAYS: &[Duration] = &[
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

/// Publication status of a specific `(crate, version)` entry in the crates.io sparse index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::release) enum CrateIndexStatus {
    /// Crate does not exist yet (HTTP 404) or does not contain the requested version.
    Missing,
    /// Exact version is published and active (`yanked: false`).
    Published,
    /// Exact version exists in the index with `yanked: true` (cannot be republished; blocks promote).
    Yanked,
}

#[derive(Deserialize)]
struct SparseIndexEntry {
    vers: String,
    #[serde(default)]
    yanked: bool,
}

/// Computes the canonical RFC 2789 sparse index relative path for `crate_name` (lowercased):
/// - len 1 -> `1/<name>`
/// - len 2 -> `2/<name>`
/// - len 3 -> `3/<c1>/<name>`
/// - len >= 4 -> `<c1c2>/<c3c4>/<name>`
pub(super) fn sparse_index_rel_path(crate_name: &str) -> ReleaseResult<String> {
    if crate_name.is_empty()
        || crate_name.len() > 64
        || !crate_name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !crate_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(format!("Invalid crate name for sparse index lookup: {crate_name:?}").into());
    }
    let lower = crate_name.to_ascii_lowercase();
    let rel = match lower.len() {
        1 => format!("1/{lower}"),
        2 => format!("2/{lower}"),
        3 => {
            let p1 = lower.get(..1).unwrap_or_default();
            format!("3/{p1}/{lower}")
        }
        _ => {
            let p1 = lower.get(..2).unwrap_or_default();
            let p2 = lower.get(2..4).unwrap_or_default();
            format!("{p1}/{p2}/{lower}")
        }
    };
    Ok(rel)
}

/// Parses an NDJSON crates.io sparse index body and classifies `version`.
pub(super) fn parse_index_lines(body: &str, version: &str) -> ReleaseResult<CrateIndexStatus> {
    let mut found: Option<bool> = None;
    for (idx, raw_line) in body.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: SparseIndexEntry = serde_json::from_str(line).map_err(|err| {
            format!(
                "Invalid JSON on sparse index line {}: {err}",
                idx.saturating_add(1)
            )
        })?;
        if entry.vers == version {
            found = Some(entry.yanked);
        }
    }
    Ok(match found {
        None => CrateIndexStatus::Missing,
        Some(false) => CrateIndexStatus::Published,
        Some(true) => CrateIndexStatus::Yanked,
    })
}

/// Splits the body and trailing HTTP status code produced by `curl -w "\n%{http_code}"`.
pub(in crate::release) fn parse_curl_http_response(stdout: &str) -> ReleaseResult<(&str, u16)> {
    let trimmed_end = stdout.trim_end_matches('\r');
    let (body, code_str) = match trimmed_end.rsplit_once('\n') {
        Some((body, code_line)) => (body, code_line.trim()),
        None => ("", trimmed_end.trim()),
    };
    let status: u16 = code_str.parse().map_err(|_| {
        format!("Unexpected trailing HTTP status code from curl HTTP request: {code_str:?}")
    })?;
    Ok((body, status))
}

/// Queries the crates.io sparse index for a single `(crate_name, version)` with bounded retries on
/// transient 5xx/429/transport errors.
pub(super) fn query_crate_status_with(
    runner: &dyn CommandRunner,
    cwd: &Path,
    crate_name: &str,
    version: &str,
    retry_delays: &[Duration],
) -> ReleaseResult<CrateIndexStatus> {
    let rel_path = sparse_index_rel_path(crate_name)?;
    let url = format!("{SPARSE_INDEX_BASE_URL}/{rel_path}");
    let args = [
        "-sS",
        "--proto",
        "=https",
        "--max-time",
        "30",
        "-H",
        "Cache-Control: no-cache",
        "-w",
        "\n%{http_code}",
        url.as_str(),
    ];

    let total_attempts = retry_delays.len().saturating_add(1);
    let mut last_transient_error = String::new();

    for attempt in 0..total_attempts {
        match runner.run_capture(cwd, "curl", &args) {
            Ok(output) if output.success => {
                let (body, http_status) = parse_curl_http_response(&output.stdout)?;
                match http_status {
                    404 => return Ok(CrateIndexStatus::Missing),
                    200 => return parse_index_lines(body, version),
                    429 | 500..=599 => {
                        last_transient_error = format!(
                            "Transient HTTP {http_status} querying crates.io sparse index for {crate_name}@{version}"
                        );
                    }
                    other => {
                        return Err(format!(
                            "Unexpected HTTP {other} querying crates.io sparse index for {crate_name}@{version}"
                        )
                        .into());
                    }
                }
            }
            Ok(output) => {
                last_transient_error = format_command_failure("curl", &args, &output);
            }
            Err(err) => {
                last_transient_error = err.to_string();
            }
        }

        if let Some(&delay) = retry_delays.get(attempt)
            && !delay.is_zero()
        {
            thread::sleep(delay);
        }
    }

    Err(format!(
        "Sparse index lookup for {crate_name}@{version} failed after {total_attempts} attempt(s): {last_transient_error}"
    )
    .into())
}

/// Queries the crates.io sparse index for all 6 crates in [`PUBLISHABLE_CRATES`].
pub(in crate::release) fn query_workspace_crates(
    runner: &dyn CommandRunner,
    cwd: &Path,
    version: &str,
    retry_delays: &[Duration],
) -> ReleaseResult<BTreeMap<&'static str, CrateIndexStatus>> {
    let mut statuses = BTreeMap::new();
    for crate_name in PUBLISHABLE_CRATES {
        let status = query_crate_status_with(runner, cwd, crate_name, version, retry_delays)?;
        statuses.insert(crate_name, status);
    }
    Ok(statuses)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::release::command::CommandOutput;

    struct QueueRunner {
        responses: RefCell<Vec<CommandOutput>>,
        calls: RefCell<Vec<(String, Vec<String>)>>,
    }

    impl QueueRunner {
        fn new(responses: Vec<CommandOutput>) -> Self {
            Self {
                responses: RefCell::new(responses),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for QueueRunner {
        fn run_capture(
            &self,
            _cwd: &Path,
            program: &str,
            args: &[&str],
        ) -> ReleaseResult<CommandOutput> {
            self.calls.borrow_mut().push((
                program.to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            ));
            let mut queue = self.responses.borrow_mut();
            if queue.is_empty() {
                return Err("QueueRunner exhausted".into());
            }
            Ok(queue.remove(0))
        }
    }

    #[test]
    fn computes_rfc_2789_sparse_index_paths() {
        assert_eq!(sparse_index_rel_path("a").unwrap(), "1/a");
        assert_eq!(sparse_index_rel_path("ab").unwrap(), "2/ab");
        assert_eq!(sparse_index_rel_path("abc").unwrap(), "3/a/abc");
        assert_eq!(
            sparse_index_rel_path("Kat0-Pipeline").unwrap(),
            "ka/t0/kat0-pipeline"
        );
        assert_eq!(
            sparse_index_rel_path("kat0-pipeline-protocol").unwrap(),
            "ka/t0/kat0-pipeline-protocol"
        );
        assert!(sparse_index_rel_path("").is_err());
        assert!(sparse_index_rel_path("../etc").is_err());
        assert!(sparse_index_rel_path("-bad").is_err());
    }

    #[test]
    fn parses_sparse_index_json_lines_for_missing_published_and_yanked() {
        let body = "\
{\"name\":\"kat0-pipeline\",\"vers\":\"0.17.2\",\"deps\":[],\"yanked\":false}\n\
{\"name\":\"kat0-pipeline\",\"vers\":\"0.18.0\",\"deps\":[],\"yanked\":true}\n\
{\"name\":\"kat0-pipeline\",\"vers\":\"0.18.1\",\"deps\":[],\"yanked\":false}\n";

        assert_eq!(
            parse_index_lines(body, "0.17.2").unwrap(),
            CrateIndexStatus::Published
        );
        assert_eq!(
            parse_index_lines(body, "0.18.0").unwrap(),
            CrateIndexStatus::Yanked
        );
        assert_eq!(
            parse_index_lines(body, "0.18.1").unwrap(),
            CrateIndexStatus::Published
        );
        assert_eq!(
            parse_index_lines(body, "0.19.0").unwrap(),
            CrateIndexStatus::Missing
        );
        assert!(parse_index_lines("{not-json", "0.18.0").is_err());
    }

    #[test]
    fn classifies_404_200_retries_5xx_and_rejects_4xx() {
        let runner = QueueRunner::new(vec![
            CommandOutput {
                success: true,
                code: Some(0),
                stdout: "Not Found\n404".to_owned(),
                stderr: String::new(),
            },
            CommandOutput {
                success: true,
                code: Some(0),
                stdout: "Service Unavailable\n503".to_owned(),
                stderr: String::new(),
            },
            CommandOutput {
                success: true,
                code: Some(0),
                stdout: "{\"name\":\"kat0-pipeline\",\"vers\":\"0.18.0\",\"yanked\":false}\n200"
                    .to_owned(),
                stderr: String::new(),
            },
            CommandOutput {
                success: true,
                code: Some(0),
                stdout: "Bad Request\n400".to_owned(),
                stderr: String::new(),
            },
        ]);

        let cwd = Path::new(".");
        assert_eq!(
            query_crate_status_with(&runner, cwd, "kat0-pipeline", "0.18.0", &[]).unwrap(),
            CrateIndexStatus::Missing
        );
        // Verify curl never passes `-f` and enforces `--proto =https`.
        {
            let calls = runner.calls.borrow();
            let first_call = &calls[0];
            assert_eq!(first_call.0, "curl");
            assert!(
                !first_call
                    .1
                    .iter()
                    .any(|arg| arg == "-f" || arg == "--fail")
            );
            assert!(first_call.1.windows(2).any(|w| w == ["--proto", "=https"]));
        }

        // 503 retries once and succeeds on 200.
        assert_eq!(
            query_crate_status_with(&runner, cwd, "kat0-pipeline", "0.18.0", &[Duration::ZERO])
                .unwrap(),
            CrateIndexStatus::Published
        );

        // 400 fails immediately without retrying.
        assert!(
            query_crate_status_with(
                &runner,
                cwd,
                "kat0-pipeline",
                "0.18.0",
                &[Duration::ZERO, Duration::ZERO]
            )
            .is_err()
        );
    }
}
