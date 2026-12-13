// SPDX-License-Identifier: AGPL-3.0-only

//! Safe source-location extraction, git SHA normalization, and bounded text sanitization.

use kat0_pipeline_protocol::limits::{MAX_GIT_SHA_BYTES, MAX_SOURCE_FILE_BYTES};

pub(super) fn short_sha(sha: &str) -> &str {
    let len = sha.len().min(8);
    &sha[..len]
}

pub(super) fn normalize_git_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_GIT_SHA_BYTES
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Validates and normalizes a repository-relative POSIX source path for
/// [`kat0_pipeline_protocol::model::DiagnosticHint::source_file`].
pub(crate) fn normalize_safe_source_file(raw: &str) -> Option<String> {
    let mut trimmed = raw.trim();
    while let Some(rest) = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix(".\\"))
    {
        trimmed = rest;
    }
    if trimmed.is_empty()
        || trimmed.len() > MAX_SOURCE_FILE_BYTES
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let normalized = if trimmed.contains('\\') {
        trimmed.replace('\\', "/")
    } else {
        trimmed.to_owned()
    };
    if normalized.len() > MAX_SOURCE_FILE_BYTES {
        return None;
    }
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
    }
    Some(normalized)
}

fn has_known_source_extension(path: &str) -> bool {
    let Some((_, ext)) = path.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "rs" | "py"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "kt"
            | "kts"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hh"
            | "hpp"
            | "cs"
            | "rb"
            | "php"
            | "sh"
            | "toml"
            | "json"
            | "yml"
            | "yaml"
            | "sql"
            | "html"
            | "css"
            | "svelte"
            | "vue"
    )
}

/// Pure, linear-time extractor finding the first safe repository-relative `file:line` location
/// inside bounded error output from Rust (`rustc`/`cargo test`), `pytest`, `vitest`/`jest`, or JUnit.
///
/// Rejects absolute paths, URLs, parent-directory traversal (`..`), and non-source tokens such as
/// `127.0.0.1:8080`.
pub fn extract_source_location(excerpt: &str) -> Option<(String, u32)> {
    for line in excerpt.lines() {
        // 1. Python traceback format: `File "tests/test_api.py", line 42`
        if let Some(loc) = extract_python_traceback_location(line) {
            return Some(loc);
        }
        // 2. Token-level `path:line` or `path:line:col` (rustc `-->`, Rust panic, pytest, vitest/jest, JUnit).
        for raw_token in line.split_whitespace() {
            if let Some(loc) = parse_colon_location_token(raw_token) {
                return Some(loc);
            }
        }
    }
    None
}

fn extract_python_traceback_location(line: &str) -> Option<(String, u32)> {
    let marker = "File \"";
    let start = line.find(marker)?;
    let rest = &line[start + marker.len()..];
    let quote_end = rest.find('"')?;
    let raw_path = &rest[..quote_end];
    let after_quote = &rest[quote_end + 1..];
    let line_marker = ", line ";
    let line_pos = after_quote.find(line_marker)?;
    let digits_str = &after_quote[line_pos + line_marker.len()..];
    let digits_len = digits_str.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let line_num = digits_str[..digits_len].parse::<u32>().ok()?;
    if line_num == 0 {
        return None;
    }
    let safe_path = normalize_safe_source_file(raw_path)?;
    has_known_source_extension(&safe_path).then_some((safe_path, line_num))
}

fn parse_colon_location_token(raw: &str) -> Option<(String, u32)> {
    let trimmed = raw.trim_matches(|ch: char| {
        matches!(
            ch,
            '(' | ')' | '[' | ']' | '<' | '>' | '\'' | '"' | ',' | ';' | ':' | '`'
        )
    });
    if trimmed.is_empty() || trimmed.contains("://") {
        return None;
    }
    let (before_last, last) = trimmed.rsplit_once(':')?;
    let last_num = last.parse::<u32>().ok()?;
    if last_num == 0 {
        return None;
    }
    // Check `path:line:col` first, then `path:line`.
    if let Some((path_part, line_part)) = before_last.rsplit_once(':')
        && !line_part.is_empty()
        && line_part.bytes().all(|b| b.is_ascii_digit())
        && let Ok(line_num) = line_part.parse::<u32>()
        && line_num >= 1
        && let Some(safe) = normalize_safe_source_file(path_part)
        && has_known_source_extension(&safe)
    {
        return Some((safe, line_num));
    }
    let safe = normalize_safe_source_file(before_last)?;
    has_known_source_extension(&safe).then_some((safe, last_num))
}

pub(super) fn sanitize_bounded(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_bytes));
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_control() || ch.is_whitespace() {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if cleaned.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        cleaned.push(mapped);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}
