// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency, bounded JUnit XML 1.0 scanner supporting `<testsuites>`, `<testsuite>`,
//! `<testcase>`, `<failure>`, `<error>`, and `<skipped>` elements without recursion.

use std::collections::BTreeMap;

use kat0_pipeline_protocol::{
    model::{FailureKind, SkipReason},
    v3::TerminalStatus,
};

use crate::{
    EngineError,
    diagnostics::{extract_source_location, normalize_safe_source_file},
};

use super::{IngestOptions, ParsedCase, ParsedSuite, bound_excerpt, seconds_to_ms};

pub(super) fn parse_junit_xml(
    text: &str,
    options: &IngestOptions,
) -> Result<Vec<ParsedSuite>, EngineError> {
    let trimmed = text.trim();
    if !trimmed.starts_with('<') {
        return Err(EngineError::new(
            "JUnit XML input must start with an XML tag",
        ));
    }
    if trimmed.contains("<!DOCTYPE") || trimmed.contains("<!ENTITY") {
        return Err(EngineError::new(
            "JUnit XML DOCTYPE and ENTITY declarations are rejected for security",
        ));
    }

    let mut suites: Vec<ParsedSuite> = Vec::new();
    let mut current_suite: Option<ParsedSuite> = None;
    let mut current_case: Option<ParsedCase> = None;
    let mut pos = 0usize;

    while let Some(slice) = trimmed.get(pos..) {
        let Some(lt_rel) = slice.find('<') else {
            break;
        };
        let tag_start = pos + lt_rel;
        let Some(from_tag) = trimmed.get(tag_start..) else {
            break;
        };

        // Skip XML comments `<!-- ... -->`.
        if let Some(after_comment) = from_tag.strip_prefix("<!--") {
            let Some(end_rel) = after_comment.find("-->") else {
                return Err(EngineError::new("Unterminated XML comment in JUnit input"));
            };
            pos = tag_start + 4 + end_rel + 3;
            continue;
        }
        // Skip CDATA `<![CDATA[ ... ]]>`.
        if let Some(after_cdata) = from_tag.strip_prefix("<![CDATA[") {
            let Some(end_rel) = after_cdata.find("]]>") else {
                return Err(EngineError::new(
                    "Unterminated CDATA section in JUnit input",
                ));
            };
            pos = tag_start + 9 + end_rel + 3;
            continue;
        }
        // Skip XML processing instructions `<? ... ?>`.
        if let Some(after_pi) = from_tag.strip_prefix("<?") {
            let Some(end_rel) = after_pi.find("?>") else {
                return Err(EngineError::new(
                    "Unterminated XML processing instruction in JUnit input",
                ));
            };
            pos = tag_start + 2 + end_rel + 2;
            continue;
        }

        let Some(gt_end) = find_xml_tag_end(trimmed, tag_start + 1) else {
            return Err(EngineError::new("Unterminated XML tag in JUnit input"));
        };
        let Some(tag_body) = trimmed.get(tag_start + 1..gt_end).map(str::trim) else {
            return Err(EngineError::new("Unterminated XML tag in JUnit input"));
        };
        pos = gt_end + 1;
        if tag_body.is_empty() {
            continue;
        }

        if let Some(closing) = tag_body.strip_prefix('/') {
            let tag_name = closing.trim();
            match tag_name {
                "testcase" => {
                    if let Some(case) = current_case.take() {
                        push_junit_case(&mut current_suite, case, options);
                    }
                }
                "testsuite" => {
                    if let Some(case) = current_case.take() {
                        push_junit_case(&mut current_suite, case, options);
                    }
                    if let Some(suite) = current_suite.take()
                        && !suite.cases.is_empty()
                    {
                        suites.push(suite);
                    }
                }
                _ => {}
            }
            continue;
        }

        let self_closing = tag_body.ends_with('/');
        let inner = tag_body.strip_suffix('/').unwrap_or(tag_body).trim();
        let (tag_name, attr_slice) = split_tag_name(inner);
        let attrs = parse_xml_attributes(attr_slice)?;

        match tag_name {
            "testsuite" => {
                if let Some(prev) = current_suite.take()
                    && !prev.cases.is_empty()
                {
                    suites.push(prev);
                }
                let suite_name = attrs
                    .get("name")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| options.default_job_title.clone());
                let suite = ParsedSuite {
                    raw_id: suite_name.clone(),
                    title: suite_name,
                    cases: Vec::new(),
                };
                if !self_closing {
                    current_suite = Some(suite);
                }
            }
            "testcase" => {
                if let Some(prev_case) = current_case.take() {
                    push_junit_case(&mut current_suite, prev_case, options);
                }
                let name = attrs
                    .get("name")
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "testcase".to_owned());
                let classname = attrs.get("classname").cloned().unwrap_or_default();
                let raw_id = if classname.is_empty() {
                    name.clone()
                } else {
                    format!("{classname}::{name}")
                };
                let duration_ms = attrs
                    .get("time")
                    .and_then(|raw| raw.parse::<f64>().ok())
                    .map(seconds_to_ms)
                    .unwrap_or(0);
                let explicit_loc = attrs
                    .get("file")
                    .and_then(|f| normalize_safe_source_file(f))
                    .and_then(|safe| {
                        attrs
                            .get("line")
                            .and_then(|raw| raw.parse::<u32>().ok())
                            .filter(|&line| line >= 1)
                            .map(|line| (safe, line))
                    });
                let case = ParsedCase {
                    raw_id,
                    title: name,
                    status: TerminalStatus::Passed,
                    duration_ms,
                    failure_kind: None,
                    skip_reason: None,
                    steps: Vec::new(),
                    error_excerpt: None,
                    source_location: explicit_loc,
                };
                if self_closing {
                    push_junit_case(&mut current_suite, case, options);
                } else {
                    current_case = Some(case);
                }
            }
            "failure" => {
                if let Some(case) = current_case.as_mut() {
                    let kind = attrs
                        .get("type")
                        .map(|t| classify_junit_failure_kind(t))
                        .unwrap_or(FailureKind::Assertion);
                    case.status = TerminalStatus::Failed;
                    case.failure_kind = Some(kind);
                    case.skip_reason = None;
                    let inner_text = if self_closing {
                        String::new()
                    } else {
                        extract_junit_element_text(trimmed, pos, "failure")
                    };
                    record_junit_failure_excerpt(
                        case,
                        attrs.get("message").map(String::as_str),
                        &inner_text,
                    );
                }
            }
            "error" => {
                if let Some(case) = current_case.as_mut() {
                    let kind = attrs
                        .get("type")
                        .map(|t| classify_junit_failure_kind(t))
                        .unwrap_or(FailureKind::Execution);
                    case.status = TerminalStatus::Failed;
                    case.failure_kind = Some(kind);
                    case.skip_reason = None;
                    let inner_text = if self_closing {
                        String::new()
                    } else {
                        extract_junit_element_text(trimmed, pos, "error")
                    };
                    record_junit_failure_excerpt(
                        case,
                        attrs.get("message").map(String::as_str),
                        &inner_text,
                    );
                }
            }
            "skipped" => {
                if let Some(case) = current_case.as_mut()
                    && case.status == TerminalStatus::Passed
                {
                    case.status = TerminalStatus::Skipped;
                    case.skip_reason = Some(SkipReason::Filtered);
                }
            }
            _ => {}
        }
    }

    if let Some(case) = current_case.take() {
        push_junit_case(&mut current_suite, case, options);
    }
    if let Some(suite) = current_suite.take()
        && !suite.cases.is_empty()
    {
        suites.push(suite);
    }

    Ok(suites)
}

fn push_junit_case(
    current_suite: &mut Option<ParsedSuite>,
    case: ParsedCase,
    options: &IngestOptions,
) {
    let suite = current_suite.get_or_insert_with(|| ParsedSuite {
        raw_id: options.default_job_id.clone(),
        title: options.default_job_title.clone(),
        cases: Vec::new(),
    });
    suite.cases.push(case);
}

fn classify_junit_failure_kind(raw_type: &str) -> FailureKind {
    let lower = raw_type.to_ascii_lowercase();
    if lower.contains("timeout") {
        FailureKind::Timeout
    } else if lower.contains("startup") || lower.contains("setup") {
        FailureKind::Startup
    } else if lower.contains("assert") || lower.contains("expect") {
        FailureKind::Assertion
    } else {
        FailureKind::Execution
    }
}

fn find_xml_tag_end(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_tag_name(inner: &str) -> (&str, &str) {
    match inner.find(|ch: char| ch.is_ascii_whitespace()) {
        Some(idx) => inner
            .split_at_checked(idx)
            .map(|(head, tail)| (head, tail.trim()))
            .unwrap_or((inner, "")),
        None => (inner, ""),
    }
}

fn parse_xml_attributes(raw: &str) -> Result<BTreeMap<String, String>, EngineError> {
    let mut attrs = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while bytes
            .get(pos)
            .is_some_and(|b| *b != b'=' && !b.is_ascii_whitespace())
        {
            pos += 1;
        }
        let name = raw
            .get(name_start..pos)
            .ok_or_else(|| EngineError::new("Invalid XML attribute name span"))?;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            return Err(EngineError::new(format!(
                "Malformed XML attribute near {name:?}"
            )));
        }
        pos += 1;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        let Some(&quote) = bytes.get(pos).filter(|&&b| b == b'"' || b == b'\'') else {
            return Err(EngineError::new(format!(
                "Unquoted XML attribute value for {name:?}"
            )));
        };
        pos += 1;
        let val_start = pos;
        while bytes.get(pos).is_some_and(|&b| b != quote) {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(EngineError::new(format!(
                "Unterminated XML attribute value for {name:?}"
            )));
        }
        let val_raw = raw
            .get(val_start..pos)
            .ok_or_else(|| EngineError::new(format!("Invalid XML attribute value for {name:?}")))?;
        let val = decode_xml_entities(val_raw);
        pos += 1;
        attrs.insert(name.to_owned(), val);
    }

    Ok(attrs)
}

fn decode_xml_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        if let Some((entity, remaining)) = after.split_once(';') {
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                num if num.starts_with('#') => {
                    let parsed = if let Some(hex) = num.strip_prefix("#x") {
                        u32::from_str_radix(hex, 16).ok()
                    } else if let Some(hex) = num.strip_prefix("#X") {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        num.strip_prefix('#')
                            .and_then(|dec| dec.parse::<u32>().ok())
                    };
                    if let Some(ch) = parsed.and_then(char::from_u32)
                        && !ch.is_control()
                    {
                        out.push(ch);
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
            rest = remaining;
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn extract_junit_element_text(xml: &str, start_pos: usize, tag_name: &str) -> String {
    let close_tag = format!("</{tag_name}>");
    let Some((raw, _)) = xml.get(start_pos..).and_then(|s| s.split_once(&close_tag)) else {
        return String::new();
    };
    let stripped = raw
        .trim()
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw);
    decode_xml_entities(stripped)
}

fn record_junit_failure_excerpt(case: &mut ParsedCase, message: Option<&str>, inner_text: &str) {
    let mut parts = Vec::new();
    if let Some(msg) = message.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(msg);
    }
    let trimmed_body = inner_text.trim();
    if !trimmed_body.is_empty() {
        parts.push(trimmed_body);
    }
    if parts.is_empty() {
        return;
    }
    let combined = bound_excerpt(&parts.join("\n"));
    if case.source_location.is_none() {
        case.source_location = extract_source_location(&combined);
    }
    case.error_excerpt = Some(combined);
}
