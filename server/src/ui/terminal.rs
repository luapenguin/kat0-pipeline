// SPDX-License-Identifier: AGPL-3.0-only

use std::{
    collections::HashMap,
    env,
    io::{self, IsTerminal as _, Write},
    path::Path,
};
#[cfg(unix)]
use std::{
    fs::File,
    process::{Command, Stdio},
};

use kat0_pipeline_protocol::{
    model::{Job, Row, Snapshot, Status},
    v3::{Event, RunState, TerminalStatus},
};

const BOLD: &str = "\x1b[1m";
const CYAN: &str = "\x1b[36m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const DIM: &str = "\x1b[2m";
const RESET: &str = "\x1b[0m";
const CLEAR_LINE: &str = "\r\x1b[K";

const DEFAULT_TTY_WIDTH: usize = 100;
const MIN_TTY_WIDTH: usize = 56;
const MAX_JOB_COL_WIDTH: usize = 28;
const DURATION_COL_WIDTH: usize = 8;

/// Stage-grouped, column-aligned live terminal presenter.
/// Uses single-line in-place ANSI updates when attached to an interactive TTY (preventing
/// line-wrap corruption on `\r\x1b[K`) and untruncated plain aligned lines in non-TTY,
/// `TERM=dumb`, or `CI` logs.
pub(crate) struct TerminalPresenter<W: Write = io::Stdout> {
    writer: W,
    is_tty: bool,
    verbose: bool,
    width: usize,
    next_number: usize,
    number_width: usize,
    job_col_width: usize,
    job_stages: HashMap<String, String>,
    current_stage: Option<String>,
    item_numbers: HashMap<(String, Option<String>), usize>,
    active_line: bool,
}

impl TerminalPresenter<io::Stdout> {
    pub(crate) fn stdout_with_options(verbose: bool) -> Self {
        let stdout = io::stdout();
        let term = env::var("TERM").ok();
        let ci = env::var("CI").ok();
        let is_tty =
            should_use_interactive_tty(stdout.is_terminal(), term.as_deref(), ci.as_deref());
        let width = if is_tty {
            detect_terminal_width()
        } else {
            DEFAULT_TTY_WIDTH
        };
        Self::with_options(stdout, is_tty, width, verbose)
    }
}

impl<W: Write> TerminalPresenter<W> {
    #[cfg(test)]
    pub(crate) fn with_width(writer: W, is_tty: bool, width: usize) -> Self {
        Self::with_options(writer, is_tty, width, false)
    }

    pub(crate) fn with_options(writer: W, is_tty: bool, width: usize, verbose: bool) -> Self {
        Self {
            writer,
            is_tty,
            verbose,
            width: width.max(MIN_TTY_WIDTH),
            next_number: 1,
            number_width: 2,
            job_col_width: 16,
            job_stages: HashMap::new(),
            current_stage: None,
            item_numbers: HashMap::new(),
            active_line: false,
        }
    }

    pub(crate) fn on_start(&mut self, state: &RunState) {
        let definition = state.snapshot().definition();
        let tests = definition.test_case_count();
        let workers = state.workers();
        self.number_width = tests.max(1).to_string().len().max(2);
        let max_job_title = definition
            .jobs()
            .filter(|job| job.is_test)
            .map(|job| job.title.chars().count())
            .max()
            .unwrap_or(16);
        self.job_col_width = if self.is_tty {
            let tty_cap = (self.width / 3).clamp(12, MAX_JOB_COL_WIDTH);
            max_job_title.clamp(12, tty_cap)
        } else {
            // Never truncate job titles in non-TTY / CI logs.
            max_job_title.max(12)
        };

        self.job_stages.clear();
        for column in &definition.columns {
            for job in &column.jobs {
                self.job_stages.insert(job.id.clone(), column.title.clone());
            }
        }

        let case_word = if tests == 1 { "case" } else { "cases" };
        let worker_word = if workers == 1 { "worker" } else { "workers" };
        let _ = writeln!(
            self.writer,
            "\nRunning {tests} {case_word} using {workers} {worker_word}"
        );
        let _ = self.writer.flush();
    }

    pub(crate) fn on_event(&mut self, event: &Event, state: &RunState) {
        let snapshot = state.snapshot();
        match event {
            Event::JobStarted { job_id, .. } => {
                if let Some(job) = find_job(snapshot, job_id) {
                    if job.is_test && job.cases.is_empty() {
                        let number = self.number_for(job_id, None);
                        self.ensure_stage(job_id);
                        self.show_active(Some(number), &job.title, None);
                    } else if !job.is_test {
                        self.ensure_stage(job_id);
                        self.show_active(None, &job.title, None);
                    }
                }
            }
            Event::CaseStarted {
                job_id, case_id, ..
            } => {
                if let Some((job_title, case_title)) = case_parts(snapshot, job_id, case_id) {
                    let number = self.number_for(job_id, Some(case_id));
                    self.ensure_stage(job_id);
                    self.show_active(Some(number), job_title, Some(case_title));
                }
            }
            Event::StepStarted {
                job_id,
                case_id,
                step_id,
                ..
            } => {
                if let Some(step_title) = step_title(snapshot, job_id, case_id.as_deref(), step_id)
                {
                    if let Some(case_id) = case_id.as_deref() {
                        if let Some((job_title, case_title)) = case_parts(snapshot, job_id, case_id)
                        {
                            let number = self.number_for(job_id, Some(case_id));
                            self.ensure_stage(job_id);
                            self.show_active_step(
                                Some(number),
                                job_title,
                                Some(case_title),
                                step_title,
                            );
                        }
                    } else if let Some(job) = find_job(snapshot, job_id) {
                        let number = (job.is_test && job.cases.is_empty())
                            .then(|| self.number_for(job_id, None));
                        self.ensure_stage(job_id);
                        self.show_active_step(number, &job.title, None, step_title);
                    }
                }
            }
            Event::StepFinished {
                job_id,
                case_id,
                step_id,
                status,
                ..
            } if self.verbose => {
                if let Some(step_title) = step_title(snapshot, job_id, case_id.as_deref(), step_id)
                {
                    let row = match case_id.as_deref() {
                        Some(case_id) => snapshot.case_row(job_id, case_id, Some(step_id)),
                        None => snapshot.row(job_id, Some(step_id)),
                    };
                    self.print_step_completed(step_title, *status, row);
                }
            }
            Event::CaseFinished {
                job_id,
                case_id,
                status,
                ..
            } => {
                if let Some((job_title, case_title)) = case_parts(snapshot, job_id, case_id) {
                    let number = self.number_for(job_id, Some(case_id));
                    let row = snapshot.case_row(job_id, case_id, None);
                    self.ensure_stage(job_id);
                    self.print_completed(Some(number), job_title, Some(case_title), *status, row);
                }
            }
            Event::JobFinished { job_id, status, .. } => {
                if let Some(job) = find_job(snapshot, job_id) {
                    let row = snapshot.row(job_id, None);
                    if job.is_test && job.cases.is_empty() {
                        let is_empty_skipped =
                            job.steps.is_empty() && *status == TerminalStatus::Skipped;
                        let number = (!is_empty_skipped).then(|| self.number_for(job_id, None));
                        self.ensure_stage(job_id);
                        self.print_completed(number, &job.title, None, *status, row);
                    } else if !job.is_test {
                        self.ensure_stage(job_id);
                        self.print_completed(None, &job.title, None, *status, row);
                    }
                }
            }
            Event::GraphExpanded {
                parent_job_id,
                payload_sha256,
                added_columns,
                added_jobs,
            } => {
                let mut added_count = 0usize;
                for column in added_columns {
                    for job in &column.jobs {
                        self.job_stages.insert(job.id.clone(), column.title.clone());
                        added_count += 1;
                    }
                }
                let last_col_title = snapshot
                    .definition()
                    .columns
                    .last()
                    .map(|col| col.title.clone())
                    .unwrap_or_default();
                for job in added_jobs {
                    self.job_stages
                        .insert(job.id.clone(), last_col_title.clone());
                    added_count += 1;
                }
                let tests = snapshot.definition().test_case_count();
                self.number_width = self.number_width.max(tests.max(1).to_string().len().max(2));
                self.clear_active_if_needed();
                let short_sha = payload_sha256.get(..12).unwrap_or(payload_sha256.as_str());
                let job_word = if added_count == 1 { "job" } else { "jobs" };
                let _ = writeln!(
                    self.writer,
                    "  ↳ expanded {added_count} dynamic {job_word} from {parent_job_id} (sha256:{short_sha})"
                );
                let _ = self.writer.flush();
            }
            _ => {}
        }
    }

    pub(crate) fn on_finish(&mut self, state: &RunState, report_path: Option<&Path>) {
        self.clear_active_if_needed();
        let snapshot = state.snapshot();
        let summary = snapshot.summary();
        let passed = summary.cases_passed;
        let flaky = summary.cases_flaky;
        let failed = summary.cases_failed;
        let skipped = summary.cases_skipped;
        let jobs_skipped = summary.jobs_skipped;
        let case_word = if passed == 1 { "case" } else { "cases" };
        let job_word = if jobs_skipped == 1 { "job" } else { "jobs" };
        let elapsed = format_duration(summary.duration_ms);
        let flaky_part = if flaky > 0 {
            if self.is_tty {
                format!(", {YELLOW}{flaky} flaky{RESET}")
            } else {
                format!(", {flaky} flaky")
            }
        } else {
            String::new()
        };
        let skipped_cases_part = if skipped > 0 {
            if self.is_tty {
                format!(", {DIM}{skipped} skipped{RESET}")
            } else {
                format!(", {skipped} skipped")
            }
        } else {
            String::new()
        };
        let skipped_jobs_part = if jobs_skipped > 0 {
            if self.is_tty {
                format!(" {DIM}({jobs_skipped} {job_word} skipped){RESET}")
            } else {
                format!(" ({jobs_skipped} {job_word} skipped)")
            }
        } else {
            String::new()
        };
        let cancelled_part = if snapshot.status == Status::Cancelled {
            if self.is_tty {
                format!(" {YELLOW}[cancelled]{RESET}")
            } else {
                " [cancelled]".to_owned()
            }
        } else {
            String::new()
        };
        let _ = writeln!(self.writer);
        if self.is_tty {
            let _ = writeln!(
                self.writer,
                "  {GREEN}{passed} {case_word} passed{RESET}{flaky_part}, {RED}{failed} failed{RESET}{skipped_cases_part}{skipped_jobs_part}{cancelled_part} ({elapsed})"
            );
        } else {
            let _ = writeln!(
                self.writer,
                "  {passed} {case_word} passed{flaky_part}, {failed} failed{skipped_cases_part}{skipped_jobs_part}{cancelled_part} ({elapsed})"
            );
        }
        if let Some(path) = report_path {
            let _ = writeln!(self.writer, "  Report: {}", path.display());
        }
        let diagnostics = snapshot.diagnostics();
        if !diagnostics.is_empty() {
            let _ = writeln!(self.writer);
            if self.is_tty {
                let _ = writeln!(self.writer, "  {BOLD}Diagnostics:{RESET}");
            } else {
                let _ = writeln!(self.writer, "  Diagnostics:");
            }
            for hint in diagnostics {
                let origin_label = hint.origin.label();
                if self.is_tty {
                    let _ = writeln!(
                        self.writer,
                        "    {YELLOW}[{origin_label}]{RESET} {} {DIM}({}){RESET}",
                        hint.summary, hint.code
                    );
                } else {
                    let _ = writeln!(
                        self.writer,
                        "    [{origin_label}] {} ({})",
                        hint.summary, hint.code
                    );
                }
                if let Some(file) = &hint.source_file {
                    if let Some(line) = hint.source_line {
                        let _ = writeln!(self.writer, "      Location: {file}:{line}");
                    } else {
                        let _ = writeln!(self.writer, "      Location: {file}");
                    }
                }
                if let Some(sha) = &hint.last_passed_git_sha {
                    let short: String = sha.chars().take(8).collect();
                    let _ = writeln!(self.writer, "      Last green: {short}");
                }
                let _ = writeln!(self.writer, "      Cause: {}", hint.probable_cause);
                if !hint.suggested_fixes.is_empty() {
                    let _ = writeln!(self.writer, "      Fix:");
                    for (idx, fix) in hint.suggested_fixes.iter().enumerate() {
                        let _ = writeln!(self.writer, "        {}. {fix}", idx + 1);
                    }
                }
                if let Some(rerun) = &hint.rerun_command {
                    let _ = writeln!(self.writer, "      Rerun: {rerun}");
                }
            }
        }
        let _ = self.writer.flush();
    }

    fn ensure_stage(&mut self, job_id: &str) {
        let Some(stage) = self.job_stages.get(job_id) else {
            return;
        };
        if self.current_stage.as_deref() == Some(stage.as_str()) {
            return;
        }
        let stage = stage.clone();
        self.clear_active_if_needed();
        if self.is_tty {
            let _ = writeln!(self.writer, "\n  {BOLD}{CYAN}{stage}{RESET}");
        } else {
            let _ = writeln!(self.writer, "\n  {stage}");
        }
        self.current_stage = Some(stage);
    }

    fn number_for(&mut self, job_id: &str, case_id: Option<&str>) -> usize {
        let key = (job_id.to_owned(), case_id.map(str::to_owned));
        if let Some(&existing) = self.item_numbers.get(&key) {
            existing
        } else {
            let assigned = self.next_number;
            self.next_number += 1;
            self.item_numbers.insert(key, assigned);
            assigned
        }
    }

    fn show_active(&mut self, number: Option<usize>, job_title: &str, case_title: Option<&str>) {
        if !self.is_tty {
            return;
        }
        self.clear_active_if_needed();
        let line = self.format_row(RowSpec {
            symbol: "…",
            symbol_color: DIM,
            number,
            job_title,
            case_title,
            meta: "running",
        });
        let _ = write!(self.writer, "{line}");
        let _ = self.writer.flush();
        self.active_line = true;
    }

    fn show_active_step(
        &mut self,
        number: Option<usize>,
        job_title: &str,
        case_title: Option<&str>,
        step_title: &str,
    ) {
        if !self.is_tty {
            return;
        }
        let max_line = self.width.saturating_sub(1);
        let prefix_len = 9 + self.number_width;
        let meta_width = DURATION_COL_WIDTH.max("running".len());
        let body_budget = max_line.saturating_sub(prefix_len + 2 + meta_width);
        match (number, case_title) {
            (Some(_), Some(case_text)) => {
                let job_col = self.job_col_width.min(body_budget.max(1));
                let detail_budget = body_budget.saturating_sub(job_col + 2);
                let combined = format_with_step(case_text, step_title, detail_budget);
                self.show_active(number, job_title, Some(&combined));
            }
            (Some(_), None) => {
                self.show_active(number, job_title, Some(&format!("› {step_title}")));
            }
            (None, _) => {
                let combined = format_with_step(job_title, step_title, body_budget);
                self.show_active(None, &combined, None);
            }
        }
    }

    fn print_step_completed(
        &mut self,
        step_title: &str,
        status: TerminalStatus,
        row: Option<&Row>,
    ) {
        self.clear_active_if_needed();
        let (symbol, color) = status_symbol_and_color(status);
        let meta = format_meta(status, row);
        if self.is_tty {
            let _ = writeln!(
                self.writer,
                "        {color}{symbol}{RESET}  {DIM}{step_title} ({meta}){RESET}"
            );
        } else {
            let _ = writeln!(self.writer, "        {symbol}  {step_title} ({meta})");
        }
        let _ = self.writer.flush();
    }

    fn print_completed(
        &mut self,
        number: Option<usize>,
        job_title: &str,
        case_title: Option<&str>,
        status: TerminalStatus,
        row: Option<&Row>,
    ) {
        self.clear_active_if_needed();
        let (symbol, color) = status_symbol_and_color(status);
        let meta = format_meta(status, row);
        let line = self.format_row(RowSpec {
            symbol,
            symbol_color: color,
            number,
            job_title,
            case_title,
            meta: &meta,
        });
        let _ = writeln!(self.writer, "{line}");
        let _ = self.writer.flush();
    }

    fn format_row(&self, row: RowSpec<'_>) -> String {
        let num = match row.number {
            Some(n) => format!("{n:>width$}", width = self.number_width),
            None => format!("{:>width$}", "·", width = self.number_width),
        };
        // Keep one spare column on TTYs so terminals never wrap onto a second physical line.
        let max_line = self.width.saturating_sub(1);
        // Layout: "    " (4) + symbol (1) + "  " (2) + num (number_width) + "  " (2) = 9 + number_width.
        let prefix_len = 9 + self.number_width;
        let meta_width = DURATION_COL_WIDTH.max(row.meta.chars().count());
        let body_budget = max_line.saturating_sub(prefix_len + 2 + meta_width);

        let body = if row.number.is_some() {
            let job_col = if self.is_tty {
                self.job_col_width.min(body_budget.max(1))
            } else {
                self.job_col_width.max(row.job_title.chars().count())
            };
            let job_cell = pad_or_truncate(row.job_title, job_col);
            match row.case_title {
                Some(case_text) => {
                    let detail_budget = body_budget.saturating_sub(job_col + 2);
                    let detail = if self.is_tty {
                        pad_or_truncate(case_text, detail_budget)
                    } else {
                        case_text.to_owned()
                    };
                    if detail.is_empty() {
                        job_cell
                    } else {
                        format!("{job_cell}  {detail}")
                    }
                }
                None => {
                    if self.is_tty {
                        pad_or_truncate(&job_cell, body_budget)
                    } else {
                        job_cell
                    }
                }
            }
        } else if self.is_tty {
            pad_or_truncate(row.job_title, body_budget)
        } else {
            pad_or_truncate(
                row.job_title,
                self.job_col_width.max(row.job_title.chars().count()),
            )
        };

        let meta_cell = format!("{:>meta_width$}", row.meta);
        if self.is_tty {
            let body_color = if row.symbol == "-" { DIM } else { "" };
            let body_reset = if row.symbol == "-" { RESET } else { "" };
            format!(
                "    {}{}{RESET}  {DIM}{num}{RESET}  {body_color}{body}{body_reset}  {DIM}{meta_cell}{RESET}",
                row.symbol_color, row.symbol
            )
        } else {
            format!("    {}  {num}  {body}  {meta_cell}", row.symbol)
        }
    }

    fn clear_active_if_needed(&mut self) {
        if self.active_line {
            let _ = write!(self.writer, "{CLEAR_LINE}");
            self.active_line = false;
        }
    }

    #[cfg(test)]
    fn into_inner(self) -> W {
        self.writer
    }
}

struct RowSpec<'a> {
    symbol: &'a str,
    symbol_color: &'a str,
    number: Option<usize>,
    job_title: &'a str,
    case_title: Option<&'a str>,
    meta: &'a str,
}

fn should_use_interactive_tty(stdout_is_tty: bool, term: Option<&str>, ci: Option<&str>) -> bool {
    if !stdout_is_tty {
        return false;
    }
    if term.is_some_and(|value| value.trim().eq_ignore_ascii_case("dumb")) {
        return false;
    }
    if ci.is_some_and(is_truthy_env) {
        return false;
    }
    true
}

fn is_truthy_env(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("0")
        && !trimmed.eq_ignore_ascii_case("false")
}

fn detect_terminal_width() -> usize {
    if let Ok(raw) = env::var("COLUMNS")
        && let Ok(cols) = raw.trim().parse::<usize>()
        && cols >= MIN_TTY_WIDTH
    {
        return cols;
    }
    #[cfg(unix)]
    if let Ok(tty) = File::open("/dev/tty") {
        let mut cmd = Command::new("stty");
        cmd.arg("size")
            .stdin(Stdio::from(tty))
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        crate::signal::scrub_std_child_env(&mut cmd);
        if let Ok(output) = cmd.output()
            && output.status.success()
            && let Ok(text) = std::str::from_utf8(&output.stdout)
            && let Some(cols) = text
                .split_whitespace()
                .nth(1)
                .and_then(|value| value.parse::<usize>().ok())
            && cols >= MIN_TTY_WIDTH
        {
            return cols;
        }
    }
    DEFAULT_TTY_WIDTH
}

fn format_with_step(primary: &str, step_title: &str, budget: usize) -> String {
    const SEP: &str = " › ";
    let sep_len = SEP.chars().count();
    let primary_len = primary.chars().count();
    let step_len = step_title.chars().count();
    if primary_len + sep_len + step_len <= budget {
        return format!("{primary}{SEP}{step_title}");
    }
    if budget <= sep_len + 4 {
        return truncate_text(step_title, budget);
    }
    let available = budget - sep_len;
    let step_budget = step_len.min((available / 2).max(available.saturating_sub(primary_len)));
    let primary_budget = available.saturating_sub(step_budget);
    format!(
        "{}{SEP}{}",
        truncate_text(primary, primary_budget),
        truncate_text(step_title, step_budget)
    )
}

fn truncate_text(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= width {
        text.to_owned()
    } else if width == 1 {
        "…".to_owned()
    } else {
        let mut out: String = text.chars().take(width - 1).collect();
        out.push('…');
        out
    }
}

fn pad_or_truncate(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= width {
        let mut out = String::with_capacity(text.len() + (width - count));
        out.push_str(text);
        for _ in count..width {
            out.push(' ');
        }
        out
    } else if width == 1 {
        "…".to_owned()
    } else {
        let mut out: String = text.chars().take(width - 1).collect();
        out.push('…');
        out
    }
}

fn status_symbol_and_color(status: TerminalStatus) -> (&'static str, &'static str) {
    match status {
        TerminalStatus::Passed => ("✓", GREEN),
        TerminalStatus::Failed => ("✘", RED),
        TerminalStatus::Cancelled => ("⊘", YELLOW),
        TerminalStatus::Skipped | _ => ("-", DIM),
    }
}

fn format_meta(status: TerminalStatus, row: Option<&Row>) -> String {
    let duration_ms = row.and_then(|r| r.duration_ms);
    let skip_reason = row.and_then(|r| r.skip_reason);
    let flaky = row.is_some_and(Row::is_flaky);
    let attempt = row.map_or(1, Row::current_attempt);
    match (status, duration_ms) {
        (TerminalStatus::Skipped, _) => match skip_reason {
            Some(reason) => format!("skipped ({})", reason.label()),
            None => "skipped".to_owned(),
        },
        (TerminalStatus::Cancelled, Some(ms)) => format!("cancelled ({})", format_duration(ms)),
        (TerminalStatus::Cancelled, None) => "cancelled".to_owned(),
        (TerminalStatus::Passed, Some(ms)) if flaky => {
            format!("{} (flaky, attempt {attempt})", format_duration(ms))
        }
        (TerminalStatus::Failed, Some(ms)) if attempt > 1 => {
            format!("{} (attempt {attempt})", format_duration(ms))
        }
        (_, Some(ms)) => format_duration(ms),
        (_, None) => "—".to_owned(),
    }
}

fn find_job<'a>(snapshot: &'a Snapshot, job_id: &str) -> Option<&'a Job> {
    snapshot.definition().jobs().find(|job| job.id == job_id)
}

fn case_parts<'a>(
    snapshot: &'a Snapshot,
    job_id: &str,
    case_id: &str,
) -> Option<(&'a str, &'a str)> {
    let job = find_job(snapshot, job_id)?;
    let case = job.cases.iter().find(|case| case.id == case_id)?;
    Some((job.title.as_str(), case.title.as_str()))
}

fn step_title<'a>(
    snapshot: &'a Snapshot,
    job_id: &str,
    case_id: Option<&str>,
    step_id: &str,
) -> Option<&'a str> {
    let job = find_job(snapshot, job_id)?;
    let steps = match case_id {
        Some(case_id) => &job.cases.iter().find(|case| case.id == case_id)?.steps,
        None => &job.steps,
    };
    steps
        .iter()
        .find(|step| step.id == step_id)
        .map(|step| step.title.as_str())
}

pub(crate) fn format_duration(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1_000.0)
    } else {
        let minutes = ms / 60_000;
        let seconds = (ms % 60_000) as f64 / 1_000.0;
        format!("{minutes}m {seconds:.1}s")
    }
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
mod tests;
