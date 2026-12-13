// SPDX-License-Identifier: AGPL-3.0-only

use kat0_pipeline_protocol::v3::decode_line;

use super::*;

const FIXTURE_V3: &str = include_str!("../../fixtures/web_regression_v3.ndjson");

fn render_fixture(is_tty: bool, width: usize) -> String {
    let mut lines = FIXTURE_V3.lines().filter(|line| !line.trim().is_empty());
    let first = decode_line(lines.next().unwrap()).unwrap();
    let mut state = RunState::start(first).unwrap();
    let mut presenter = TerminalPresenter::with_width(Vec::new(), is_tty, width);
    presenter.on_start(&state);
    for line in lines {
        let event = decode_line(line).unwrap();
        state.apply(event.clone()).unwrap();
        presenter.on_event(&event, &state);
    }
    presenter.on_finish(&state, Some(Path::new("/tmp/run-1/index.html")));
    String::from_utf8(presenter.into_inner()).unwrap()
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn plain_ci_output_is_stage_grouped_column_aligned_and_ansi_free() {
    let output = render_fixture(false, 100);
    assert!(!output.contains('\x1b'));
    assert!(output.contains("Running 3 cases using 1 worker"));
    assert!(output.contains("\n  Prepare\n"));
    assert!(output.contains("\n  Regression\n"));
    assert!(output.contains("\n  Cleanup\n"));
    assert!(output.contains(
        "    ✓   1  Functionality      Create user and assign to team with reload persistence      1.5s"
    ));
    assert!(output.contains(
        "    ✘   2  Errors & recovery  Controlled DNS write races preserve draft and commit real retries      1.4s"
    ));
    assert!(output.contains(
        "    -   3  Errors & recovery  Controlled Menu Builder writes keep draft and ignore obsolete responses   skipped"
    ));
    assert!(output.contains("  1 case passed, 1 failed, 1 skipped (6.4s)"));
    assert!(output.contains("  Report: /tmp/run-1/index.html"));
}

#[test]
fn summary_separates_empty_skipped_jobs_from_skipped_cases() {
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Suite","description":"Empty aspect","columns":[{"title":"Regression","jobs":[{"id":"auth","title":"Auth","is_test":true,"dependencies":[],"steps":[],"cases":[{"id":"login","title":"Sign in","steps":[]}]},{"id":"perf","title":"Performance","is_test":true,"dependencies":[],"steps":[],"cases":[]}]}]}}"#,
        r#"{"type":"job_started","job_id":"auth","at_ms":0}"#,
        r#"{"type":"case_started","job_id":"auth","case_id":"login","at_ms":0}"#,
        r#"{"type":"case_finished","job_id":"auth","case_id":"login","status":"passed","at_ms":100}"#,
        r#"{"type":"job_finished","job_id":"auth","status":"passed","at_ms":100}"#,
        r#"{"type":"job_finished","job_id":"perf","status":"skipped","at_ms":100}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":100}"#,
    ];
    let mut state = RunState::start(decode_line(lines[0]).unwrap()).unwrap();
    let mut presenter = TerminalPresenter::with_width(Vec::new(), false, 100);
    presenter.on_start(&state);
    for line in &lines[1..] {
        let event = decode_line(line).unwrap();
        state.apply(event.clone()).unwrap();
        presenter.on_event(&event, &state);
    }
    presenter.on_finish(&state, None);
    let output = String::from_utf8(presenter.into_inner()).unwrap();
    assert!(output.contains("Running 1 case using 1 worker"));
    assert!(output.contains("  1 case passed, 0 failed (1 job skipped) (100ms)"));
}

#[test]
fn non_tty_does_not_truncate_long_job_titles_and_verbose_shows_steps() {
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Long","description":"CI log readability","columns":[{"title":"Regression","jobs":[{"id":"orgs","title":"Organizations filters and pagination workflows","is_test":true,"dependencies":[],"steps":[],"cases":[{"id":"filter","title":"Filters by name and preserves sort order","steps":[]}]}]}]}}"#,
        r#"{"type":"job_started","job_id":"orgs","at_ms":0}"#,
        r#"{"type":"case_started","job_id":"orgs","case_id":"filter","at_ms":0}"#,
        r#"{"type":"step_started","job_id":"orgs","case_id":"filter","step_id":"apply","title":"Apply search filter","at_ms":5}"#,
        r#"{"type":"step_finished","job_id":"orgs","case_id":"filter","step_id":"apply","status":"passed","at_ms":85}"#,
        r#"{"type":"case_finished","job_id":"orgs","case_id":"filter","status":"passed","at_ms":100}"#,
        r#"{"type":"job_finished","job_id":"orgs","status":"passed","at_ms":100}"#,
        r#"{"type":"run_finished","status":"passed","elapsed_ms":100}"#,
    ];
    let mut state = RunState::start(decode_line(lines[0]).unwrap()).unwrap();
    let mut presenter = TerminalPresenter::with_options(Vec::new(), false, 80, true);
    presenter.on_start(&state);
    for line in &lines[1..] {
        let event = decode_line(line).unwrap();
        state.apply(event.clone()).unwrap();
        presenter.on_event(&event, &state);
    }
    presenter.on_finish(&state, None);
    let output = String::from_utf8(presenter.into_inner()).unwrap();
    assert!(output.contains("Organizations filters and pagination workflows"));
    assert!(output.contains("Filters by name and preserves sort order"));
    assert!(output.contains("Apply search filter (80ms)"));

    // TTY mode shows active step inline without exceeding terminal width.
    let mut tty_state = RunState::start(decode_line(lines[0]).unwrap()).unwrap();
    let mut tty = TerminalPresenter::with_options(Vec::new(), true, 90, false);
    tty.on_start(&tty_state);
    for line in &lines[1..] {
        let event = decode_line(line).unwrap();
        tty_state.apply(event.clone()).unwrap();
        tty.on_event(&event, &tty_state);
    }
    tty.on_finish(&tty_state, None);
    let tty_out = String::from_utf8(tty.into_inner()).unwrap();
    assert!(tty_out.contains("› Apply"));
}

#[test]
fn interactive_tty_detection_disables_redraw_for_non_tty_dumb_term_and_ci() {
    assert!(!should_use_interactive_tty(
        false,
        Some("xterm-256color"),
        None
    ));
    assert!(!should_use_interactive_tty(true, Some("dumb"), None));
    assert!(!should_use_interactive_tty(true, Some(" DUMB "), None));
    assert!(!should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("true")
    ));
    assert!(!should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("1")
    ));
    assert!(!should_use_interactive_tty(true, None, Some("yes")));

    assert!(should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        None
    ));
    assert!(should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("")
    ));
    assert!(should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("0")
    ));
    assert!(should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("false")
    ));
    assert!(should_use_interactive_tty(
        true,
        Some("xterm-256color"),
        Some("FALSE")
    ));
    assert!(should_use_interactive_tty(true, None, None));
}

#[test]
fn non_tty_prints_full_case_titles_without_running_carriage_returns() {
    let lines = [
        r#"{"type":"run_started","schema_version":3,"workers":1,"definition":{"title":"Access","description":"CI log cleanliness","columns":[{"title":"Regression","jobs":[{"id":"access","title":"Access management","is_test":true,"dependencies":[],"steps":[],"cases":[{"id":"c1","title":"Access management loads authenticated editors and custom viewer permissions","steps":[]},{"id":"c2","title":"Access editors, custom viewers, and role revocation keep audit history","steps":[]}]}]}]}}"#,
        r#"{"type":"job_started","job_id":"access","at_ms":0}"#,
        r#"{"type":"case_started","job_id":"access","case_id":"c1","at_ms":0}"#,
        r#"{"type":"step_started","job_id":"access","case_id":"c1","step_id":"s1","title":"Open permissions tab","at_ms":10}"#,
        r#"{"type":"step_finished","job_id":"access","case_id":"c1","step_id":"s1","status":"passed","at_ms":50}"#,
        r#"{"type":"case_finished","job_id":"access","case_id":"c1","status":"passed","at_ms":60}"#,
        r#"{"type":"case_started","job_id":"access","case_id":"c2","at_ms":60}"#,
        r#"{"type":"case_finished","job_id":"access","case_id":"c2","status":"failed","at_ms":120}"#,
        r#"{"type":"job_finished","job_id":"access","status":"failed","at_ms":120}"#,
        r#"{"type":"run_finished","status":"failed","elapsed_ms":120}"#,
    ];
    let mut state = RunState::start(decode_line(lines[0]).unwrap()).unwrap();
    // Narrow nominal width ensures non-TTY mode never falls back to TTY truncation.
    let mut presenter = TerminalPresenter::with_width(Vec::new(), false, MIN_TTY_WIDTH);
    presenter.on_start(&state);
    for line in &lines[1..] {
        let event = decode_line(line).unwrap();
        state.apply(event.clone()).unwrap();
        presenter.on_event(&event, &state);
    }
    presenter.on_finish(&state, None);
    let output = String::from_utf8(presenter.into_inner()).unwrap();

    assert!(
        !output.contains('\r'),
        "non-TTY log must not emit CR redraws"
    );
    assert!(
        !output.contains('\x1b'),
        "non-TTY log must not emit ANSI escapes"
    );
    assert!(
        !output.contains("running"),
        "non-TTY log must omit intermediate running lines"
    );
    assert!(
        !output.contains('…'),
        "non-TTY log must not truncate titles"
    );
    assert!(output.contains(
        "✓   1  Access management  Access management loads authenticated editors and custom viewer permissions"
    ));
    assert!(output.contains(
        "✘   2  Access management  Access editors, custom viewers, and role revocation keep audit history"
    ));
}

#[test]
fn tty_output_truncates_rows_to_terminal_width_to_prevent_in_place_wrapping() {
    let width = 80;
    let output = render_fixture(true, width);
    assert!(output.contains(CLEAR_LINE));
    assert!(output.contains(GREEN));
    assert!(output.contains(RED));
    for segment in output.split('\r') {
        for line in segment.lines() {
            let plain = strip_ansi(line);
            if plain.starts_with("    ") {
                assert!(
                    plain.chars().count() < width,
                    "TTY row exceeded width {width}: {plain:?} (len={})",
                    plain.chars().count()
                );
            }
        }
    }
}
