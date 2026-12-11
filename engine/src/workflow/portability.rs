// SPDX-License-Identifier: AGPL-3.0-only

use serde::{Deserialize, Serialize};

use super::{CompiledWorkflow, StepCommand};

/// Static cross-platform portability warning detected on a native (non-sandboxed) workflow step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortabilityIssue {
    /// Job or dynamic template ID containing the non-portable step.
    pub job_id: String,
    /// Step ID within `job_id`.
    pub step_id: String,
    /// Stable machine-readable lint code.
    pub code: String,
    /// Human-readable explanation of why the step may diverge between desktop and CI OSes.
    pub message: String,
    /// Actionable suggestion to restore desktop-to-CI parity.
    pub suggestion: String,
}

impl CompiledWorkflow {
    /// Audits all native (non-sandboxed) jobs and dynamic templates for OS-specific shell syntax
    /// that can diverge between desktop and CI runners.
    ///
    /// Jobs configured with a non-native `[sandbox]` profile (Podman, Docker, MicroSandbox,
    /// Apptainer) are considered hermetic and skipped.
    pub fn check_portability(&self) -> Vec<PortabilityIssue> {
        let mut issues = Vec::new();
        for job in self.jobs.values() {
            if job.sandbox.backend != crate::SandboxBackend::Native {
                continue;
            }
            for step in &job.steps {
                lint_step_command(&job.id, &step.id, &step.command, &mut issues);
            }
        }
        for tpl in self.dynamic_templates.values() {
            let effective_backend = tpl
                .job
                .sandbox
                .as_ref()
                .or(tpl.default_sandbox.as_ref())
                .map_or(crate::SandboxBackend::Native, |sb| sb.backend);
            if effective_backend != crate::SandboxBackend::Native {
                continue;
            }
            for step in &tpl.job.steps {
                if let Some(script) = &step.run {
                    lint_shell_script(&tpl.template_id, &step.id, script, &mut issues);
                } else if let Some(argv) = &step.command
                    && let Some(program) = argv.first()
                {
                    lint_exec_program(&tpl.template_id, &step.id, program, &mut issues);
                }
            }
        }
        issues
    }
}

/// Runs [`CompiledWorkflow::check_portability`] as a free function for ergonomic Layer 1 imports.
pub fn check_portability(workflow: &CompiledWorkflow) -> Vec<PortabilityIssue> {
    workflow.check_portability()
}

fn lint_step_command(
    job_id: &str,
    step_id: &str,
    command: &StepCommand,
    issues: &mut Vec<PortabilityIssue>,
) {
    match command {
        StepCommand::Shell(script) => lint_shell_script(job_id, step_id, script, issues),
        StepCommand::Argv { program, .. } => {
            lint_exec_program(job_id, step_id, program, issues);
        }
        StepCommand::Adapter { .. } => {}
    }
}

fn lint_shell_script(
    job_id: &str,
    step_id: &str,
    script: &str,
    issues: &mut Vec<PortabilityIssue>,
) {
    if script.contains("$KAT0_PIPELINE_OUTPUT")
        || script.contains("${KAT0_PIPELINE_OUTPUT}")
        || script.contains("%KAT0_PIPELINE_OUTPUT%")
    {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "output_shell_redirection".to_owned(),
            message: "Step writes to KAT0_PIPELINE_OUTPUT using OS-specific shell redirection"
                .to_owned(),
            suggestion:
                "Use `command = [\"kat0-pipeline\", \"output\", \"set\", \"<KEY>\", \"<VALUE>\"]` or declare a pinned `[sandbox]` profile."
                    .to_owned(),
        });
        return;
    }

    const POSIX_PATTERNS: &[&str] = &[
        "if [",
        "[[ ",
        "export ",
        "$(",
        "printf ",
        "set -e",
        "set -u",
        "touch ",
        "rm -rf",
        "chmod ",
        "mktemp",
        "sh -c",
        "bash -c",
        "/bin/sh",
        "/bin/bash",
        ">> \"$",
        "> \"$",
    ];
    if let Some(hit) = POSIX_PATTERNS.iter().find(|pat| script.contains(*pat)) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "posix_shell_construct".to_owned(),
            message: format!(
                "Native `run` step contains POSIX-specific shell syntax ({hit:?}) that fails under Windows cmd.exe"
            ),
            suggestion:
                "Prefer `command = [...]` (direct exec without a shell) or declare a pinned `[sandbox]` profile for desktop-to-CI parity."
                    .to_owned(),
        });
    }

    let lower = script.to_ascii_lowercase();
    const WINDOWS_PATTERNS: &[&str] = &[
        "cmd /c",
        "cmd.exe",
        "powershell",
        "pwsh",
        "if exist ",
        "type nul",
        "set /p",
        "%errorlevel%",
        ">>\"%",
        ">> \"%",
        ">\"%",
        "> \"%",
    ];
    if let Some(hit) = WINDOWS_PATTERNS.iter().find(|pat| lower.contains(*pat)) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "windows_shell_construct".to_owned(),
            message: format!(
                "Native `run` step contains Windows-specific shell syntax ({hit:?}) that fails under POSIX sh"
            ),
            suggestion:
                "Prefer `command = [...]` (direct exec without a shell) or declare a pinned `[sandbox]` profile for desktop-to-CI parity."
                    .to_owned(),
        });
    }
}

fn lint_exec_program(
    job_id: &str,
    step_id: &str,
    program: &str,
    issues: &mut Vec<PortabilityIssue>,
) {
    let basename = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    const SHELL_BINARIES: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    ];
    if SHELL_BINARIES.contains(&basename.as_str()) {
        issues.push(PortabilityIssue {
            job_id: job_id.to_owned(),
            step_id: step_id.to_owned(),
            code: "shell_binary_invocation".to_owned(),
            message: format!(
                "Native `command` step invokes OS-specific shell binary {program:?} without a `[sandbox]`"
            ),
            suggestion:
                "Invoke the target tool directly via `command = [...]` or declare a pinned `[sandbox]` profile."
                    .to_owned(),
        });
    }
}
