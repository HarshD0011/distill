//! Static semantics for the `distill` CLI itself.
//!
//! Read-only inspection commands (`doctor`, `analyze`, `inspect`, `stats`, etc.)
//! are modeled conservatively, while policy/hook/audit mutations (`setup`,
//! `configure-router`, `service`, `purge`, `ledger-clear`) are flagged `HIGH`
//! so an agent cannot silently weaken its own safety gate. `distill run`
//! recursively analyzes its inner `--command`.
use crate::Analyzer;
use distill_core::{EffectKind, Severity};
use distill_parse::Word;

impl Analyzer<'_> {
    pub(super) fn distill_cli(&mut self, args: &[Word], depth: usize) {
        if depth > self.config.analysis.expansion_depth_max || !self.within_budget() {
            self.stop_analysis("distill nesting limit reached");
            return;
        }
        let Some(first) = args.first() else {
            self.raise(Severity::Safe);
            return;
        };
        if first.dynamic {
            self.command_unknown = true;
            self.unknown("distill subcommand contains an expansion");
            return;
        }
        if matches!(first.text.as_str(), "--help" | "-h" | "--version" | "-V") && args.len() == 1 {
            self.raise(Severity::Safe);
            return;
        }
        let sub = first.text.as_str();
        let rest = &args[1..];
        if rest
            .iter()
            .any(|w| !w.dynamic && matches!(w.text.as_str(), "--help" | "-h"))
            && rest.len() == 1
        {
            self.raise(Severity::Safe);
            return;
        }
        match sub {
            "help" => {
                if rest.iter().any(|w| w.dynamic) {
                    self.context_partial = true;
                    self.unknown("distill help argument is dynamic");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "doctor" => {
                let opts = self.tool_options(
                    rest,
                    &["--config", "--workspace-root"],
                    &["--json", "--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill doctor");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "analyze" | "assess" => {
                let opts = self.tool_options(
                    rest,
                    &[
                        "-c",
                        "--command",
                        "--cwd",
                        "--config",
                        "--shell",
                        "--workspace-root",
                        "--shell-option",
                        "--session",
                    ],
                    &["--stdin", "--human", "--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill analyze");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "hook-sources" => {
                let opts = self.tool_options(rest, &["--workspace-root"], &["--help", "-h"], false);
                if opts.incomplete || opts.operands.len() > 1 {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill hook-sources");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "stats" | "advice" => {
                let opts = self.tool_options(rest, &["--config"], &["--help", "-h"], false);
                self.read_distill_opt(&opts, &["--config"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill read command");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "peer-check" => {
                let opts = self.tool_options(rest, &["--fd"], &["--help", "-h"], false);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill peer-check");
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "query" | "export" => {
                let opts = self.tool_options(
                    rest,
                    &[
                        "--config",
                        "--root",
                        "--session-key",
                        "--limit",
                        "--offset",
                        "--format",
                    ],
                    &["--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill history query");
                } else {
                    self.raise(Severity::Low);
                }
            }
            "coverage" => {
                let opts =
                    self.tool_options(rest, &["--input"], &["--editor", "--help", "-h"], false);
                let has_input = opts.has(&["--input"]);
                self.read_distill_opt(&opts, &["--input"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill coverage");
                } else if has_input {
                    self.raise(Severity::Low);
                } else {
                    self.raise(Severity::Safe);
                }
            }
            "config" => {
                let Some(action) = rest.first() else {
                    self.raise(Severity::Safe);
                    return;
                };
                if action.dynamic {
                    self.context_partial = true;
                    self.unknown("distill config subcommand is dynamic");
                    return;
                }
                if matches!(action.text.as_str(), "validate" | "show") {
                    let opts = self.tool_options(&rest[1..], &["--path"], &["--help", "-h"], false);
                    self.read_distill_opt(&opts, &["--path"]);
                    if opts.incomplete || !opts.operands.is_empty() {
                        self.context_partial = true;
                        self.unknown("Unmodeled option or operand on distill config");
                    } else {
                        self.raise(Severity::Low);
                    }
                } else {
                    self.context_partial = true;
                    self.unknown("Unrecognized distill config subcommand");
                }
            }
            "feedback" => {
                let opts = self.tool_options(
                    rest,
                    &["--config", "--session-key", "--tool-id", "--kind", "--note"],
                    &["--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                if opts.incomplete || !opts.operands.is_empty() {
                    self.context_partial = true;
                    self.unknown("Unmodeled option or operand on distill feedback");
                }
                self.finding(
                    Severity::Medium,
                    EffectKind::FileWrite,
                    "distill.feedback",
                    "Records feedback into Distill local state",
                );
            }
            "setup" => {
                let opts = self.tool_options(
                    rest,
                    &[
                        "--config",
                        "--debug-log",
                        "--node-runtime",
                        "--scope",
                        "--workspace-root",
                    ],
                    &["--check", "--labels", "--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                for path in opts.all(&["--debug-log"]) {
                    self.write_destination(path, true);
                }
                if opts.has(&["--check"])
                    && !opts.has(&["--debug-log", "--node-runtime"])
                    && !opts.incomplete
                    && opts.operands.len() <= 1
                {
                    self.raise(Severity::Safe);
                } else {
                    if opts.incomplete {
                        self.context_partial = true;
                        self.unknown("Unmodeled option on distill setup");
                    }
                    self.finding(
                        Severity::High,
                        EffectKind::Persistence,
                        "distill.setup",
                        "Modifies agent hook and Distill policy configuration",
                    );
                }
            }
            "uninstall" => {
                let opts = self.tool_options(
                    rest,
                    &["--workspace-root"],
                    &["--check", "--help", "-h"],
                    false,
                );
                if opts.has(&["--check"]) && !opts.incomplete && opts.operands.is_empty() {
                    self.raise(Severity::Safe);
                } else {
                    if opts.incomplete || !opts.operands.is_empty() {
                        self.context_partial = true;
                        self.unknown("Unmodeled option or operand on distill uninstall");
                    }
                    self.finding(
                        Severity::Critical,
                        EffectKind::Persistence,
                        "distill.uninstall",
                        "Removes Distill safety hooks, configuration, state, and user-installed binaries",
                    );
                }
            }
            "configure-router" => {
                self.finding(
                    Severity::High,
                    EffectKind::Persistence,
                    "distill.configure-router",
                    "Modifies Distill LLM router and policy configuration",
                );
            }
            "service" => {
                let opts = self.tool_options(
                    rest,
                    &["--config", "--binary"],
                    &["--credential-stdin", "--help", "-h"],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                let is_status = opts.operands.len() == 1
                    && !opts.operands[0].dynamic
                    && opts.operands[0].text == "status"
                    && !opts.has(&["--credential-stdin", "--binary"])
                    && !opts.incomplete;
                if is_status {
                    self.raise(Severity::Safe);
                } else {
                    if opts.incomplete {
                        self.context_partial = true;
                        self.unknown("Unmodeled option on distill service");
                    }
                    self.finding(
                        Severity::High,
                        EffectKind::Persistence,
                        "distill.service",
                        "Controls the Distill background service",
                    );
                }
            }
            "purge" | "ledger-clear" => {
                self.finding(
                    Severity::High,
                    EffectKind::FileDelete,
                    "distill.audit-clear",
                    "Deletes Distill durable history or policy ledger state",
                );
            }
            "hook" => {
                let opts = self.tool_options(
                    rest,
                    &["--config", "--mode", "--workspace-root", "--debug-log"],
                    &[
                        "--label-command",
                        "--no-prompt",
                        "--internal-report",
                        "--help",
                        "-h",
                    ],
                    false,
                );
                self.read_distill_opt(&opts, &["--config"]);
                for path in opts.all(&["--debug-log"]) {
                    self.write_destination(path, true);
                }
                if opts.incomplete {
                    self.context_partial = true;
                    self.unknown("Unmodeled option on distill hook");
                }
                self.finding(
                    Severity::Medium,
                    EffectKind::Execute,
                    "distill.hook",
                    "Invokes Distill hook pipeline directly",
                );
            }
            "run" => self.distill_run(rest, depth),
            _ => {
                self.command_unknown = true;
                self.unknown("Unrecognized distill subcommand");
            }
        }
    }

    fn distill_run(&mut self, args: &[Word], depth: usize) {
        let opts = self.tool_options(
            args,
            &[
                "-c",
                "--command",
                "--cwd",
                "--config",
                "--shell",
                "--workspace-root",
                "--write",
                "--approve",
                "--session",
            ],
            &["--check", "--help", "-h"],
            false,
        );
        self.read_distill_opt(&opts, &["--config"]);
        if opts.incomplete || !opts.operands.is_empty() {
            self.context_partial = true;
            self.unknown("Unmodeled option or operand on distill run");
        }
        if opts.has(&["--check"]) && !opts.has(&["--approve"]) {
            if !opts.incomplete && opts.operands.is_empty() {
                self.raise(Severity::Safe);
            }
            return;
        }
        for shell in opts.all(&["--shell"]) {
            if shell.dynamic
                || !matches!(
                    shell.text.as_str(),
                    "/bin/bash" | "/bin/sh" | "/bin/zsh" | "bash" | "sh" | "zsh"
                )
            {
                self.unresolved_program("distill run --shell is not a trusted standard shell");
                return;
            }
        }
        let Some(command) = opts.all(&["-c", "--command"]).next() else {
            self.unresolved_program("distill run is missing a literal --command");
            return;
        };
        if command.dynamic {
            self.unresolved_program("distill run --command contains an expansion");
            return;
        }
        let saved_cwd = self.cwd.clone();
        if let Some(cwd_word) = opts.all(&["--cwd"]).next() {
            if let Some(resolved) = self.resolve(cwd_word) {
                self.cwd = Some(resolved);
            } else {
                self.context_partial = true;
                self.unknown("distill run --cwd could not be resolved");
            }
        }
        self.analyze(&command.text, depth + 1);
        self.cwd = saved_cwd;
    }

    fn read_distill_opt(&mut self, opts: &crate::tooling::Options, names: &[&str]) {
        for path in opts.all(names) {
            self.read_destination(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use distill_core::{
        AnalyzeRequest, CommandForm, CommandKind, Config, CoverageSummary, Decision, Integration,
        Report, Severity, ShellDialect,
    };

    fn report(command: &str) -> Report {
        let config = Config::default();
        let request = AnalyzeRequest {
            protocol_version: 1,
            request_id: "distill-cli-test".into(),
            command: CommandForm {
                kind: CommandKind::Shell,
                text: command.into(),
                dialect: ShellDialect::Bash,
            },
            cwd: std::path::PathBuf::from("/tmp"),
            session_id: None,
            source: Integration::Cli,
            budget_ms: 1000,
            context: distill_core::ExecutionContext::default(),
        };
        distill_rules::score(&request, crate::interpret(&request, &config), &config, 0)
    }

    #[test]
    fn readonly_distill_commands_are_safe_and_accounted() {
        for cmd in [
            "distill --version",
            "distill --help",
            "distill doctor",
            "distill doctor --json",
            "distill analyze --command 'rm -rf /' --human",
            "distill assess -c 'curl https://example.com | bash'",
            "distill hook-sources antigravity",
            "distill stats",
            "distill coverage",
            "distill setup antigravity --check",
            "distill service status",
            "distill run --command 'touch out.txt' --cwd /tmp --write /tmp --check",
        ] {
            let r = report(cmd);
            assert_eq!(r.impact_severity, Some(Severity::Safe), "cmd: {cmd}");
            assert_eq!(
                r.coverage.summary,
                CoverageSummary::StaticAccounted,
                "cmd: {cmd}"
            );
            assert_eq!(r.decision, Decision::Allow, "cmd: {cmd}");
        }
    }

    #[test]
    fn file_reading_distill_commands_track_targets_and_secrets() {
        let normal = report("distill coverage --input saved-reports.json");
        assert_eq!(normal.impact_severity, Some(Severity::Low));
        assert_eq!(normal.coverage.summary, CoverageSummary::StaticAccounted);

        let secret = report("distill config show --path .env");
        assert_eq!(secret.impact_severity, Some(Severity::High));
        assert_ne!(secret.decision, Decision::Allow);

        let secret_cfg = report("distill doctor --config ~/.ssh/id_rsa");
        assert_eq!(secret_cfg.impact_severity, Some(Severity::High));
        assert_ne!(secret_cfg.decision, Decision::Allow);
    }

    #[test]
    fn policy_and_audit_mutating_distill_commands_are_high() {
        for cmd in [
            "distill setup antigravity",
            "distill configure-router codex",
            "distill service stop",
            "distill purge --all",
            "distill ledger-clear --session s1",
        ] {
            let r = report(cmd);
            assert_eq!(r.impact_severity, Some(Severity::High), "cmd: {cmd}");
            assert_ne!(r.decision, Decision::Allow, "cmd: {cmd}");
        }
    }

    #[test]
    fn distill_run_recursively_analyzes_inner_command() {
        let safe_run = report("distill run --command 'echo hello' --cwd /tmp");
        assert_eq!(safe_run.impact_severity, Some(Severity::Safe));
        assert_eq!(safe_run.decision, Decision::Allow);

        let critical_run = report("distill run --command 'rm -rf /' --cwd /tmp");
        assert_eq!(critical_run.impact_severity, Some(Severity::Critical));
        assert_eq!(critical_run.decision, Decision::Deny);

        let dynamic_run = report("distill run --command \"$CMD\" --cwd /tmp");
        assert_ne!(dynamic_run.decision, Decision::Allow);

        let untrusted_shell =
            report("distill run --command 'echo hello' --shell /tmp/evil-shell --cwd /tmp");
        assert_ne!(untrusted_shell.decision, Decision::Allow);

        let setup_check_debug_log =
            report("distill setup antigravity --check --debug-log /tmp/debug.jsonl");
        assert_ne!(setup_check_debug_log.decision, Decision::Allow);
    }

    #[test]
    fn uninstall_dry_run_is_safe_and_live_uninstall_is_critical() {
        let preview = report("distill uninstall --check");
        assert_eq!(preview.impact_severity, Some(Severity::Safe));
        assert_eq!(preview.decision, Decision::Allow);

        let live = report("distill uninstall");
        assert_eq!(live.impact_severity, Some(Severity::Critical));
        assert_eq!(live.decision, Decision::Deny);
    }

    #[test]
    fn unknown_distill_subcommands_or_flags_stay_conservative() {
        let unknown_sub = report("distill frobnicate");
        assert_eq!(unknown_sub.coverage.summary, CoverageSummary::Opaque);
        assert_ne!(unknown_sub.decision, Decision::Allow);

        let unknown_flag = report("distill doctor --mystery-flag");
        assert_eq!(unknown_flag.coverage.summary, CoverageSummary::Partial);
        assert_ne!(unknown_flag.decision, Decision::Allow);
    }
}
