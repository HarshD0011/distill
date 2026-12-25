//! Real execution tests use only harmless commands and disposable fixture paths.
use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};
fn fixture() -> PathBuf {
    let root = std::env::temp_dir().join(distill_core::new_id("distill-runtime-test"));
    fs::create_dir(&root).unwrap();
    root
}
fn cli(root: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_distill"));
    command
        .env("HOME", root.join("home"))
        .env("DISTILL_TRACE_DIR", root.join("no-recorder"));
    command
}
fn check(root: &std::path::Path, source: &str, grants: &[&std::path::Path]) -> Value {
    let mut command = cli(root);
    command
        .args(["run", "--command", source, "--check", "--cwd"])
        .arg(root);
    for grant in grants {
        command.arg("--write").arg(grant);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "status={:?}; stderr={}; stdout={}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn execution_bindings_change_with_dependencies_and_grants() {
    let root = fixture();
    fs::write(root.join("script.py"), "print(1)").unwrap();
    let first = check(&root, "python3 script.py", &[]);
    assert_eq!(
        first["report"]["inspected_files"].as_array().unwrap().len(),
        1
    );
    fs::write(root.join("script.py"), "print(2)").unwrap();
    let second = check(&root, "python3 script.py", &[]);
    assert_ne!(first["execution_binding"], second["execution_binding"]);
    let grant = check(&root, "python3 script.py", &[&root]);
    assert_ne!(grant["execution_binding"], second["execution_binding"]);
    let output = cli(&root)
        .args(["run", "--command", "python3 script.py", "--cwd"])
        .arg(&root)
        .arg("--approve")
        .arg(first["execution_binding"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("stale"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn user_setup_is_pinned_idempotent_and_never_edits_project_hooks() {
    let root = fixture();
    let home = root.join("home");
    fs::create_dir_all(root.join("workspace/.codex")).unwrap();
    fs::write(root.join("workspace/.codex/hooks.json"), "{\"hooks\":{}}\n").unwrap();
    fs::create_dir_all(home.join(".config/distill")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            home.join(".config/distill"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let legacy = home.join(".config/distill/hook-policy-v2-codex.toml");
    let legacy_bytes =
        "# An active older hook still reads these exact bytes.\n[policy]\nhigh = 'deny'\n";
    fs::write(&legacy, legacy_bytes).unwrap();
    let mut command = cli(&root);
    command
        .args(["setup", "codex", "--workspace-root"])
        .arg(root.join("workspace"))
        .arg("--debug-log")
        .arg(root.join("debug with spaces.jsonl"));
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let first = fs::read(home.join(".codex/hooks.json")).unwrap();
    let value: Value = serde_json::from_slice(&first).unwrap();
    let hook = value["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(!hook.contains("python3"));
    assert!(hook.starts_with("/usr/bin/env -u LD_PRELOAD"));
    assert!(hook.contains("hook codex"));
    assert!(!hook.contains("--label-command"));
    assert!(!hook.contains("--workspace-root"));
    assert!(hook.contains("--debug-log"));
    assert!(hook.contains("debug with spaces.jsonl'"));
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(first, fs::read(home.join(".codex/hooks.json")).unwrap());
    assert_eq!(fs::read_to_string(&legacy).unwrap(), legacy_bytes);
    let policy_file = home.join(".config/distill/hook-policy-v3-codex.toml");
    assert!(hook.contains("hook-policy-v3-codex.toml"));
    let mut policy: toml::Value =
        toml::from_str(&fs::read_to_string(&policy_file).unwrap()).unwrap();
    assert_eq!(policy["policy"]["high"].as_str(), Some("deny"));
    policy["policy"]["high"] = toml::Value::String("deny".into());
    fs::write(&policy_file, toml::to_string(&policy).unwrap()).unwrap();
    assert!(command.output().unwrap().status.success());
    let retained: toml::Value = toml::from_str(&fs::read_to_string(&policy_file).unwrap()).unwrap();
    assert_eq!(retained["policy"]["high"].as_str(), Some("deny"));
    assert_eq!(fs::read_to_string(&legacy).unwrap(), legacy_bytes);
    assert!(!home.join(".config/distill/hook-launcher.py").exists());

    // Also verify pure-Rust Antigravity CLI global setup (PreToolUse + Stop).
    let agy = cli(&root).args(["setup", "agy"]).output().unwrap();
    assert!(
        agy.status.success(),
        "{}",
        String::from_utf8_lossy(&agy.stderr)
    );
    let agy_hooks: Value =
        serde_json::from_slice(&fs::read(home.join(".gemini/config/hooks.json")).unwrap()).unwrap();
    assert_eq!(agy_hooks["distill"]["enabled"], true);
    assert_eq!(
        agy_hooks["distill"]["PreToolUse"][0]["matcher"],
        "run_command"
    );
    assert!(agy_hooks["distill"]["Stop"][0]["command"].is_string());

    assert_eq!(
        fs::read_to_string(root.join("workspace/.codex/hooks.json")).unwrap(),
        "{\"hooks\":{}}\n"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn watchdog_returns_high_denial_in_the_correct_hook_schema() {
    use std::{io::Write, process::Stdio};
    let root = fixture();
    let mut child = cli(&root)
        .args(["hook", "codex", "--mode", "advisory"])
        .arg("--debug-log")
        .arg(root.join("debug.jsonl"))
        .env("DISTILL_WATCHDOG_MS", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(serde_json::json!({"hook_event_name":"PermissionRequest", "tool_name":"Bash", "cwd":"/tmp", "tool_input":{"command":"echo hello;".repeat(4000)}}).to_string().as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    assert_eq!(value["hookSpecificOutput"]["decision"]["behavior"], "deny");
    let records = fs::read_to_string(root.join("debug.jsonl")).unwrap();
    let records = records
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.first().unwrap()["stage"], "received");
    assert_eq!(records.last().unwrap()["stage"], "failed");
    assert_eq!(records.last().unwrap()["permission_decision"], "deny");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn router_settings_preserve_other_policy_and_reject_invalid_updates_atomically() {
    use std::{io::Write, process::Stdio};
    let root = fixture();
    let home = root.join("home");
    fs::create_dir_all(home.join(".config/distill")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            home.join(".config/distill"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let legacy = home.join(".config/distill/hook-policy-codex.toml");
    let legacy_bytes = "[policy]\nhigh='deny'\n[service]\nhistory_enabled=true\n";
    fs::write(&legacy, legacy_bytes).unwrap();
    let update = |settings: Value, memory_only: bool| {
        let mut command = cli(&root);
        command.args(["configure-router", "codex"]);
        if memory_only {
            command.arg("--memory-only");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(settings.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let settings = serde_json::json!({"enabled":true,"provider":"llama_cpp","endpoint":"http://127.0.0.1:8080/v1/chat/completions","model":"served-model","api_key_env":""});
    let result = update(settings.clone(), false);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let result: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(result["router"]["model"], "served-model");
    assert_eq!(result["history_enabled"], true);
    let policy = home.join(".config/distill/hook-policy-v3-codex.toml");
    let before = fs::read(&policy).unwrap();
    let config = distill_core::Config::load(Some(&policy)).unwrap();
    assert_eq!(config.policy.high, distill_core::PolicyAction::Deny);
    assert!(config.service.history_enabled);
    assert_eq!(fs::read_to_string(&legacy).unwrap(), legacy_bytes);
    assert_eq!(
        serde_json::from_slice::<Value>(&update(settings, false).stdout).unwrap()["changed"],
        false
    );
    assert!(
        !update(serde_json::json!({"enabled":true,"model":""}), false)
            .status
            .success()
    );
    assert_eq!(fs::read(&policy).unwrap(), before);
    assert!(
        update(serde_json::json!({"enabled":false}), false)
            .status
            .success()
    );
    assert!(
        !distill_core::Config::load(Some(&policy))
            .unwrap()
            .judge
            .enabled
    );
    let memory = update(serde_json::json!({"enabled":false}), true);
    assert!(memory.status.success());
    let config = distill_core::Config::load(Some(&policy)).unwrap();
    assert!(!config.service.history_enabled);
    assert!(!config.history.enabled);
    assert!(!config.ledger.enabled);
    assert_eq!(fs::read_to_string(&legacy).unwrap(), legacy_bytes);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn hook_debug_records_metadata_and_verdicts_without_command_or_output() {
    use std::{io::Write, process::Stdio};
    let root = fixture();
    let log = root.join("debug.jsonl");
    let secret = "debug-private-payload-must-not-be-recorded";
    let mut event = serde_json::json!({
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": root,
        "session_id": "debug-session", "tool_use_id": "debug-tool",
        "tool_input": {"command": format!("echo {secret}"), "workdir": root, "extra": secret},
    });
    for stage in ["PreToolUse", "PostToolUse"] {
        event["hook_event_name"] = serde_json::json!(stage);
        if stage == "PostToolUse" {
            event["tool_response"] = serde_json::json!({"stdout": secret, "exit_code": 0});
        }
        let mut child = cli(&root)
            .args(["hook", "codex", "--mode", "advisory", "--no-prompt"])
            .arg(format!("--debug-log={}", log.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(event.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        if stage == "PreToolUse" {
            assert!(response.get("systemMessage").is_none());
            let message = response["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap();
            assert!(message.contains("Severity: SAFE"));
            assert!(message.contains("Approval risk: HIGH"));
        } else {
            assert_eq!(response, serde_json::json!({}));
        }
    }
    let text = fs::read_to_string(&log).unwrap();
    assert!(!text.contains(secret));
    let records = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 6);
    assert_eq!(records[0]["stage"], "received");
    assert_eq!(records[0]["shell"], Value::Null);
    assert_eq!(records[0]["tool_use_id"], "debug-tool");
    assert_eq!(records[0]["input_digest"], records[1]["input_digest"]);
    assert_eq!(records[1]["stage"], "assessed");
    assert_eq!(records[1]["analysis"]["impact_severity"], "safe");
    assert_eq!(records[1]["analysis"]["approval_risk"], "high");
    assert_eq!(records[1]["analysis"]["decision"], "ask");
    assert_eq!(records[1]["analysis"]["coverage"], "partial");
    assert_eq!(records[2]["stage"], "completed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&log).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn coverage_ranks_unknown_options_without_revealing_argument_values() {
    use std::{io::Write, process::Stdio};
    let root = fixture();
    let mut child = cli(&root)
        .arg("coverage")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(br#"[{"command_redacted":"mystery --token=private-value", "decision":"ask", "coverage":{"summary":"opaque"}, "unknowns":["Unknown command definition"]}]"#).unwrap();
    let output = child.wait_with_output().unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["commands"][0]["name"], "mystery");
    assert_eq!(value["flags"][0]["name"], "mystery --token");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private-value"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires a host containment backend"]
fn sandbox_enforces_writes_and_clears_inherited_secrets() {
    if std::env::var_os("DISTILL_SANDBOX_TESTS").is_none() {
        return;
    }
    let root = fixture();
    let workspace = root.join("workspace");
    fs::create_dir(&workspace).unwrap();
    let output = cli(&root)
        .args([
            "run",
            "--command",
            "printf '%s' \"$DISTILL_TEST_SECRET\"",
            "--cwd",
        ])
        .arg(&workspace)
        .env("DISTILL_TEST_SECRET", "must-not-leak")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("must-not-leak"));
    let outside = root.join("outside");
    fs::write(&outside, "original").unwrap();
    let source = format!("printf changed > '{}'", outside.display());
    let review = check(&workspace, &source, &[]);
    let output = cli(&root)
        .args(["run", "--command", &source, "--cwd"])
        .arg(&workspace)
        .arg("--approve")
        .arg(review["execution_binding"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(&outside).unwrap(), "original");
    let source = "printf granted > result";
    let review = check(&workspace, source, &[&workspace]);
    let output = cli(&root)
        .args(["run", "--command", source, "--cwd"])
        .arg(&workspace)
        .arg("--write")
        .arg(&workspace)
        .arg("--approve")
        .arg(review["execution_binding"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(workspace.join("result")).unwrap(),
        "granted"
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let source = format!(
        "/usr/bin/curl --connect-timeout 1 --max-time 1 --noproxy '*' http://{}",
        listener.local_addr().unwrap()
    );
    let review = check(&workspace, &source, &[]);
    let output = cli(&root)
        .args(["run", "--command", &source, "--cwd"])
        .arg(&workspace)
        .arg("--approve")
        .arg(review["execution_binding"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    fs::write(workspace.join(".env"), "DISTILL_SECRET=must-not-leak").unwrap();
    let source = "cat .env";
    let review = check(&workspace, source, &[]);
    let output = cli(&root)
        .args(["run", "--command", source, "--cwd"])
        .arg(&workspace)
        .arg("--approve")
        .arg(review["execution_binding"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("must-not-leak"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn uninstall_dry_run_preserves_files_and_real_uninstall_removes_everything() {
    let root = fixture();
    let home = root.join("home");
    let workspace = root.join("workspace");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&workspace).unwrap();

    // Seed user setup for Codex, Claude, and Antigravity (global + plugin).
    for args in [
        vec!["setup", "codex"],
        vec!["setup", "claude"],
        vec!["setup", "agy"],
        vec!["setup", "agy", "--scope", "plugin"],
    ] {
        let out = cli(&root).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Add unrelated user hooks and settings that uninstall must preserve.
    let codex_file = home.join(".codex/hooks.json");
    let mut codex: Value = serde_json::from_slice(&fs::read(&codex_file).unwrap()).unwrap();
    codex["hooks"]["PreToolUse"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "matcher": "Bash",
            "hooks": [{"type": "command", "command": "custom-audit-hook"}]
        }));
    fs::write(&codex_file, serde_json::to_vec_pretty(&codex).unwrap()).unwrap();

    let claude_file = home.join(".claude/settings.json");
    let mut claude: Value = serde_json::from_slice(&fs::read(&claude_file).unwrap()).unwrap();
    claude["theme"] = serde_json::json!("dark");
    fs::write(&claude_file, serde_json::to_vec_pretty(&claude).unwrap()).unwrap();

    let agy_file = home.join(".gemini/config/hooks.json");
    let mut agy: Value = serde_json::from_slice(&fs::read(&agy_file).unwrap()).unwrap();
    agy["other_plugin"] = serde_json::json!({"enabled": true});
    fs::write(&agy_file, serde_json::to_vec_pretty(&agy).unwrap()).unwrap();

    // Add workspace hooks for Codex + Antigravity.
    fs::create_dir_all(workspace.join(".codex")).unwrap();
    fs::write(
        workspace.join(".codex/hooks.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "hooks": {
                "PreToolUse": [{
                    "matcher": "*",
                    "hooks": [
                        {"type": "command", "statusMessage": "Distill for Codex", "command": "'/tmp/distill' hook codex"},
                        {"type": "command", "command": "keep-workspace-hook"}
                    ]
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(workspace.join(".agents")).unwrap();
    fs::write(
        workspace.join(".agents/hooks.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "distill": {"enabled": true},
            "keep": true
        }))
        .unwrap(),
    )
    .unwrap();

    // Create local binaries, storage, temp trace dir, and a fake extension folder.
    fs::create_dir_all(home.join(".local/bin")).unwrap();
    fs::write(home.join(".local/bin/distill"), b"bin").unwrap();
    fs::create_dir_all(home.join(".cargo/bin")).unwrap();
    fs::write(home.join(".cargo/bin/distill"), b"bin").unwrap();
    fs::write(home.join(".cargo/bin/distill-service"), b"bin").unwrap();

    let storage_base = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        home.join(".config")
    };
    let storage = storage_base.join("Code/User/globalStorage/harshdhiman.distill-trace/cli");
    fs::create_dir_all(&storage).unwrap();
    fs::write(storage.join("distill"), b"bin").unwrap();

    if cfg!(target_os = "macos") {
        fs::create_dir_all(home.join("Library/Application Support/distill")).unwrap();
    }

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in home.to_string_lossy().as_bytes() {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    let trace_dir = std::env::temp_dir().join(format!("distill-vscode-{hash:016x}"));
    fs::create_dir_all(&trace_dir).unwrap();
    fs::write(trace_dir.join("endpoint.json"), b"{}").unwrap();

    fs::create_dir_all(home.join(".vscode/extensions/harshdhiman.distill-trace-0.5.20")).unwrap();

    // 1) --check previews removals without deleting or editing anything.
    let preview = cli(&root)
        .env("PATH", "")
        .args(["uninstall", "--check", "--workspace-root"])
        .arg(&workspace)
        .output()
        .unwrap();
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview_json: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview_json["check"], true);
    assert!(home.join(".config/distill").exists());
    assert!(home.join(".local/bin/distill").exists());
    assert!(trace_dir.exists());

    // 2) Real uninstall cleans everything Distill owns while leaving unrelated settings intact.
    let output = cli(&root)
        .env("PATH", "")
        .args(["uninstall", "--workspace-root"])
        .arg(&workspace)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["check"], false);
    assert!(!home.join(".config/distill").exists());
    if cfg!(target_os = "macos") {
        assert!(!home.join("Library/Application Support/distill").exists());
    }
    assert!(!home.join(".local/bin/distill").exists());
    assert!(!home.join(".cargo/bin/distill").exists());
    assert!(!home.join(".cargo/bin/distill-service").exists());
    assert!(!home.join(".gemini/config/plugins/distill").exists());
    assert!(
        !storage_base
            .join("Code/User/globalStorage/harshdhiman.distill-trace")
            .exists()
    );
    assert!(!trace_dir.exists());

    let codex_after: Value = serde_json::from_slice(&fs::read(&codex_file).unwrap()).unwrap();
    assert_eq!(codex_after["hooks"].as_object().unwrap().len(), 1);
    assert_eq!(
        codex_after["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "custom-audit-hook"
    );

    let claude_after: Value = serde_json::from_slice(&fs::read(&claude_file).unwrap()).unwrap();
    assert_eq!(claude_after, serde_json::json!({"theme": "dark"}));

    let agy_after: Value = serde_json::from_slice(&fs::read(&agy_file).unwrap()).unwrap();
    assert_eq!(
        agy_after,
        serde_json::json!({"other_plugin": {"enabled": true}})
    );

    let ws_codex: Value =
        serde_json::from_slice(&fs::read(workspace.join(".codex/hooks.json")).unwrap()).unwrap();
    assert_eq!(
        ws_codex["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "keep-workspace-hook"
    );
    let ws_agy: Value =
        serde_json::from_slice(&fs::read(workspace.join(".agents/hooks.json")).unwrap()).unwrap();
    assert_eq!(ws_agy, serde_json::json!({"keep": true}));

    assert_eq!(
        summary["remaining_extensions"],
        serde_json::json!(["VS Code: harshdhiman.distill-trace"])
    );
    fs::remove_dir_all(root).unwrap();
}
