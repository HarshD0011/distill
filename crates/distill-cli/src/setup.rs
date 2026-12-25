//! User-level installation. Workspace files are inspected and never modified here.
use distill_core::{
    Config,
    integrity::{create_key, key_path, private_directory, sha256},
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
// Older, still-running host sessions cache their hook command and policy path.
// Never rewrite that policy using fields their pinned executable cannot parse.
pub fn policy_path(home: &Path, host: &str) -> PathBuf {
    home.join(format!(".config/distill/hook-policy-v3-{host}.toml"))
}

pub fn load_config(host: &str, explicit: Option<&Path>) -> Result<Config, String> {
    if explicit.is_some() {
        return Config::load(explicit);
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME unavailable")?);
    let mut loaded = None;
    for stored in [
        policy_path(&home, host),
        home.join(format!(".config/distill/hook-policy-v2-{host}.toml")),
        home.join(format!(".config/distill/hook-policy-{host}.toml")),
    ] {
        if let Some(bytes) = read_user_file(&stored)? {
            let config: Config =
                toml::from_str(std::str::from_utf8(&bytes).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            config.validate()?;
            loaded = Some(config);
            break;
        }
    }
    let mut config = match loaded {
        Some(cfg) => cfg,
        None => Config::load(None)?,
    };
    // If this host does not have an enabled judge route yet, inherit an enabled
    // Decisions / model router configured for any sibling agent (e.g. via VS Code UI).
    if !config.judge.enabled {
        for sibling in ["codex", "antigravity", "claude"] {
            if sibling == host {
                continue;
            }
            let sibling_path = policy_path(&home, sibling);
            if let Ok(Some(bytes)) = read_user_file(&sibling_path)
                && let Ok(text) = std::str::from_utf8(&bytes)
                && let Ok(sibling_cfg) = toml::from_str::<Config>(text)
                && sibling_cfg.validate().is_ok()
                && sibling_cfg.judge.enabled
            {
                config.judge = sibling_cfg.judge;
                break;
            }
        }
    }
    Ok(config)
}

pub fn configure_router(
    host: &str,
    judge: &distill_core::JudgeConfig,
    memory_only: bool,
) -> Result<Value, String> {
    if cfg!(windows) {
        return Err("Native Windows hook and router setup is not implemented".into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME unavailable")?);
    let path = policy_path(&home, host);
    let original = read_user_file(&path)?;
    let mut config = load_config(host, None)?;
    let before = toml::to_string(&config).map_err(|e| e.to_string())?;
    config.judge = judge.clone();
    if memory_only {
        config.service.history_enabled = false;
        config.history.enabled = false;
        config.ledger.enabled = false;
    }
    config.validate()?;
    let updated = toml::to_string(&config).map_err(|e| e.to_string())?;
    let changed = original.is_none() || before != updated;
    if changed {
        private_directory(path.parent().ok_or("Policy directory unavailable")?)?;
        if read_user_file(&path)? != original {
            return Err("User policy changed while applying router settings; retry".into());
        }
        atomic_private(&path, updated.as_bytes())?;
    }
    // Propagate the same router configuration to any other installed agent policy
    // files so Codex, Antigravity, and Claude share the same Decisions / model API.
    for sibling in ["codex", "antigravity", "claude"] {
        if sibling == host {
            continue;
        }
        let sibling_path = policy_path(&home, sibling);
        if let Ok(Some(bytes)) = read_user_file(&sibling_path)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && let Ok(mut sibling_cfg) = toml::from_str::<Config>(text)
        {
            sibling_cfg.judge = judge.clone();
            if memory_only {
                sibling_cfg.service.history_enabled = false;
                sibling_cfg.history.enabled = false;
                sibling_cfg.ledger.enabled = false;
            }
            if sibling_cfg.validate().is_ok()
                && let Ok(serialized) = toml::to_string(&sibling_cfg)
                && serialized.as_bytes() != bytes.as_slice()
            {
                let _ = atomic_private(&sibling_path, serialized.as_bytes());
            }
        }
    }
    Ok(
        json!({"policy_path":path,"policy_digest":config.digest(),"changed":changed,"history_enabled":config.service.history_enabled,"router":config.judge}),
    )
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupScope {
    Global,
    Workspace,
    Plugin,
}

#[cfg(unix)]
fn verify_trusted_binary(binary: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::geteuid() };
    let meta = fs::symlink_metadata(binary).map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.file_type().is_symlink()
        || (meta.uid() != uid && meta.uid() != 0)
        || meta.mode() & 0o022 != 0
    {
        return Err(
            "Distill executable must be a regular file owned by you/root and not group/world-writable"
                .into(),
        );
    }
    if let Some(parent) = binary.parent() {
        let pmeta = fs::metadata(parent).map_err(|e| e.to_string())?;
        if (pmeta.uid() != uid && pmeta.uid() != 0) || pmeta.mode() & 0o022 != 0 {
            return Err(
                "Distill executable directory must be owned by you/root and not group/world-writable"
                    .into(),
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_trusted_binary(_binary: &Path) -> Result<(), String> {
    Ok(())
}

pub fn detect_installed_hosts() -> Vec<&'static str> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return vec!["antigravity", "codex"];
    };
    let mut hosts = Vec::new();
    if home.join(".gemini/config").exists() || home.join(".gemini/antigravity-cli").exists() {
        hosts.push("antigravity");
    }
    let codex_dir =
        std::env::var_os("CODEX_HOME").map_or_else(|| home.join(".codex"), PathBuf::from);
    if codex_dir.exists() {
        hosts.push("codex");
    }
    if home.join(".claude").exists() {
        hosts.push("claude");
    }
    if hosts.is_empty() {
        hosts.push("antigravity");
    }
    hosts
}

#[allow(dead_code)]
pub fn configure(
    host: &str,
    config: &Config,
    roots: &[PathBuf],
    check: bool,
    labels: bool,
    node_runtime: Option<&Path>,
    debug_log: Option<&Path>,
) -> Result<Value, String> {
    configure_with_scope(
        host,
        config,
        roots,
        check,
        labels,
        node_runtime,
        debug_log,
        SetupScope::Global,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn configure_with_scope(
    host: &str,
    config: &Config,
    roots: &[PathBuf],
    check: bool,
    labels: bool,
    node_runtime: Option<&Path>,
    debug_log: Option<&Path>,
    scope: SetupScope,
) -> Result<Value, String> {
    if cfg!(windows) {
        return Err("Native Windows hook setup is not implemented".into());
    }
    if debug_log.is_some_and(|path| !path.is_absolute()) {
        return Err("Hook debug log path must be absolute".into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME unavailable")?);
    let binary = fs::canonicalize(std::env::current_exe().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    verify_trusted_binary(&binary)?;
    let digest = sha256(&fs::read(&binary).map_err(|e| e.to_string())?);
    let state = home.join(".config/distill");
    let policy = policy_path(&home, host);
    let mut pinned_config = config.clone();
    pinned_config.security.label_key_path = key_path(config);

    if host == "antigravity" {
        return configure_antigravity(
            &home,
            &state,
            &binary,
            &digest,
            &policy,
            &pinned_config,
            roots,
            check,
            debug_log,
            scope,
        );
    }
    let directory = if host == "codex" {
        std::env::var_os("CODEX_HOME").map_or_else(|| home.join(".codex"), PathBuf::from)
    } else {
        home.join(".claude")
    };
    if !directory.is_absolute() || roots.iter().any(|root| directory.starts_with(root)) {
        return Err("Hook installation requires a user directory outside the workspace".into());
    }
    let file = directory.join(if host == "codex" {
        "hooks.json"
    } else {
        "settings.json"
    });
    let original_bytes = read_user_file(&file)?;
    let mut existing: Value = match &original_bytes {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|e| e.to_string())?,
        None => json!({}),
    };
    let (launcher_file, launcher_source, use_direct_rust, launcher_command) = if let Some(runtime) =
        node_runtime
    {
        if !runtime.is_absolute() {
            return Err("Node runtime must be an absolute executable path".into());
        }
        let runtime = fs::canonicalize(runtime).map_err(|e| e.to_string())?;
        if !runtime.is_file() || roots.iter().any(|root| runtime.starts_with(root)) {
            return Err("Node runtime must be installed outside the workspace".into());
        }
        let launcher = state.join("hook-launcher.js");
        let command = format!(
            "/usr/bin/env -u NODE_OPTIONS -u NODE_PATH -u LD_PRELOAD -u LD_LIBRARY_PATH -u DYLD_INSERT_LIBRARIES -u DYLD_LIBRARY_PATH ELECTRON_RUN_AS_NODE=1 {} {}",
            quote(&runtime),
            quote(&launcher)
        );
        (Some(launcher), Some(NODE_LAUNCHER), false, command)
    } else {
        // Pure-Rust direct invocation: strips unsafe loader/watchdog env vars without requiring Python.
        let command = format!(
            "/usr/bin/env -u LD_PRELOAD -u LD_LIBRARY_PATH -u DYLD_INSERT_LIBRARIES -u DYLD_LIBRARY_PATH -u DISTILL_ANALYSIS_WORKER -u DISTILL_WATCHDOG_MS {}",
            quote(&binary)
        );
        (None, None, true, command)
    };
    let events = if host == "codex" {
        vec!["PreToolUse", "PermissionRequest", "PostToolUse"]
    } else {
        vec!["PreToolUse", "PostToolUse", "PostToolUseFailure"]
    };
    if !existing.is_object() {
        return Err("User hook source must be an object".into());
    }
    if existing.get("hooks").is_none() {
        existing["hooks"] = json!({});
    }
    let hooks = existing["hooks"]
        .as_object_mut()
        .ok_or("User hooks must be an object")?;
    let mut needs_key = labels;
    for event in &events {
        let groups = hooks
            .entry(event.to_string())
            .or_insert(json!([]))
            .as_array_mut()
            .ok_or("Hook groups must be arrays")?;
        let mut mode = match if host == "codex" {
            config.agents.codex.mode
        } else {
            config.agents.claude.mode
        } {
            distill_core::AgentMode::Strict => "strict",
            distill_core::AgentMode::Advisory => "advisory",
        };
        let mut preserve_labels = false;
        for group in groups.iter_mut() {
            let handlers = group["hooks"]
                .as_array_mut()
                .ok_or("Hook handlers must be arrays")?;
            handlers.retain(|handler| {
                let command = handler["command"].as_str().unwrap_or("");
                let ours = crate::hook_sources::distill_handler(command, host).is_some();
                if ours && command.contains("--mode strict") {
                    mode = "strict";
                }
                preserve_labels |= ours && command.contains("--label-command");
                !ours
            });
        }
        groups.retain(|group| {
            group["hooks"]
                .as_array()
                .is_some_and(|handlers| !handlers.is_empty())
        });
        let label = if (labels || preserve_labels)
            && host == "codex"
            && *event == "PreToolUse"
            && mode == "advisory"
        {
            " --label-command"
        } else {
            ""
        };
        // -I prevents repository modules and PYTHON* injection into the pin-checking launcher.
        needs_key |= !label.is_empty();
        let debug = debug_log
            .map(|path| format!(" --debug-log {}", quote(path)))
            .unwrap_or_default();
        let command = if use_direct_rust {
            format!(
                "{launcher_command} hook {host} --config {} --mode {mode}{label}{debug}",
                quote(&policy)
            )
        } else {
            format!(
                "{launcher_command} --binary {} --sha256 {} hook {host} --config {} --mode {mode}{label}{debug}",
                quote(&binary),
                digest,
                quote(&policy)
            )
        };
        let timeout = if *event == "PostToolUse" || *event == "PostToolUseFailure" {
            10
        } else {
            150
        };
        let service_name = if host == "codex" {
            "Codex"
        } else {
            "Claude Code"
        };
        groups.push(json!({"matcher": "^(Bash|Write|Edit|MultiEdit)$", "hooks": [{"type": "command", "command": command, "timeout": timeout, "statusMessage": format!("Distill for {service_name}")}]}));
    }
    let inventory = crate::hook_sources::inspect(host, roots)?;
    if inventory["handlers"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|handler| {
            handler["scope"] == "user"
                && handler["path"]
                    .as_str()
                    .is_some_and(|path| Path::new(path) != file)
        })
    {
        return Err("Another user hook source already defines Distill handlers; consolidate those definitions before installing additional handlers".into());
    }
    if !check {
        user_directory(&directory)?;
        private_directory(&state)?;
        if needs_key {
            create_key(
                pinned_config
                    .security
                    .label_key_path
                    .as_deref()
                    .ok_or("Key path unavailable")?,
            )?;
        }
        if let (Some(launcher), Some(source)) = (&launcher_file, launcher_source) {
            atomic_private(launcher, source.as_bytes())?;
        }
        if read_user_file(&file)?.as_deref() != original_bytes.as_deref() {
            return Err(
                "User hook configuration changed during setup; retry after reviewing it".into(),
            );
        }
        atomic_private(
            &policy,
            toml::to_string(&pinned_config)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )?;
        atomic_private(
            &file,
            serde_json::to_string_pretty(&existing)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )?;
    }
    Ok(
        json!({"path": file, "policy_path": policy, "configuration": existing, "binary": binary, "binary_sha256": digest, "changed": !check, "workspace_warnings": inventory["warnings"],
        "project_handlers": inventory["handlers"].as_array().into_iter().flatten().filter(|h| h["scope"] == "project").collect::<Vec<_>>(),
        "service_name": if host == "codex" { "Distill for Codex" } else { "Distill for Claude Code" },
        "next_step": if host == "codex" { "Review and trust Distill for Codex in /hooks" } else { "Restart or resume Claude Code to load Distill for Claude Code" }}),
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn configure_antigravity(
    home: &Path,
    state: &Path,
    binary: &Path,
    digest: &str,
    policy: &Path,
    pinned_config: &Config,
    roots: &[PathBuf],
    check: bool,
    debug_log: Option<&Path>,
    scope: SetupScope,
) -> Result<Value, String> {
    let directory = match scope {
        SetupScope::Global => home.join(".gemini/config"),
        SetupScope::Plugin => home.join(".gemini/config/plugins/distill"),
        SetupScope::Workspace => {
            let root = roots
                .first()
                .cloned()
                .or_else(|| std::env::current_dir().ok())
                .ok_or("Workspace root unavailable for --scope workspace")?;
            if !root.is_absolute() {
                return Err("Workspace root must be absolute".into());
            }
            root.join(".agents")
        }
    };
    if scope != SetupScope::Workspace
        && (!directory.is_absolute() || roots.iter().any(|root| directory.starts_with(root)))
    {
        return Err("Hook installation requires a user directory outside the workspace".into());
    }
    let file = directory.join("hooks.json");
    let original_bytes = read_user_file(&file)?;
    let mut existing: Value = match &original_bytes {
        Some(bytes) => serde_json::from_slice(bytes).map_err(|e| e.to_string())?,
        None => json!({}),
    };
    if !existing.is_object() {
        return Err("Antigravity hooks.json must be a JSON object".into());
    }
    let mode = match pinned_config.agents.antigravity.mode {
        distill_core::AgentMode::Strict => "strict",
        distill_core::AgentMode::Advisory => "advisory",
    };
    let debug = debug_log
        .map(|path| format!(" --debug-log {}", quote(path)))
        .unwrap_or_default();
    let base = format!(
        "/usr/bin/env -u LD_PRELOAD -u LD_LIBRARY_PATH -u DYLD_INSERT_LIBRARIES -u DYLD_LIBRARY_PATH -u DISTILL_ANALYSIS_WORKER -u DISTILL_WATCHDOG_MS {}",
        quote(binary)
    );
    let command = format!(
        "{base} hook antigravity --config {} --mode {mode}{debug}",
        quote(policy)
    );
    let stop_command = format!(
        "{base} hook antigravity --config {} --mode {mode}{debug}",
        quote(policy)
    );
    existing["distill"] = json!({
        "enabled": true,
        "PreToolUse": [
            {
                "matcher": "run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": command,
                        "timeout": 150
                    }
                ]
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": stop_command,
                "timeout": 10
            }
        ]
    });
    if !check {
        user_directory(&directory)?;
        private_directory(state)?;
        if read_user_file(&file)?.as_deref() != original_bytes.as_deref() {
            return Err(
                "Antigravity hooks.json changed during setup; retry after reviewing it".into(),
            );
        }
        atomic_private(
            policy,
            toml::to_string(pinned_config)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )?;
        atomic_private(
            &file,
            serde_json::to_string_pretty(&existing)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )?;
        if scope == SetupScope::Plugin {
            let plugin_manifest = directory.join("plugin.json");
            let manifest = json!({
                "name": "distill",
                "repository": "https://github.com/HarshD0011/distill"
            });
            atomic_private(
                &plugin_manifest,
                serde_json::to_string_pretty(&manifest)
                    .map_err(|e| e.to_string())?
                    .as_bytes(),
            )?;
        }
    }
    Ok(json!({
        "path": file,
        "policy_path": policy,
        "configuration": existing,
        "binary": binary,
        "binary_sha256": digest,
        "changed": !check,
        "scope": match scope {
            SetupScope::Global => "global",
            SetupScope::Workspace => "workspace",
            SetupScope::Plugin => "plugin",
        },
        "service_name": "Distill for Antigravity CLI",
        "next_step": "Restart Antigravity CLI (agy) to load the Distill PreToolUse and Stop hooks"
    }))
}
fn quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\"'\"'"))
}
fn user_directory(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return private_directory(path);
    }
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("User hook directory must be a real directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o022 != 0
        {
            return Err("User hook directory must be owned by the current user and not writable by other users".into());
        }
    }
    Ok(())
}
pub(crate) fn read_user_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(
                "User hooks must be owned by the current user and not writable by others".into(),
            );
        }
    }
    if !metadata.is_file() || metadata.len() > 1024 * 1024 {
        return Err("User hooks must be a bounded regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 1024 * 1024 {
        return Err("User hook source exceeds its size limit".into());
    }
    Ok(Some(bytes))
}
pub(crate) fn atomic_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let temporary = path.with_extension(distill_core::new_id("tmp"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())?;
    fs::rename(temporary, path).map_err(|e| e.to_string())
}
const NODE_LAUNCHER: &str = include_str!("../../../integrations/node/hook-launcher.js");
