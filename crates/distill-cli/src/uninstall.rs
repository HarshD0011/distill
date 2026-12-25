//! Remove Distill user hooks, configuration, local state, and installed binaries.
use crate::{
    hook_sources::distill_handler,
    setup::{atomic_private, policy_path, read_user_file},
};
use distill_core::{Config, service_ipc};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

const EXTENSION_IDS: [&str; 2] = ["harshdhiman.distill-trace", "distill.distill-trace"];

/// Removes Distill user-level state, hooks, binaries, and optional workspace hooks.
pub fn run(check: bool, workspaces: &[PathBuf]) -> Result<Value, String> {
    if cfg!(windows) {
        return Err("Native Windows hook uninstall is not implemented".into());
    }
    let home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME unavailable")?);
    let stopped_services = stop_services(&home, check);
    let mut cleaned_hooks = Vec::new();
    let mut removed_paths = Vec::new();

    clean_user_hooks(&home, check, &mut cleaned_hooks, &mut removed_paths)?;
    clean_workspace_hooks(workspaces, check, &mut cleaned_hooks)?;
    remove_user_artifacts(&home, check, &mut removed_paths)?;

    let (uninstalled_extensions, remaining_extensions, next_steps) =
        handle_editor_extensions(&home, check);

    Ok(json!({
        "check": check,
        "stopped_services": stopped_services,
        "cleaned_hooks": cleaned_hooks,
        "removed_paths": removed_paths,
        "uninstalled_extensions": uninstalled_extensions,
        "remaining_extensions": remaining_extensions,
        "next_steps": next_steps,
    }))
}

fn stop_services(home: &Path, check: bool) -> Vec<String> {
    let mut candidates = vec![
        policy_path(home, "codex"),
        policy_path(home, "antigravity"),
        policy_path(home, "claude"),
        home.join(".config/distill/hook-policy-v2-codex.toml"),
        home.join(".config/distill/hook-policy-v2-antigravity.toml"),
        home.join(".config/distill/hook-policy-v2-claude.toml"),
        home.join(".config/distill/hook-policy-codex.toml"),
        home.join(".config/distill/hook-policy-antigravity.toml"),
        home.join(".config/distill/hook-policy-claude.toml"),
        home.join(".config/distill/config.toml"),
    ];
    if let Some(default) = distill_core::default_config_path() {
        candidates.push(default);
    }

    let mut seen_dirs = BTreeSet::new();
    let mut stopped = Vec::new();
    for path in candidates {
        let Ok(Some(bytes)) = read_user_file(&path) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let Ok(config) = toml::from_str::<Config>(text) else {
            continue;
        };
        if config.validate().is_err() {
            continue;
        }
        let service_dir = config
            .service
            .directory
            .clone()
            .unwrap_or_else(|| home.join(".config/distill/service"));
        if !seen_dirs.insert(service_dir.clone()) {
            continue;
        }
        let method = if check { "hello" } else { "stop" };
        if service_ipc::request(&config, method, json!({}), Duration::from_millis(250)).is_ok() {
            if !check {
                let deadline = std::time::Instant::now() + Duration::from_millis(400);
                while std::time::Instant::now() < deadline {
                    if service_ipc::request(&config, "hello", json!({}), Duration::from_millis(40))
                        .is_err()
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            stopped.push(service_dir.display().to_string());
        }
    }
    stopped
}

fn clean_user_hooks(
    home: &Path,
    check: bool,
    cleaned_hooks: &mut Vec<String>,
    removed_paths: &mut Vec<String>,
) -> Result<(), String> {
    let codex_dir =
        std::env::var_os("CODEX_HOME").map_or_else(|| home.join(".codex"), PathBuf::from);
    if clean_hooks_json(&codex_dir.join("hooks.json"), "codex", check)? {
        cleaned_hooks.push(codex_dir.join("hooks.json").display().to_string());
    }
    let claude_file = home.join(".claude/settings.json");
    if clean_hooks_json(&claude_file, "claude", check)? {
        cleaned_hooks.push(claude_file.display().to_string());
    }
    let agy_file = home.join(".gemini/config/hooks.json");
    if clean_antigravity_hooks(&agy_file, check)? {
        cleaned_hooks.push(agy_file.display().to_string());
    }
    remove_tree_if_present(
        &home.join(".gemini/config/plugins/distill"),
        check,
        removed_paths,
    )?;
    Ok(())
}

fn clean_workspace_hooks(
    workspaces: &[PathBuf],
    check: bool,
    cleaned_hooks: &mut Vec<String>,
) -> Result<(), String> {
    for workspace in workspaces {
        if !workspace.is_absolute() {
            return Err("Workspace roots must be absolute".into());
        }
        let codex = workspace.join(".codex/hooks.json");
        if clean_hooks_json(&codex, "codex", check)? {
            cleaned_hooks.push(codex.display().to_string());
        }
        let claude = workspace.join(".claude/settings.json");
        if clean_hooks_json(&claude, "claude", check)? {
            cleaned_hooks.push(claude.display().to_string());
        }
        let agy = workspace.join(".agents/hooks.json");
        if clean_antigravity_hooks(&agy, check)? {
            cleaned_hooks.push(agy.display().to_string());
        }
    }
    Ok(())
}

fn is_distill_handler(handler: &Value, host: &str) -> bool {
    if handler
        .get("statusMessage")
        .and_then(Value::as_str)
        .is_some_and(|msg| msg.starts_with("Distill for "))
    {
        return true;
    }
    let Some(command) = handler.get("command").and_then(Value::as_str) else {
        return false;
    };
    distill_handler(command, host).is_some() || command.contains(".config/distill/hook-launcher.")
}

fn clean_hooks_json(path: &Path, host: &str, check: bool) -> Result<bool, String> {
    let Some(original) = read_user_file(path)? else {
        return Ok(false);
    };
    let mut parsed: Value =
        serde_json::from_slice(&original).map_err(|e| format!("{}: {e}", path.display()))?;
    let Some(root) = parsed.as_object_mut() else {
        return Err(format!(
            "User hooks in {} must be a JSON object",
            path.display()
        ));
    };
    let Some(hooks_value) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let Some(hooks_obj) = hooks_value.as_object_mut() else {
        return Err(format!("hooks in {} must be a JSON object", path.display()));
    };

    let mut changed = false;
    let events: Vec<String> = hooks_obj.keys().cloned().collect();
    for event in events {
        let Some(groups) = hooks_obj.get_mut(&event).and_then(Value::as_array_mut) else {
            continue;
        };
        let mut retained_groups = Vec::with_capacity(groups.len());
        for mut group in std::mem::take(groups) {
            if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = handlers.len();
                handlers.retain(|handler| !is_distill_handler(handler, host));
                if handlers.len() != before {
                    changed = true;
                }
                if !handlers.is_empty() {
                    retained_groups.push(group);
                }
            } else {
                retained_groups.push(group);
            }
        }
        if retained_groups.is_empty() {
            hooks_obj.remove(&event);
        } else {
            *groups = retained_groups;
        }
    }
    if hooks_obj.is_empty() {
        root.remove("hooks");
    }
    if !changed {
        return Ok(false);
    }
    if !check {
        if read_user_file(path)?.as_deref() != Some(original.as_slice()) {
            return Err(format!(
                "Hook configuration {} changed during uninstall; retry",
                path.display()
            ));
        }
        let mut bytes = serde_json::to_vec_pretty(&parsed).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        atomic_private(path, &bytes)?;
    }
    Ok(true)
}

fn clean_antigravity_hooks(path: &Path, check: bool) -> Result<bool, String> {
    let Some(original) = read_user_file(path)? else {
        return Ok(false);
    };
    let mut parsed: Value =
        serde_json::from_slice(&original).map_err(|e| format!("{}: {e}", path.display()))?;
    let Some(root) = parsed.as_object_mut() else {
        return Err(format!(
            "Antigravity hooks in {} must be a JSON object",
            path.display()
        ));
    };
    if root.remove("distill").is_none() {
        return Ok(false);
    }
    if !check {
        if read_user_file(path)?.as_deref() != Some(original.as_slice()) {
            return Err(format!(
                "Antigravity hooks {} changed during uninstall; retry",
                path.display()
            ));
        }
        let mut bytes = serde_json::to_vec_pretty(&parsed).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        atomic_private(path, &bytes)?;
    }
    Ok(true)
}

fn remove_user_artifacts(
    home: &Path,
    check: bool,
    removed_paths: &mut Vec<String>,
) -> Result<(), String> {
    remove_tree_if_present(&home.join(".config/distill"), check, removed_paths)?;
    if cfg!(target_os = "macos") {
        remove_tree_if_present(
            &home.join("Library/Application Support/distill"),
            check,
            removed_paths,
        )?;
    }
    remove_file_if_present(&home.join(".local/bin/distill"), check, removed_paths)?;

    let cargo_bin = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.starts_with(home))
        .unwrap_or_else(|| home.join(".cargo"))
        .join("bin");
    for binary in ["distill", "distill-service"] {
        remove_file_if_present(&cargo_bin.join(binary), check, removed_paths)?;
    }

    for storage in editor_global_storage_dirs(home) {
        remove_tree_if_present(&storage, check, removed_paths)?;
    }

    for trace_dir in trace_directories(home) {
        remove_tree_if_present(&trace_dir, check, removed_paths)?;
    }
    Ok(())
}

fn editor_global_storage_dirs(home: &Path) -> Vec<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        home.join(".config")
    };
    let mut dirs = Vec::new();
    for editor in ["Code", "Cursor", "Antigravity"] {
        for id in EXTENSION_IDS {
            dirs.push(base.join(editor).join("User/globalStorage").join(id));
        }
    }
    dirs
}

fn trace_directories(home: &Path) -> Vec<PathBuf> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in home.to_string_lossy().as_bytes() {
        hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    }
    let name = format!("distill-vscode-{hash:016x}");
    let mut candidates = BTreeSet::new();
    candidates.insert(std::env::temp_dir().join(&name));
    #[cfg(unix)]
    candidates.insert(PathBuf::from("/tmp").join(&name));
    candidates.into_iter().collect()
}

fn handle_editor_extensions(home: &Path, check: bool) -> (Vec<String>, Vec<String>, Vec<String>) {
    let editors = [
        (".vscode", "code", "VS Code"),
        (".cursor", "cursor", "Cursor"),
        (".antigravity", "antigravity", "Antigravity"),
    ];
    let mut uninstalled = Vec::new();
    let mut remaining = Vec::new();
    let mut next_steps = Vec::new();

    for (dotdir, cli_name, label) in editors {
        let ext_root = home.join(dotdir).join("extensions");
        let Ok(entries) = fs::read_dir(&ext_root) else {
            continue;
        };
        let mut matched_ids = BTreeSet::new();
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            for id in EXTENSION_IDS {
                if name == id || name.starts_with(&format!("{id}-")) {
                    matched_ids.insert(id.to_owned());
                }
            }
        }
        for id in matched_ids {
            if check {
                remaining.push(format!("{label}: {id}"));
                next_steps.push(format!("{cli_name} --uninstall-extension {id}"));
                continue;
            }
            if run_extension_uninstall(cli_name, &id) {
                uninstalled.push(format!("{label}: {id}"));
            } else {
                remaining.push(format!("{label}: {id}"));
                next_steps.push(format!(
                    "Uninstall {id} from {label} Extensions view or run '{cli_name} --uninstall-extension {id}'"
                ));
            }
        }
    }

    (uninstalled, remaining, next_steps)
}

fn run_extension_uninstall(cli_name: &str, id: &str) -> bool {
    Command::new(cli_name)
        .args(["--uninstall-extension", id])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn check_owned_by_user(meta: &fs::Metadata, path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(format!(
                "Refusing to remove {} because it is not owned by the current user",
                path.display()
            ));
        }
    }
    let _ = (meta, path);
    Ok(())
}

fn remove_file_if_present(
    path: &Path,
    check: bool,
    removed_paths: &mut Vec<String>,
) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("Cannot inspect {}: {error}", path.display())),
    };
    check_owned_by_user(&meta, path)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        return Err(format!(
            "Expected file at {}, found directory",
            path.display()
        ));
    }
    if !check {
        fs::remove_file(path).map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
    }
    removed_paths.push(path.display().to_string());
    Ok(())
}

fn remove_tree_if_present(
    path: &Path,
    check: bool,
    removed_paths: &mut Vec<String>,
) -> Result<(), String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("Cannot inspect {}: {error}", path.display())),
    };
    check_owned_by_user(&meta, path)?;
    if !check {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            fs::remove_file(path).map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
        } else {
            fs::remove_dir_all(path)
                .map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
        }
    }
    removed_paths.push(path.display().to_string());
    Ok(())
}
