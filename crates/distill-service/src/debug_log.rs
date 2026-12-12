//! CLI-only, opt-in, bounded structured diagnostics for `distill-service`.
//! Off by default; never logs API keys or unredacted secrets.
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;

pub fn resolve_path(cli_arg: Option<PathBuf>) -> Option<PathBuf> {
    cli_arg.or_else(|| {
        std::env::var_os("DISTILL_TEST_LOG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

pub fn record(path: Option<&Path>, event: &str, mut fields: Value) {
    let Some(path) = path else { return };
    distill_core::privacy::redact_value(&mut fields);
    let entry = json!({
        "schema_version": 1,
        "component": "distill-service",
        "timestamp_ms": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis(),
        "pid": std::process::id(),
        "event": event,
        "fields": fields,
    });
    if let Err(error) = append(path, &entry) {
        eprintln!("distill-service debug log: {error}");
    }
}

fn append(path: &Path, entry: &Value) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("log path must be absolute".into());
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("log must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            return Err(
                "log must be private, owned by the current user, and not hard-linked".into(),
            );
        }
    }
    let mut bytes = serde_json::to_vec(entry).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if metadata.len().saturating_add(bytes.len() as u64) > MAX_LOG_BYTES {
        return Err("log reached its 8 MiB limit; choose a new path".into());
    }
    file.write_all(&bytes).map_err(|error| error.to_string())
}
