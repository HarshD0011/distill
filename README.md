# Distill

**Know what your coding agent is about to run — before it runs.**

Distill is a local command safety analyzer and live trace viewer for AI coding agents (**Codex**, **Claude Code**, and **Antigravity CLI**). It inspects shell commands and direct file edits before execution, clearly separates what it knows from what it doesn't, blocks critical actions until a human approves, and optionally adds fast AI-assisted verdicts using your chosen provider.

---

## Key Features

- **Fast local static analysis** — Runs completely offline in Rust with Tree-sitter and bounded interpreters for shell scripts, Python, Node/npm, Git, Docker, SQL, Makefiles, and package managers. Analyzing a command never executes it.
- **Honest verdicts** — Keeps **Impact**, **Coverage**, and **Policy Decision** separate. If Distill can't prove what a script or unknown binary does, it marks it `UNKNOWN` or `Partial` instead of guessing `SAFE`.
- **Works with your coding agents** — Native hooks for **Codex**, **Claude Code**, and **Antigravity CLI (`agy`)**, with pure-Rust setup (no Python required).
- **One-install VS Code extension** — The [Distill VS Code extension](extensions/vscode/README.md#install-and-connect) bundles the checksum-verified `distill` CLI and background service, exposes `distill` to your terminal automatically, discovers installed agent tools in **LLM settings**, and connects hooks with a single approval prompt.
- **Human-in-the-loop critical protection** — `CRITICAL` commands always require explicit human approval, even in advisory or auto-approve modes. On macOS, Distill opens a native foreground approval dialog with **Don't Allow** / **Allow Once** and expandable findings.
- **Optional AI model advice (off by default)** — Enable background advice for unresolved commands using **OpenAI** (including **OpenAI Decisions** with `gpt-6-luna`), **Anthropic Claude**, **Google Gemini**, or local **llama.cpp / vLLM** servers. Configure once in VS Code **LLM settings** and share across all connected agents.
- **Privacy by design** — VS Code command traces stay strictly in memory and clear automatically on window reload. Command output capture defaults to off, and API keys are stored only in VS Code's encrypted SecretStorage.
- **Opt-in native sandboxing** — Run commands inside OS-level containment (`distill run`) using macOS Seatbelt or Linux Landlock + seccomp.

---

## Build and install

### Option 1: VS Code Extension (Recommended)

No Rust, Cargo, or separate CLI install required:

1. Install **Distill — Chat Command Trace** in VS Code (from the Marketplace or via **Extensions: Install from VSIX…**).
2. Open a trusted local folder. Distill automatically installs the bundled `distill` CLI and service, adds `distill` to VS Code's integrated terminal `PATH`, and links `~/.local/bin/distill` if no custom binary exists.
3. Approve the single **Connect Distill** prompt (or open **LLM settings** in the Distill sidebar to see all detected tools and connect Codex, Claude Code, and Antigravity CLI with one click).
4. In Codex, trust **Distill for Codex** in `/hooks`. Restart Claude Code or Antigravity CLI (`agy`) to load their hooks.

See the [VS Code extension guide](extensions/vscode/README.md#install-and-connect) for full details.

### Platform support

- **macOS (`arm64` / `x64`):** Supported (VS Code extension, bundled CLI/service, hooks, native critical-command approval dialog, and Seatbelt containment).
- **Linux:** Extension packaging and native approval UI are **in development** (paused for Marketplace release for now). The CLI and Landlock + seccomp containment can still be built from source.
- **Windows:** CLI and containment foundation in development (extension unsupported).

### Option 2: Standalone CLI (From Source)

Requires a Rust toolchain (edition 2024):

```sh
cargo install --path crates/distill-cli --force
cargo install --path crates/distill-service --force

# Auto-detect installed agents (Antigravity CLI, Codex, Claude Code) and set up hooks:
distill setup

# Or target a specific agent (use --check first to preview without writing):
distill setup antigravity --check
distill setup antigravity
distill setup codex --labels --workspace-root "$PWD"
distill setup claude --workspace-root "$PWD"

# Verify installation and hook health:
distill doctor
```

Hook setup pins the SHA-256 of your `distill` binary, writes policies under `~/.config/distill/`, preserves unrelated hooks, and never modifies project files unless you explicitly pass `--scope workspace`.

---

## Analyze commands

Inspect any command, script, or config file without executing it:

```sh
distill analyze --command 'echo hello' --human
distill analyze --command 'rm -rf /' --cwd /tmp --human
distill inspect --format dockerfile --file Dockerfile
distill coverage --input saved-reports.json
```

Each report includes:

| Field | Meaning |
| --- | --- |
| **Impact** | Modeled severity (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, or `UNKNOWN`) |
| **Coverage** | Whether the command was fully `Accounted`, `Partial`, or `Opaque` |
| **Decision** | Policy action (`allow`, `ask`, or `deny`) |
| **Findings & Gaps** | Specific modeled effects (file writes, deletes, network, nested exec) and any unmodeled parts |

Deep dives: [Static analysis model](docs/static-analysis.md) · [Tool coverage & limits](docs/tool-coverage.md) · [Semantic gap design](docs/semantic-gap-design.md)

---

## Optional AI model advice

Static analysis works locally with zero API keys. When you want a second opinion on `UNKNOWN` or partially covered commands:

1. Click **LLM settings** in the Distill VS Code sidebar (or run **Distill: Configure LLM Router**).
2. Pick a provider:
   - **OpenAI / compatible API** — standard Chat Completions or **OpenAI Decisions (`gpt-6-luna`)** for fast, low-cost severity classification
   - **Anthropic Claude** — native Messages API
   - **Google Gemini** — native `generateContent` API
   - **Local servers** — `llama.cpp` (port 8080) or `vLLM` (port 8000)
3. Enter your API key (saved in VS Code's encrypted SecretStorage) and click **Apply settings**.

Model advice runs in the background through the local `distill-service` daemon so hooks stay fast, is cached in memory for 60 seconds during an active session, and can never override a `CRITICAL` static block or silently grant execution approval.

---

## Critical-command protection

- **Always gated:** `CRITICAL` verdicts (such as recursive deletion of root/home directories or `curl ... | bash`) always require human approval in every mode.
- **macOS native alert:** Opens a compact foreground dialog showing the exact command, short reason, and expandable **Details** (directory, findings, and optional plain-language AI explanation). Only clicking **Allow Once** permits execution; Escape, dismissal, timeout, or modified files deny it.
- **Headless / non-macOS:** Fails closed (`deny`). Use `--no-prompt` for non-interactive testing.

---

## Privacy and session lifetime

- **In-memory traces:** VS Code command history lives only in RAM and clears automatically on window reload or quit.
- **Output capture off by default:** Only command metadata and verdicts are recorded unless you opt in with `[privacy] capture_output = true`.
- **Encrypted credentials:** API keys entered in VS Code stay in SecretStorage, never in `settings.json`, policy files, or logs.
- **Opt-in diagnostics:** For troubleshooting, CLI users can pass `--debug-log /absolute/private/path.jsonl` to `distill setup` or `distill hook` (redacted, user-owned `0600`, capped at 8 MiB). Omit `--debug-log` to disable.
- **Optional session ledger:** Standalone CLI users can opt into a hashed local policy ledger (`[ledger] enabled = true`) to correlate secret reads with later network sends or repeated retries; clear anytime with `distill ledger-clear`.

---

## Contained execution

`analyze` and agent hooks never execute commands. To run a command inside native OS containment, use `distill run`:

```sh
# 1. Analyze and generate an execution receipt without running:
distill run --command 'touch output.txt' --cwd "$PWD" --write "$PWD" --check

# 2. Run an allowed command directly:
distill run --command 'echo hello' --cwd "$PWD"

# 3. Approve a review-required command with its exact receipt:
distill run --command 'touch output.txt' --cwd "$PWD" --write "$PWD" --approve RECEIPT
```

Containment strips inherited environment variables, uses scratch `HOME`/`TMPDIR`, blocks network and privileged IPC, keeps the workspace read-only unless `--write` is explicitly granted, and enforces macOS Seatbelt or Linux Landlock + seccomp.

---

## Development and verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -W clippy::pedantic -D warnings
cargo test --workspace
make check
make smoke
make test-extension
cd extensions/vscode && npm run package
```

See [0.5 implementation and testing](docs/v05-implementation.md) and [verdict audit](docs/verdict-audit-20261022.md) for architecture and benchmark details.

---

## License

Licensed under [GPL-3.0](LICENSE).
