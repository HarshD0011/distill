# Distill — Chat Command Trace

See what your AI coding agents are running—and stop destructive commands before they execute.

Distill connects to **Codex**, **Claude Code**, and **Antigravity CLI (`agy`)**, checks every command locally with fast static analysis, blocks **CRITICAL** commands behind a native macOS approval popup, and streams a clean live trace in the VS Code sidebar.

> **Zero setup:** The `distill` CLI and optional local service are bundled inside the extension. No Rust, Python, API key, or manual install required.

---

## Requirements

- **macOS** (Apple Silicon & Intel) — *Linux desktop support is in development.*
- **VS Code 1.95+** with a trusted local folder open.

---

## Getting Started

1. **Install Distill** and open a trusted local folder.
2. **Approve setup** when prompted (**Connect Distill**) so Distill can wire up hooks for the agents installed on your machine. *(Choose **Not Now** to leave your config untouched.)*
3. **Trust the hooks in your agent:**
   - **Codex:** Run `/hooks` and trust **Distill for Codex**.
   - **Claude Code / Antigravity CLI:** Restart or resume your session.
4. **Open the Distill icon** in the Activity Bar and run a command in your agent chat.

---

## What It Does

- **Live Command Trace:** Compact rows showing each command and severity (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`). Click any row for the full command, plain-English reason, decision, and output.
- **Static-First Safety:** Analyzes shell pipelines, loops, `Makefile` targets, and Python/Node/Cargo/uv workflows locally—no cloud call needed.
- **Hard Human Gate for CRITICAL Commands:** Even if your agent is on auto-approve, `CRITICAL` commands pause for a native macOS **Don't Allow / Allow Once** dialog. Pressing Escape, closing the dialog, or timing out always denies the command.
- **Optional LLM Review (Off by Default):** Open **LLM settings** (gear icon) to enable advisory reviews for unresolved commands using OpenAI (including Decisions), Gemini, Claude, or local `llama.cpp` / `vLLM`. Models are strictly advisory—they can never override static checks or approve a command.

---

## Privacy & Security

- **In-memory only:** Traces live in memory and clear when you reload or quit VS Code. Nothing is saved to disk unless you explicitly export a session.
- **Output capture is off by default:** Only command metadata and status are shown unless you opt into output capture.
- **Encrypted API keys:** Keys entered in **LLM settings** are stored only in VS Code’s **SecretStorage**—never in `settings.json` or webview storage.
- **Verified & local:** Bundled binaries are SHA-256 verified on every launch, and local IPC uses a private Unix socket with peer-UID and token auth.

---

## Links

- [Changelog](https://github.com/HarshD0011/distill/blob/main/extensions/vscode/CHANGELOG.md)
- [Static Analysis Docs](https://github.com/HarshD0011/distill/blob/main/docs/static-analysis.md)
- [Report an Issue](https://github.com/HarshD0011/distill/issues)
