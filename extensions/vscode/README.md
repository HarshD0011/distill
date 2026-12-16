# Distill — Chat Command Trace

**Command safety checks and temporary chat traces for Codex, Claude Code, and Antigravity CLI (`agy`) inside VS Code.**

Distill intercepts shell and file commands proposed by your coding agents, runs fast local static analysis, blocks **CRITICAL** operations behind a native macOS approval alert, and streams every observed command into a clean VS Code sidebar.

> **Bundled & zero-setup:** The checksum-verified `distill` CLI and optional local `distill-service` are bundled inside the extension. No Rust, Cargo, Python, or separate terminal install is required. Model advice is optional and starts disabled—static safety checks work out of the box with no API key.

---

## Supported Platforms & Requirements

- **OS:** macOS (`arm64` Apple Silicon and `x64` Intel) — Marketplace automatically selects the matching package. *(Linux desktop support is currently in development; Remote SSH, containers, WSL, Windows, virtual workspaces, and browser VS Code are not supported in V1.)*
- **Editor:** Local desktop VS Code `1.95+` with a trusted local folder open.
- **Agents:** Codex, Claude Code, and Antigravity CLI (`agy`).

---

## Quick Start

1. **Install Distill** from the VS Code Marketplace and open a trusted local folder.
2. **Approve hook setup:** On activation, Distill verifies and installs its bundled CLI (also exposing `distill` to VS Code integrated terminals and safely linking `~/.local/bin/distill` if no custom binary exists), scans for installed agents, and shows a single approval prompt. Choose **Connect Distill** to configure hooks, or **Not Now** to leave your hook files untouched.
3. **Trust hooks in your agent:**
   - **Codex:** Open `/hooks` and trust the handlers labeled **Distill for Codex**.
   - **Claude Code / Antigravity CLI (`agy`):** Restart or resume your session to load the new hooks.
4. **Open the Distill sidebar** from the Activity Bar and run a command in your agent chat.

You can run **Distill: Connect User Hooks** or open **LLM settings** (the gear icon in the sidebar) at any time to scan for newly installed agents, repair hooks, or configure optional model routing.

---

## Key Features

### Live Chat Command Trace Sidebar
- **Compact rows:** Each row displays the command and its severity rating (`SAFE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, or `UNKNOWN`).
- **Expandable details:** Click any row to see the full command, plain-language reason, policy decision, execution status, and output preview (5 lines / up to 1,800 chars, with **Read more** for full retained output).
- **Deep inspection:** Expand **More details** for coverage gaps, bounded modeled effects (including database/file scope), working directory, shell context, and timings, or **Assessment history** for distinct revisions and provenance.
- **Per-chat filtering & search:** Chats are isolated by `(host, session_id)` with Codex titles from local `session_index.jsonl` metadata and friendly host/date labels for other agents. Search spans the selected chat's full retained history (100 commands per page).
- **One-click clear:** **Clear logs** (sidebar button, view header trash icon, or **Distill: Clear Logs**) clears temporary traces for the current workspace without affecting other workspaces or your configuration.

### Static-First Safety & Native macOS Approval
- **Deterministic static analysis:** Analyzes shell pipelines, `if`/`for` loops, `Makefile` variables/targets, Python/Node/Cargo/uv workflows, `distill` self-protection, and protected paths (including home roots).
- **Human gate for CRITICAL commands:** Fresh installs use advisory mode for noncritical verdicts, while **CRITICAL** commands always require an explicit human decision—even under automatic approval.
- **Native macOS alert:** Opens a compact, foreground Distill AppKit alert with **Don't Allow** and **Allow Once**, a scrollable command preview, and a **Details** disclosure for directory, static findings, and optional AI explanation. Escape, dismissal, timeout, unavailable UI, or modified files/policy always deny execution.

### Optional LLM Router (Off by Default)
Click **LLM settings** (gear icon) or run **Distill: Configure LLM Router** to enable advisory model reviews for statically unresolved commands:
- **Supported providers:** OpenAI-compatible (including **OpenAI Decisions** with GPT-6 Luna), Google Gemini, Anthropic Claude, local **llama.cpp** (port `8080`), and local **vLLM** (port `8000`).
- **Strict model fidelity:** Uses exactly the selected provider and model—never silently retries, downgrades, or falls back to a cloud or more expensive model.
- **Background & non-blocking:** Static verdicts return immediately while background model advice updates rows asynchronously (up to 5 concurrent provider requests, 60-second in-memory cache). Model advice is strictly advisory and can never clear static uncertainty or grant approval.
- **Opt-in Critical descriptions:** Optionally explain critical commands in two plain-language sentences inside the macOS approval dialog using GPT-6 Luna on your OpenAI-compatible connection (off by default).
- **Opt-in script excerpts:** Script contents are never sent unless you explicitly enable **Include inspected script excerpts** (capped at 8 KiB, hash-verified and redacted).

---

## Privacy & Security

- **Temporary in-memory history:** Command history, output, feedback, and caches live only in memory and clear on window reload or editor exit. The managed hook policy disables persistent disk history, the approval ledger, and hook debug logging. Explicit session exports (JSON/Markdown) are user-initiated.
- **Command output defaults off:** `[privacy] capture_output` defaults to `false` (metadata and status are shown without command output unless you opt in).
- **Encrypted API key storage:** Keys entered in **LLM settings** are stored exclusively in VS Code's encrypted **SecretStorage**—never in `settings.json`, global/workspace state, or webview storage. Keys are bound to the selected provider, endpoint, and key variable, and are handed off over a one-shot stdin pipe (zeroized on drop in Rust).
- **Private local transport:** Uses a private Unix domain socket with peer-UID verification and token authentication. Workspace settings cannot enable model routing, choose endpoints, or override the bundled binary path.
- **Checksum-verified binaries:** Every activation verifies the bundled SHA-256 manifest before executing `distill` or `distill-service`.

---

## Documentation & Support

- **Changelog:** [CHANGELOG.md](https://github.com/HarshD0011/distill/blob/main/extensions/vscode/CHANGELOG.md)
- **Static Analysis & Boundaries:** [docs/static-analysis.md](https://github.com/HarshD0011/distill/blob/main/docs/static-analysis.md)
- **Implementation & Architecture:** [docs/v05-implementation.md](https://github.com/HarshD0011/distill/blob/main/docs/v05-implementation.md)
- **Security & Review Benchmarks:** [docs/command-review-security-20261109.md](https://github.com/HarshD0011/distill/blob/main/docs/command-review-security-20261109.md) · [docs/parallel-reviews-20261109.md](https://github.com/HarshD0011/distill/blob/main/docs/parallel-reviews-20261109.md)
- **Issues & Feedback:** [GitHub Issues](https://github.com/HarshD0011/distill/issues)
