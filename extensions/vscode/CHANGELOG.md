# Changelog

## 0.5.20

- Refresh and tighten the Marketplace README for clearer getting-started instructions, requirements, and privacy overview.
- Align macOS (`darwin-arm64` and `darwin-x64`) Marketplace release packaging.

## 0.5.19

- Show the full command directly when expanding a trace row in the sidebar (keeping technical context behind **More details**).
- Add first-party static analysis support for the `distill` CLI itself (`doctor`, `analyze`, `setup`, `service`, `run`, and policy-mutation protections).
- Add simple Makefile variable (`=`, `:=`, `?=`, `+=`) and recursive `$(MAKE)` resolution so targets like `make test` and `make build` inspect their underlying commands.
- Expand shell static analysis with `grep`/`egrep`/`fgrep` read profiles, bounded `if`/`for` loop variable resolution, `SAFE` handling for pure `--help`/`--version` flags on semantic CLIs (`kubectl`, `terraform`, `aws`, `gcloud`, `az`, `pulumi`), and `CRITICAL` detection for `eval`/`sh -c` over downloaded command substitutions.
- Refine model-advice severity prompts (`decisions-3` / `severity-4`) to treat bare installed CLI `--help`/`--version` queries as `SAFE` while keeping path-invoked scripts with missing source at `HIGH`.

## 0.5.18

- Automatically install and expose the bundled `distill` CLI on VS Code integrated terminal `PATH` and `~/.local/bin/distill` (without overwriting existing user-managed binaries).
- Add automatic tool discovery for Codex, Claude Code, and Antigravity CLI (`agy`) in **LLM settings**, prompting once for user approval to configure hooks and sync shared LLM routing across all connected tools.
- Add Antigravity CLI hook setup and session trace support alongside Codex and Claude Code, with advisory first-run policy defaults.
- Update Marketplace metadata, repository links, and release packaging checks (including Antigravity smoke verification).

## 0.5.17

- Preserve multi-window live sessions while clearing history on window reload, pass `DISTILL_SERVICE_OWNER_PID` to prevent orphaned services on crash, and only stop the shared service when the last window closes.
- Keep the 60-second in-memory AI speed cache while removing the global 5-second failure cooldown and retaining completed verdicts for the full active session.
- Preserve CLI-configured `--debug-log` flags across VS Code reloads (CLI-only logging, no extension UI toggle) and expand secret redaction parity.
- Bundle updated CLI/service 0.5.14 with direct Antigravity CLI (`agy`) integration, pure-Rust hook setup, fail-closed advisory errors, and shell/npm/sandbox security fixes.

## 0.5.16

- Make macOS critical-command alerts compact, with native system typography, a short reason, and **Don't Allow** / **Allow Once** buttons.
- Size the command preview to its contents and keep longer commands scrollable. Move full findings, directory, and optional AI explanation into a native **Details** disclosure.
- Preserve explicit approval, Escape-to-deny, exact-command binding, and the existing timeout. Bundle CLI/service 0.5.14.

## 0.5.15

- Add an opt-in **Critical descriptions** setting. GPT-6 Luna gives a short plain-language explanation of critical shell commands in the macOS approval dialog using the selected OpenAI-compatible connection.
- Keep explanations separate from Decisions verdicts: use a bounded text request with reasoning off, normal text-generation charges, redacted evidence, and a short in-memory cache. Timeout or malformed output falls back to the static warning.
- Redesign macOS confirmations with labeled explanation, command, directory and static findings, selectable scrollable text, and clear **Block command** / **Allow once** buttons. Escape blocks the command and there is no implicit approval shortcut; Allow once requires an explicit button action.
- Pass dialog content over stdin, preserve exact-command and source/policy checks, and bundle CLI/service 0.5.13.

## 0.5.14

- Treat shared home roots and complete user-home directories as protected deletion targets across Python, shell and Node analysis, including `/home` when it is not the current user's home.
- Preserve bounded project deletions and component boundaries. Cache home-root aliases within each analysis, and advance the behavior-policy version so prior assessments cannot be reused under the new classification.

## 0.5.13

- Share an explicit effect rubric across Decisions and text severity reviews, distinguishing printed text, secret reads, bounded downloads and downloaded code execution.
- Version the review prompts and bind background cache entries to that revision. Static uncertainty and approval requirements remain unchanged.
- Add frozen command corpora and an analysis-only live evaluator for comparing prompt revisions without executing candidate commands.

## 0.5.12

- Add an API mode dropdown to LLM settings with opt-in OpenAI Decisions for GPT-6 Luna severity classifications. Keep existing provider behavior as the default.
- Disable inapplicable Decisions controls, preserve chat/provider drafts, and clarify the None reasoning option. Saved keys remain bound to the selected endpoint.
- Match typed answers by name, reject refused or malformed batches, and retain all static coverage and approval requirements. No automatic retries or fallback model calls are added.

## 0.5.11

- Ask once before connecting Distill to Codex and existing Claude Code installations. Choosing Not Now leaves user hook files untouched; Connect User Hooks retries setup.
- Name generated handlers “Distill for Codex” or “Distill for Claude Code” so the agent can identify the service during trust review. Preserve safety, permission, and completion events while consolidating duplicate Distill handlers for each event.
- Package the verified CLI and optional service using the official VS Code packager, with Marketplace README and license assets. No separate tool download is required.
- Update bundled SQLite to a patched release and refresh the pinned packager dependencies, including the minimatch security override.
