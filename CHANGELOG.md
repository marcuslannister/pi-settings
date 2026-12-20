# Changelog

## Unreleased

- `AGENTS.md` and `docs/agents/domain.md` name `GLOSSARY.md`, not `CONTEXT.md`, as the glossary file, and `.gitignore` allows it.
- Set Powerline's Working Vibe to `theme`.
- Replace Pi Statusline with Pi Powerline Footer and add a Modus Operandi Tinted palette with emoji icons.
- Remove the `claude-hooks-guard` and Orca status, startup prefill, and titlebar spinner extensions. Keep the `context-handoff` check in CI.
- Record seen changelog versions in `agent/settings.json`: Pi `1.7.0`, plus user-scope `pi-mcp-adapter` `7.0.1`, `nowledge-mem-pi` `0.8.24`, and `@narumitw/pi-statusline` `0.51.6`.

- Add the `context-handoff` extension: in a herdr pane (`HERDR_ENV=1`), Pi warns the agent once per session when context fill reaches 36/65 of its compaction point (`HANDOFF_PCT` overrides), so the agent hands off to a new tab before auto compact. Self-check: `node agent/extensions/context-handoff/test.ts`.
- Point `agent/AGENTS.md` at `AGENTS.codex.md` in the `home` repo (`~/Projects/home`), because Pi does not expand the `@` imports in `AGENTS.md`.
- Start compaction at 65% of the context window for the default model: `compaction.modelOverrides` sets `reserveTokens` to 367002 (35% of 1048576), because Pi has no percentage key.

- Stop tracking `agent/keybindings.json`, so image paste follows Pi's default (`ctrl+v`, or `alt+v` on Windows and WSL).
- Disable the built-in MCP extension and stop tracking `agent/mcp.json`.
- Recognize Windows paths as absolute in the Herdr session status extension.
- Track `agent/keybindings.json` and bind image paste to Ctrl+Shift+V (Kitty) plus Alt+V (Windows/WSL).
- Remove the Muxy, Orca, otty, and tty7 agent extensions.
- Disable `showHardwareCursor` in agent settings.
- Add `npm:pi-web-search` to agent packages.
- Stop tracking `agent/models-store.json`.
- Add the Muxy lifecycle-notification extension for Pi.
- Add the Ponytail package to Pi agent packages.
- Track `agent/mcp.json` (anvil + emacs-eval) and `agent/pi-statusline.json`.
- Add `npm:pi-mcp-adapter` to agent packages.
- Add `AGENTS.md` and `docs/agents/` config for the engineering skills: GitHub issue tracker, default triage labels, single-context domain docs.
- Track `pi` agent settings and model store; ignore `auth.json` and session logs.
