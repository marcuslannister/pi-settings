# Extension portability
- Pi runs these on macOS, Linux, and Windows. Run `node agent/extensions/context-handoff/test.ts` before you commit; CI runs it on all three.
- Print file paths to the agent with `/` (`replaceAll("\\", "/")`), so they work in Git Bash on Windows as well as POSIX shells.
- Keep `context-handoff` non-blocking: on any unexpected state or missing usage field, do nothing rather than stopping the turn.
