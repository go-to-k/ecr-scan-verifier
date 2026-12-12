# AGENTS.md

## Agent tooling layout (Claude Code and Codex)

- Instructions: this file. Codex reads it natively; Claude Code reads it through `.claude/CLAUDE.md` (`@../AGENTS.md`), because Claude Code does not load `AGENTS.md` on its own.
- Skills: `.agents/skills/<name>/SKILL.md` is canonical; `.claude/skills` is a relative symlink to it. Invoke as `/integ-test` (Claude) or `$integ-test` (Codex).
- Hooks: `.claude/hooks/*.sh` are shared. `.claude/settings.json` (Claude) and `.codex/hooks.json` (Codex) run the same scripts as `PreToolUse` on `Bash`; Codex runs them only after you trust each one in `/hooks`.
- No hook is Claude-only. Neither config filters with Claude's `if` (Codex has none): each script decides itself which commands it gates (`.claude/hooks/lib/gh-pr-gate.sh`).
- Custom agents: none (`.claude/agents/` must not exist until `.codex/agents/*.toml` are generated from it).
- `test/agent-parity.test.ts` fails on drift between the two layouts; `test/agent-hooks.test.ts` runs the gates with Claude and Codex payloads.
