// Keeps the Claude Code and Codex agent tooling in lockstep (see "Agent tooling
// layout" in AGENTS.md).
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync } from 'fs';
import { join } from 'path';

const ROOT = join(__dirname, '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

// Hook scripts that run under Claude Code only, with the reason Codex cannot run
// them. Keep in sync with AGENTS.md.
const CLAUDE_ONLY_HOOKS: Record<string, string> = {};

const TOOL_KINDS: Record<string, string> = {
  Bash: 'shell',
  Edit: 'edit',
  Write: 'edit',
  apply_patch: 'edit',
};

type Hook = { type: string; command: string; if?: string };
type HookConfig = { hooks: Record<string, { matcher?: string; hooks: Hook[] }[]> };

// "<event> <matcher> <script>" for every hook command that runs a .claude/hooks script.
const hookKeys = (config: HookConfig): string[] =>
  Object.entries(config.hooks).flatMap(([event, entries]) =>
    entries.flatMap((entry) =>
      entry.hooks.map((hook) => {
        const script = hook.command.match(/\.claude\/hooks\/([\w.-]+\.sh)/)?.[1];
        if (!script) {
          throw new Error(`${event}: hook does not run a .claude/hooks script: ${hook.command}`);
        }
        // Matchers are regexes; compare them by the kinds of tool they accept.
        // Codex edits files with apply_patch, Claude Code with Edit / Write.
        const kinds = new Set(
          Object.entries(TOOL_KINDS)
            .filter(([tool]) => new RegExp(entry.matcher ?? '').test(tool))
            .map(([, kind]) => kind),
        );
        return `${event} ${[...kinds].sort().join('|')} ${script}`;
      }),
    ),
  );

describe('agent tooling parity', () => {
  test('.claude/skills is a relative symlink to .agents/skills', () => {
    expect(lstatSync(join(ROOT, '.claude/skills')).isSymbolicLink()).toBe(true);
    expect(readlinkSync(join(ROOT, '.claude/skills'))).toBe('../.agents/skills');
  });

  test.each(readdirSync(join(ROOT, '.agents/skills')))(
    'skill %s has a matching SKILL.md name',
    (dir) => {
      const name = read(`.agents/skills/${dir}/SKILL.md`).match(/^name:\s*(\S+)\s*$/m)?.[1];
      expect(name).toBe(dir);
    },
  );

  test('Claude Code loads AGENTS.md through .claude/CLAUDE.md', () => {
    expect(read('.claude/CLAUDE.md').split('\n')).toContain('@../AGENTS.md');
    expect(existsSync(join(ROOT, 'AGENTS.md'))).toBe(true);
  });

  test('no custom agents without a Codex counterpart', () => {
    // Add a generator for .codex/agents/*.toml (and a drift check here) before adding any.
    expect(existsSync(join(ROOT, '.claude/agents'))).toBe(false);
    expect(existsSync(join(ROOT, '.codex/agents'))).toBe(false);
  });

  test('every hook runs under both Claude Code and Codex', () => {
    const claude = JSON.parse(read('.claude/settings.json')) as HookConfig;
    const codex = JSON.parse(read('.codex/hooks.json')) as HookConfig;
    const claudeKeys = hookKeys(claude).filter((k) => !(k.split(' ')[2] in CLAUDE_ONLY_HOOKS));
    expect(hookKeys(codex).sort()).toEqual(claudeKeys.sort());
  });

  test('no Claude-only hook filters (Codex cannot mirror `if`)', () => {
    const claude = JSON.parse(read('.claude/settings.json')) as HookConfig;
    const filtered = Object.values(claude.hooks)
      .flat()
      .flatMap((e) => e.hooks)
      .filter((h) => h.if !== undefined);
    expect(filtered).toEqual([]);
  });

  test('every hook script is wired into both configs', () => {
    const scripts = readdirSync(join(ROOT, '.claude/hooks')).filter((f) => f.endsWith('.sh'));
    for (const file of ['.claude/settings.json', '.codex/hooks.json']) {
      const config = read(file);
      for (const script of scripts) {
        if (file === '.codex/hooks.json' && script in CLAUDE_ONLY_HOOKS) continue;
        expect({ file, script, wired: config.includes(`.claude/hooks/${script}`) }).toEqual({
          file,
          script,
          wired: true,
        });
      }
    }
  });
});
