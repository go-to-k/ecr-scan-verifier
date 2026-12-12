// Runs the PreToolUse gates in .claude/hooks/ with Claude Code and Codex payloads.
// markgate is replaced by a stub on PATH so the gate decision is deterministic.
import { spawnSync } from 'child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const ROOT = join(__dirname, '..');
const GATES = [
  { script: 'integ-docs-gate.sh', marker: 'integ-docs' },
  { script: 'integ-snapshot-gate.sh', marker: 'integ-snapshot-fresh' },
];

const payload = (
  client: 'claude' | 'codex',
  command: unknown,
  extra: Record<string, unknown> = {},
): string =>
  JSON.stringify({
    session_id: 's1',
    cwd: ROOT,
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: { command, ...extra },
    // Codex-only fields
    ...(client === 'codex' ? { turn_id: 't1', model: 'gpt-5' } : {}),
  });

let stubDir: string;
let callLog: string;
let cwdLog: string;

beforeAll(() => {
  stubDir = mkdtempSync(join(tmpdir(), 'agent-hooks-'));
  callLog = join(stubDir, 'calls.log');
  cwdLog = join(stubDir, 'cwd.log');
  const stub = join(stubDir, 'markgate');
  writeFileSync(
    stub,
    `#!/bin/sh\necho "$*" >> "${callLog}"\npwd -P > "${cwdLog}"\nexit "\${MARKGATE_STUB_EXIT:-1}"\n`,
  );
  chmodSync(stub, 0o755);
});

afterAll(() => rmSync(stubDir, { recursive: true, force: true }));

beforeEach(() => {
  writeFileSync(callLog, '');
  rmSync(cwdLog, { force: true });
});

const run = (
  shellCommand: string,
  stdin: string,
  opts: { fresh?: boolean; stub?: boolean; cwd?: string; env?: Record<string, string> } = {},
) => {
  const res = spawnSync('/bin/bash', ['-c', shellCommand], {
    cwd: opts.cwd ?? ROOT,
    input: stdin,
    encoding: 'utf8',
    env: {
      // no mise on this PATH, so the gates fall back to the markgate stub
      PATH: `${opts.stub === false ? '' : `${stubDir}:`}/usr/bin:/bin`,
      HOME: stubDir,
      MARKGATE_STUB_EXIT: opts.fresh ? '0' : '1',
      ...opts.env,
    },
  });
  return {
    status: res.status,
    stderr: res.stderr,
    calls: readFileSync(callLog, 'utf8'),
    cwd: existsSync(cwdLog) ? readFileSync(cwdLog, 'utf8').trim() : '',
  };
};

const runGate = (script: string, stdin: string, opts: { fresh?: boolean; stub?: boolean } = {}) =>
  run(`exec "${join(ROOT, '.claude/hooks', script)}"`, stdin, opts);

// Commands that open or merge a PR.
const GATED = [
  'gh pr create --fill',
  'gh pr new',
  'gh pr merge 3 --squash',
  'git push && gh pr create',
  'git push; gh pr merge 1',
  'gh pr checks 3 && gh pr merge 3',
  'for p in 1 2; do gh pr merge $p --squash; done',
  'if gh pr checks 3; then gh pr merge 3; fi',
  'timeout 60 gh pr merge 3',
  'echo 3 | xargs gh pr merge',
  'echo 3 | xargs -I{} gh pr merge {}',
  '\\gh pr merge 1',
  'bash <<<"gh pr merge 1"',
  '(cd test && gh pr merge 3)',
  "bash -lc 'gh pr create --fill'",
  'GH_TOKEN=x gh pr merge 1 --squash',
  'env -i gh pr create',
  '/opt/homebrew/bin/gh pr merge 5',
  'echo $(gh pr create)',
  'eval "gh pr merge 1"',
  'git push \\\n  && gh \\\n  pr create',
  'git status\ngh pr create',
  'gh api -X PUT repos/o/r/pulls/3/merge',
  'gh api repos/o/r/pulls -f title=x -f head=b',
  "gh api graphql -f query='mutation{mergePullRequest(input:{})}'",
];
// Commands that only mention a PR command, or read PR state.
const NOT_GATED = [
  'git commit -m "describe gh pr create behavior"',
  'echo "gh pr merge"',
  'gh pr view 3',
  'gh pr list',
  'gh pr merge-queue',
  'gh api repos/o/r/pulls',
  'ls',
  '',
];

describe.each(GATES)('$script', ({ script, marker }) => {
  describe.each(['claude', 'codex'] as const)('%s payload', (client) => {
    test.each(GATED)('blocks %j while the marker is stale', (cmd) => {
      const res = runGate(script, payload(client, cmd));
      expect(res.status).toBe(2);
      expect(res.stderr).toContain(`\`${marker}\` markgate marker is stale`);
      expect(res.calls.trim()).toBe(`verify ${marker}`);
    });

    test.each(GATED)('allows %j while the marker is fresh', (cmd) => {
      const res = runGate(script, payload(client, cmd), { fresh: true });
      expect(res.status).toBe(0);
      expect(res.calls.trim()).toBe(`verify ${marker}`);
    });

    test.each(NOT_GATED)('passes %j through without consulting markgate', (cmd) => {
      const res = runGate(script, payload(client, cmd));
      expect(res.status).toBe(0);
      expect(res.calls).toBe('');
    });

    test('blocks when markgate is not installed', () => {
      const res = runGate(script, payload(client, 'gh pr create'), { stub: false });
      expect(res.status).toBe(2);
      expect(res.stderr).toContain('markgate is not installed');
    });
  });

  test('checks the marker of the Codex workdir when it is another checkout', () => {
    const other = join(stubDir, 'other-checkout');
    mkdirSync(join(other, 'sub'), { recursive: true });
    spawnSync('git', ['init', '-q', other]);
    writeFileSync(join(other, '.markgate.yml'), `gates:\n  ${marker}:\n    hash: files\n`);
    const res = runGate(script, payload('codex', 'gh pr create', { workdir: join(other, 'sub') }));
    expect(res.status).toBe(2);
    expect(res.cwd).toBe(realpathSync(other));
  });

  test('falls back to this checkout when the workdir does not configure the gate', () => {
    const res = runGate(script, payload('codex', 'gh pr create', { workdir: stubDir }));
    expect(res.status).toBe(2);
    expect(res.cwd).toBe(realpathSync(ROOT));
  });

  test('gates an array-form command', () => {
    const res = runGate(script, payload('codex', ['bash', '-lc', 'gh pr merge 3']));
    expect(res.status).toBe(2);
  });
});

describe('hook config commands', () => {
  type HookEntry = { matcher: string; hooks: { command: string }[] };
  const commands = (file: string): string[] =>
    (JSON.parse(readFileSync(join(ROOT, file), 'utf8')).hooks.PreToolUse as HookEntry[]).flatMap(
      (e) => e.hooks.map((h) => h.command),
    );

  test.each(commands('.codex/hooks.json'))(
    'Codex command %s resolves the script from a subdirectory',
    (command) => {
      const res = run(command, payload('codex', 'gh pr create'), { cwd: join(ROOT, 'test') });
      expect(res.status).toBe(2);
    },
  );

  test.each(commands('.claude/settings.json'))(
    'Claude command %s resolves the script via CLAUDE_PROJECT_DIR from a subdirectory',
    (command) => {
      const res = run(command, payload('claude', 'gh pr create'), {
        cwd: join(ROOT, 'test'),
        env: { CLAUDE_PROJECT_DIR: ROOT },
      });
      expect(res.status).toBe(2);
    },
  );
});
