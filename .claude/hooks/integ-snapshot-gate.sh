#!/usr/bin/env bash
# integ-snapshot-gate.sh
#
# PreToolUse hook for Claude Code (.claude/settings.json) and Codex
# (.codex/hooks.json). Blocks `gh pr create` and `gh pr merge` unless the
# `integ-snapshot-fresh` markgate marker is fresh for the current
# content of src/, assets/lambda/, Dockerfile, etc. (see .markgate.yml).
#
# Triggered by `.claude/settings.json` and `.codex/hooks.json`. The marker is set
# by the /integ-test skill after a clean `all` mode run (basic +
# enhanced + signature all PASS).
#
# To unblock: run the /integ-test skill with `all` mode against real
# AWS, then `markgate set integ-snapshot-fresh` (the skill does the
# `markgate set` step automatically on a clean run).

set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# shellcheck source=lib/gh-pr-gate.sh
. "$REPO/.claude/hooks/lib/gh-pr-gate.sh" || {
  echo "Blocked by integ-snapshot-gate: cannot load .claude/hooks/lib/gh-pr-gate.sh" >&2
  exit 2
}

# Only gate commands that open or merge a PR (gh pr create/new/merge, or the
# equivalent gh api calls) — any other Bash invocation passes through. See
# lib/gh-pr-gate.sh for what counts as "the start of a command".
payload=$(cat)
require_jq_or_block "integ-snapshot-gate" "$payload"
cmd=$(hook_command "$payload")
if ! targets_pr_create_or_merge "$cmd"; then
  exit 0
fi

# Check the tree the command runs in (Codex tool_input.workdir, else the
# payload cwd), so a stale worktree is not waved through by a fresh one.
cd "$(gate_root "$payload" "$REPO" integ-snapshot-fresh)" 2>/dev/null || exit 2

if command -v mise >/dev/null 2>&1; then
  markgate=(mise exec -- markgate)
elif command -v markgate >/dev/null 2>&1; then
  markgate=(markgate)
else
  cat >&2 <<EOF
Blocked by integ-snapshot-gate: markgate is not installed.

Install via mise (preferred):
  mise install

Or install markgate via your packager.
EOF
  exit 2
fi

if "${markgate[@]}" verify integ-snapshot-fresh >/dev/null 2>&1; then
  exit 0
fi

cat >&2 <<EOF
Blocked by integ-snapshot-gate: \`integ-snapshot-fresh\` markgate marker is stale or missing.

The CDK source (src/) or Lambda asset (assets/lambda/) has changed since
the last successful integ-test run. Any of these changes will alter the
Lambda image asset hash or CloudFormation template, so the recorded integ
snapshots in test/integ/ are out of date and CI will fail.

To unblock:

  1. Run the /integ-test skill in \`all\` mode against real AWS:
       (in Claude Code)  /integ-test all
       (in Codex)        \$integ-test all

     The skill orchestrates Inspector enable/disable, scan-on-push,
     signature setups, and snapshot regeneration end-to-end, and runs
     \`markgate set integ-snapshot-fresh\` automatically on a clean pass.

  2. Commit the regenerated snapshots under test/integ/.

  3. Retry \`gh pr create\` / \`gh pr merge\`.

If you genuinely have NOT changed anything that affects integ snapshots
(e.g. docs-only edits to JSDoc that don't change template output) and
CI is going to be green anyway, you can mark the gate fresh without a
re-run:

       mise exec -- markgate set integ-snapshot-fresh

But verify CI actually goes green before merging — this bypass exists
for edge cases, not as a routine shortcut.
EOF
exit 2
