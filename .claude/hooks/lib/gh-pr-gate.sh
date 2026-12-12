# shellcheck shell=bash
# Shared by the PreToolUse gates in .claude/hooks/ (sourced, not executed).
# Both Claude Code (.claude/settings.json) and Codex (.codex/hooks.json) run
# the gates with the same stdin shape: {"tool_name":"Bash","tool_input":{"command":"..."}}.
#
# These gates are a workflow guard for a cooperating agent, not a sandbox:
# they catch the ways an agent actually opens or merges a PR (directly, in a
# chain, in a subshell, behind `bash -c` / `env` / VAR=value, or through
# `gh api`), not every conceivable obfuscation.

# Blocks (exit 2) when jq is missing and the raw payload mentions gh at all:
# without jq the command cannot be parsed, and failing open would skip the gate.
require_jq_or_block() {
  command -v jq >/dev/null 2>&1 && return 0
  if printf '%s' "$2" | grep -q 'gh'; then
    echo "Blocked by $1: jq is not installed, so the command cannot be checked." >&2
    exit 2
  fi
  exit 0
}

# Prints the shell command of the hook payload ($1; "" when absent or
# unparseable). An array command is reduced to its script when it is
# ["bash", ..., "-lc", "<script>"], and joined with spaces otherwise.
hook_command() {
  printf '%s' "$1" | jq -r '
    (.tool_input.command // "")
    | if type == "array" then
        (if length >= 3 and (.[0] | tostring | test("(^|/)(ba|z|da|k)?sh$"))
            and (.[-2] | tostring | test("^-[a-zA-Z]*c[a-zA-Z]*$"))
         then .[-1] | tostring
         else map(tostring) | join(" ") end)
      else tostring end' 2>/dev/null || true
}

# Prints the repository whose marker the gate checks: the git toplevel of the
# directory the command runs in (Codex tool_input.workdir, else the payload
# cwd) when that tree configures gate $3 in .markgate.yml, else $2 (the tree
# holding this hook). A `cd elsewhere && gh pr create` inside the command is
# not followed.
gate_root() {
  local dir root
  dir=$(printf '%s' "$1" | jq -r '.tool_input.workdir // .cwd // empty | tostring' 2>/dev/null)
  if [ -n "$dir" ] && root=$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null) &&
    [ -f "$root/.markgate.yml" ] && grep -qE "^[[:space:]]+$3:" "$root/.markgate.yml"; then
    printf '%s\n' "$root"
  else
    printf '%s\n' "$2"
  fi
}

# Succeeds when the command opens or merges a pull request.
#
# A match must sit at the START of a command: string/line start, after a chain
# or grouping operator (; & | && || ( { ! ` $( ), after do/then/else/elif, or
# as the first word of a `sh -c '...'` / `eval '...'` script, optionally behind
# VAR=value assignments, flags and wrappers (env, command, exec, sudo, xargs,
# timeout, ...). Quotes are not parsed, so this errs towards blocking: a phrase
# inside an argument does not match (`git commit -m "describe gh pr create"`),
# unless one of those operators directly precedes it in the argument
# (`-m "fix; gh pr create flow"`) or a heredoc line starts with it.
# Not handled: wrapper flags that take a separate value (`sudo -u me gh`,
# `timeout -s KILL 60 gh`, `xargs -I {} gh`) and `case` arms (`x) gh pr merge`).
targets_pr_create_or_merge() {
  local cmd=$1
  # Join backslash-newline continuations so `gh \<newline> pr create` is seen.
  cmd=${cmd//$'\\\n'/ }

  local lead='(^|[;&|({!`]|\$\(|(^|[[:space:]])(do|then|else|elif)[[:space:]]|<<<[[:space:]]*['"'"'"]?|(^|[[:space:]])(ba|z|da|k)?sh[[:space:]]+(-[^[:space:]]+[[:space:]]+)*-[a-zA-Z]*c[a-zA-Z]*[[:space:]]+['"'"'"]|(^|[[:space:]])eval[[:space:]]+['"'"'"]?)'
  local wrap='[[:space:]]*(([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*|-[^[:space:]]+|env|command|exec|time|nohup|sudo|builtin|xargs|timeout|[0-9.]+[smhd]?)[[:space:]]+)*'
  local gh='([^[:space:];&|'"'"'"]*/)?\\?["'"'"']?gh["'"'"']?[[:space:]]+'
  local start="${lead}${wrap}${gh}"

  # gh pr create / new (alias) / merge
  if printf '%s\n' "$cmd" | grep -qE "${start}pr[[:space:]]+(create|new|merge)([^[:alnum:]_-]|$)"; then
    return 0
  fi
  # gh api: merge endpoint (a GET of it is blocked too), GraphQL create/merge
  # mutations. A mutation read from a file (-F query=@m.graphql) is not seen.
  if printf '%s\n' "$cmd" | grep -qE "${start}api([[:space:]].*)?(/pulls/[^/[:space:]]+/merge|createPullRequest|mergePullRequest|enablePullRequestAutoMerge)"; then
    return 0
  fi
  # gh api: REST create (POST .../pulls with fields or an explicit POST)
  if printf '%s\n' "$cmd" | grep -qE "${start}api([[:space:]].*)?/pulls([[:space:]'\"]|$)" &&
    printf '%s\n' "$cmd" | grep -qE "(-X[[:space:]]*POST|--method[[:space:]=]+POST|[[:space:]](-f|-F|--field|--raw-field|--input)([[:space:]=]|$))"; then
    return 0
  fi
  return 1
}
