# shellcheck shell=bash
# Shared by the PreToolUse gates in .claude/hooks/ (sourced, not executed).
# Both Claude Code (.claude/settings.json) and Codex (.codex/hooks.json) run
# the gates with the same stdin shape: {"tool_name":"Bash","tool_input":{"command":"..."}}.
#
# These gates are a workflow guard for a cooperating agent, not a sandbox:
# they catch the ways an agent actually opens or merges a PR (directly, in a
# chain, in a subshell, behind `bash -c` / `env` / VAR=value, or through
# `gh api`), not every conceivable obfuscation.

# Prints the shell command of the hook payload on stdin ("" when absent or
# unparseable). An array command is reduced to its script when it is
# ["bash", ..., "-lc", "<script>"], and joined with spaces otherwise.
hook_command() {
  jq -r '
    (.tool_input.command // "")
    | if type == "array" then
        (if length >= 3 and (.[0] | tostring | test("(^|/)(ba|z|da|k)?sh$"))
            and (.[-2] | tostring | test("^-[a-zA-Z]*c[a-zA-Z]*$"))
         then .[-1] | tostring
         else map(tostring) | join(" ") end)
      else tostring end' 2>/dev/null || true
}

# Succeeds when the command opens or merges a pull request.
#
# A match must sit at the START of a command: string/line start, after a chain
# or grouping operator (; & | && || ( { ! ` $( ), or as the first word of a
# `sh -c '...'` / `eval '...'` script, optionally behind VAR=value assignments
# and wrappers (env, command, exec, ...). A phrase that merely appears inside
# an argument (`git commit -m "describe gh pr create"`) does not match.
targets_pr_create_or_merge() {
  local cmd=$1
  # Join backslash-newline continuations so `gh \<newline> pr create` is seen.
  cmd=${cmd//$'\\\n'/ }

  local lead='(^|[;&|({!`]|\$\(|(^|[[:space:]])(ba|z|da|k)?sh[[:space:]]+(-[^[:space:]]+[[:space:]]+)*-[a-zA-Z]*c[a-zA-Z]*[[:space:]]+['"'"'"]|(^|[[:space:]])eval[[:space:]]+['"'"'"]?)'
  local wrap='[[:space:]]*(([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*|-[^[:space:]]+|env|command|exec|time|nohup|sudo|builtin)[[:space:]]+)*'
  local gh='([^[:space:];&|'"'"'"]*/)?["'"'"']?gh["'"'"']?[[:space:]]+'
  local start="${lead}${wrap}${gh}"

  # gh pr create / new (alias) / merge
  if printf '%s\n' "$cmd" | grep -qE "${start}pr[[:space:]]+(create|new|merge)([^[:alnum:]_-]|$)"; then
    return 0
  fi
  # gh api: merge endpoint, GraphQL create/merge mutations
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
