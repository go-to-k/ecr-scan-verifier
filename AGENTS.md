# AGENTS.md

## Overview

AWS CDK Construct Library (`ecr-scan-verifier`) that verifies container image scan findings using ECR Image Scanning (Basic/Enhanced) during CDK deployment.

## Build & Test

```bash
pnpm build          # compile + jsii + eslint + jest + integ tests
pnpm test           # compile + jest + integ tests
npx jest            # unit tests only (fastest)
npx jest --updateSnapshot  # update snapshots
pnpm integ           # integ snapshot tests for ALL directories (no deploy)
```

Integ test variants (each requires specific AWS account state — see `test/integ/README.md`):
```bash
pnpm integ:basic            # test/integ/basic — requires Enhanced scanning DISABLED
pnpm integ:enhanced         # test/integ/enhanced — requires Enhanced scanning ENABLED
pnpm integ:signature        # test/integ/signature — requires signed images pre-staged
pnpm integ:basic:update     # ...:update variants pass --update-on-failed for deploy
```

Lambda build (separate project, must rebuild after changing Lambda source):
```bash
cd assets/lambda && pnpm install && pnpm build  # esbuild → dist/index.js
```

## Project Structure

- **Projen-managed** (`npx projen` regenerates config files from `.projenrc.ts`)
- `src/` — CDK Construct source (TypeScript, compiled to `lib/` via `outDir: lib`)
  - `ecr-scan-verifier.ts` — Main Construct
  - `scan-config.ts` — ScanConfig (Basic/Enhanced/SignatureOnly) union-like class
  - `signature-verification.ts` — SignatureVerification (Notation/Cosign) union-like class
  - `scan-logs-output.ts` — ScanLogsOutput (CloudWatch Logs/S3)
  - `sbom-output.ts` — SbomOutput (CycloneDX/SPDX)
  - `types.ts` — Severity, ScanType enums
  - `custom-resource-props.ts` — Lambda custom resource props interface
- `assets/lambda/` — Lambda function (esbuild-bundled, no Docker)
  - `lib/handler.ts` — Main handler
  - `lib/ecr-scan.ts` — ECR API polling logic
  - `lib/findings-evaluator.ts` — Vulnerability evaluation
- `test/` — Unit tests + integ tests
  - `test/integ/basic/`, `enhanced/`, `signature/` — split by required account state
  - `test/integ/README.md` — pre-deploy AWS setup steps (Inspector enable/disable, signing)
- `lib/` — Compiled output (do NOT edit)

## Important Notes

- **jsii-compatible**: No union types, no `Record<K,V>` in public APIs. Use union-like class pattern (static factory methods).
- **src/ must not have .js/.d.ts files**: `outDir` is `lib/`. Stale `.js` files in `src/` cause ts-jest to load old code instead of `.ts` source.
- `pnpm build` runs jsii compiler, eslint, jest, and integ snapshot checks. Integ snapshot failures are expected for new/changed integ tests (use `--update-on-failed` during actual deploy).
- Lambda tests are in `assets/lambda/test/` and run via the root jest config.
- **Inspector2 IAM**: `inspector2:ListCoverage` and `inspector2:ListFindings` are always granted because ECR `DescribeImageScanFindings` internally calls Inspector2 APIs when Enhanced scanning is enabled on the account (regardless of construct's scanConfig).
- **startScan fallback**: Lambda handles `LimitExceededException` (scan-on-push already scanned) and `ValidationException: This feature is disabled` (Enhanced scanning active) by falling back to polling `DescribeImageScanFindings`.

## Agent tooling layout (Claude Code and Codex)

- Instructions: this file. Codex reads it natively; Claude Code reads it through `.claude/CLAUDE.md` (`@../AGENTS.md`), because Claude Code does not load `AGENTS.md` on its own.
- Skills: `.agents/skills/<name>/SKILL.md` is canonical; `.claude/skills` is a relative symlink to it. Invoke as `/integ-test` (Claude) or `$integ-test` (Codex).
- Hooks: `.claude/hooks/*.sh` are shared. `.claude/settings.json` (Claude) and `.codex/hooks.json` (Codex) run the same scripts as `PreToolUse` on `Bash`; Codex runs them only after you trust each one in `/hooks`.
- No hook is Claude-only. Neither config filters with Claude's `if` (Codex has none): each script decides itself which commands it gates (`.claude/hooks/lib/gh-pr-gate.sh`).
- Custom agents: none (`.claude/agents/` must not exist until `.codex/agents/*.toml` are generated from it).
- `test/agent-parity.test.ts` fails on drift between the two layouts; `test/agent-hooks.test.ts` runs the gates with Claude and Codex payloads.
