import { awscdk, Component, JsonPatch } from 'projen';
import { GithubCredentials, PullRequestLintTrigger } from 'projen/lib/github';
import { JobPermission, JobStep } from 'projen/lib/github/workflows-model';
import { NodePackageManager, TrailingComma, Transform } from 'projen/lib/javascript';
const project = new awscdk.AwsCdkConstructLibrary({
  author: 'go-to-k',
  authorAddress: '24818752+go-to-k@users.noreply.github.com',
  // majorVersion: 1,
  cdkVersion: '2.178.1',
  defaultReleaseBranch: 'main',
  projenCredentials: GithubCredentials.fromApp(),
  jsiiVersion: '~5.9.0',
  name: 'ecr-scan-verifier',
  projenrcTs: true,
  repositoryUrl: 'https://github.com/go-to-k/ecr-scan-verifier',
  description: 'Verify ECR image scan findings during CDK deployment',
  prettier: true,
  prettierOptions: {
    settings: {
      singleQuote: true,
      jsxSingleQuote: true,
      trailingComma: TrailingComma.ALL,
      semi: true,
      printWidth: 100,
    },
  },
  eslintOptions: {
    dirs: ['src'],
    prettier: true,
    ignorePatterns: [
      'example/**/*',
      'lambda/**/*',
      'test/assets/**/*',
      'test/*.snapshot/**/*',
      '*.d.ts',
    ],
  },
  jestOptions: {
    configFilePath: 'jest.config.json',
    jestConfig: {
      testEnvironment: 'node',
      roots: ['<rootDir>/test', '<rootDir>/assets/lambda/test'],
      testMatch: ['**/*.test.ts'],
      transform: {
        '^.+\\.tsx?$': new Transform('ts-jest'),
      },
      snapshotSerializers: ['<rootDir>/test/snapshot-plugin.ts'],
    },
  },
  license: 'Apache-2.0',
  keywords: [
    'aws',
    'cdk',
    'aws-cdk',
    'ecr',
    'container',
    'security',
    'vulnerability',
    'scan',
    'image-scanning',
  ],
  gitignore: [
    '*.js',
    '*.d.ts',
    'cdk.out/',
    '.DS_Store',
    'test/cdk-integ.*.snapshot/**/*',
    '!test/integ/**/integ.*.snapshot/**/*',
    'cosign.key',
    'cosign.pub',
  ],
  githubOptions: {
    pullRequestLintOptions: {
      // pull_request_target is restricted on public repos by default; the lint needs no write token
      trigger: PullRequestLintTrigger.PULL_REQUEST,
      semanticTitleOptions: {
        types: ['feat', 'fix', 'chore', 'docs', 'test', 'refactor', 'ci'],
      },
    },
  },
  tsconfigDev: {
    // tests (incl. assets/lambda, whose package.json is "type": "module") run as CommonJS under
    // ts-jest / ts-node, as with the former tsconfig.dev.json; jsii keeps node16 for src
    compilerOptions: { module: 'CommonJS' },
    exclude: ['test/integ/**/integ.*.snapshot', 'test/cdk-integ.*.snapshot'],
  },
  devDeps: [
    '@aws-cdk/integ-runner@2.178.1-alpha.0',
    '@aws-cdk/integ-tests-alpha@2.178.1-alpha.0',
    'aws-sdk-client-mock',
    'cdk-ecr-deployment@^4.1.1',
  ],
  packageManager: NodePackageManager.PNPM,
  // projen writes this into package.json `packageManager`, which must be an exact semver
  pnpmVersion: '11.29.0',
  pnpmOptions: {
    // projen owns pnpm-workspace.yaml (pnpm >= 11 no longer reads the package.json "pnpm" field)
    workspaceYamlOptions: {
      allowBuilds: { 'unrs-resolver': true },
    },
  },
  workflowNodeVersion: '24',
  npmTrustedPublishing: true,
  releaseEnvironment: 'npm-publish',
  jsiiReleaseVersion: '0.3.16',
});
project.setScript('cdk', 'cdk');
// Integ tests run from TypeScript (ts-node) via `--language typescript`, so nothing emits
// integ.*.js and the committed snapshots are integ.*.ts.snapshot.
const integLambda = project.addTask('integ:lambda', {
  description: 'Build the Lambda bundle used by the integ tests',
  cwd: 'assets/lambda',
  exec: 'pnpm install --frozen-lockfile && pnpm build',
});
const addIntegTasks = (name: string, directory?: string) => {
  const runner = `integ-runner --language typescript${directory ? ` --directory ${directory}` : ''}`;
  const task = project.addTask(name, {
    description: `Run integ snapshot tests${directory ? ` in ${directory}` : ''}`,
  });
  task.spawn(integLambda);
  task.exec(runner, { receiveArgs: true });
  const update = project.addTask(`${name}:update`, {
    description: `Run integ tests${directory ? ` in ${directory}` : ''} and deploy on snapshot failure`,
  });
  update.spawn(integLambda);
  update.exec(`${runner} --update-on-failed`, { receiveArgs: true });
  return task;
};
const integ = addIntegTasks('integ');
addIntegTasks('integ:basic', 'test/integ/basic');
addIntegTasks('integ:enhanced', 'test/integ/enhanced');
addIntegTasks('integ:signature', 'test/integ/signature');
project.projectBuild.compileTask.prependExec('pnpm install --frozen-lockfile && pnpm build', {
  cwd: 'assets/lambda',
});
// The Lambda bundle is built with esbuild and its tests run through ts-jest,
// neither of which type-checks, so a wrong SDK field name would only show up
// at runtime. Type-check the Lambda sources and tests as part of compile.
project.projectBuild.compileTask.exec('tsc --noEmit --skipLibCheck -p assets/lambda/tsconfig.json');
project.projectBuild.testTask.spawn(integ);

// CI counterpart of the local verify-integ-docs skill + integ-docs-gate hook.
// The hook only fires for Bash invocations inside Claude Code / Codex, so anyone running
// `gh pr create` from a regular shell bypasses it. This workflow closes that gap.
// Pure shell — no node/setup needed, runs in seconds.
const verifyIntegDocs = project.github!.addWorkflow('verify-integ-docs');
verifyIntegDocs.on({ pullRequest: {}, workflowDispatch: {} });
verifyIntegDocs.addJob('verify', {
  runsOn: ['ubuntu-latest'],
  permissions: { contents: JobPermission.READ },
  steps: [
    { name: 'Checkout', uses: 'actions/checkout@v5' },
    { name: 'Run verify-integ-docs', run: './scripts/verify-integ-docs.sh' },
  ],
});

// Coding-agent tooling (AGENTS.md, .agents/skills, .claude, .codex) is repo-only.
for (const p of ['/AGENTS.md', '/.agents/', '/.claude/', '/.codex/']) {
  project.addPackageIgnore(p);
}

// actions/checkout defaults to persist-credentials: true, which leaves the job token in
// .git/config for every later step (dependency install scripts included). Turn it off for
// every checkout that is not handed an explicit token. The only ones that are (self-mutation)
// push with the persisted credentials, so they get an explicit `persist-credentials: true`:
// zizmor's artipacked audit accepts the default only when it is spelled out.
// projen has no option for this, so rewrite the jobs after every component (including the
// release workflow, rendered in preSynthesize) added them.
// The build job's steps are a lazy function rendered at synth, so wrap it rather than map it.
class CheckoutWithExplicitPersistedCredentials extends Component {
  public preSynthesize(): void {
    for (const workflow of project.github?.workflows ?? []) {
      for (const [id, job] of Object.entries(workflow.jobs)) {
        if (!('steps' in job)) continue;
        const steps: unknown = job.steps;
        if (typeof steps === 'function') {
          const lazy = () => withExplicitPersistedCredentials((steps as () => JobStep[])());
          workflow.updateJob(id, { ...job, steps: lazy as unknown as JobStep[] });
        } else if (Array.isArray(steps) && steps.some(isCheckout)) {
          workflow.updateJob(id, { ...job, steps: withExplicitPersistedCredentials(steps) });
        }
      }
    }
  }
}
function isCheckout(step: JobStep): boolean {
  return !!step.uses?.startsWith('actions/checkout@');
}
function withExplicitPersistedCredentials(steps: JobStep[]): JobStep[] {
  return steps.map((s) =>
    isCheckout(s)
      ? { ...s, with: { ...s.with, 'persist-credentials': s.with?.token !== undefined } }
      : s,
  );
}
new CheckoutWithExplicitPersistedCredentials(project);

// Workflow-hardening lint. zizmor (https://docs.zizmor.sh) runs offline over the repository's
// GitHub Actions files, and this job fails ONLY on the two audits it enforces:
//   - artipacked: an actions/checkout that leaves the job token configured for later steps
//     (set `persist-credentials: false` unless the job pushes).
//   - excessive-permissions: a missing or over-broad `permissions:` block (put
//     `permissions: {}` at the top and grant each job what it needs).
// Other audits are not enforced: zizmor has no allowlist option, and a disable list would turn
// every audit a new release adds into a red build. The version is pinned so the enforced
// audits change only by a reviewed bump.
// Suppress a deliberate exception inline: `# zizmor: ignore[artipacked]`.
// projen's workflow API has no top-level `permissions`. A JSON patch adds it (an override of
// `{}` is dropped as empty), then moves `jobs` back to the end so the file reads top-down.
const zizmor = project.github!.addWorkflow('zizmor');
// The enforced audits read only these files (everything zizmor collects with
// `--collect=all`, which ignores `.gitignore`, plus its own config), so a change elsewhere
// cannot alter the verdict. Not a required check: a required
// check with `paths` would wait forever on a PR outside them. `paths` sees only the first 300
// changed files, so a larger PR can skip this run; accepted for an advisory check.
const zizmorPaths = [
  '.github/workflows/**',
  '**/action.yml',
  '**/action.yaml',
  'zizmor.yml',
  'zizmor.yaml',
  '.github/zizmor.yml',
  '.github/zizmor.yaml',
  '.github/dependabot.yml',
  '.github/dependabot.yaml',
  '**/.pre-commit-config.yaml',
  '**/.pre-commit-hooks.yaml',
];
zizmor.on({
  pullRequest: { paths: zizmorPaths },
  push: { branches: ['main'], paths: zizmorPaths },
});
zizmor.file?.patch(JsonPatch.add('/permissions', {}), JsonPatch.move('/jobs', '/jobs'));
zizmor.addJob('zizmor', {
  runsOn: ['ubuntu-latest'],
  timeoutMinutes: 10,
  permissions: { contents: JobPermission.READ },
  steps: [
    {
      name: 'Checkout',
      uses: 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
      with: { 'persist-credentials': false },
    },
    {
      name: 'artipacked and excessive-permissions',
      env: { ZIZMOR_VERSION: '1.33.1' },
      run: `set -uo pipefail
# Exit 0 = no findings, 10-14 = findings by highest severity; any
# other code means zizmor itself failed, which must not pass.
# GitHub runs steps with \`bash -e\`, so capture the exit code explicitly.
# --strict-collection: an unparsable workflow fails instead of being
# skipped with a warning.
rc=0
pipx run "zizmor==\${ZIZMOR_VERSION}" --offline --strict-collection --collect=all --format json . > "$RUNNER_TEMP/zizmor.json" || rc=$?
case "$rc" in
  0 | 1[0-4]) ;;
  *) echo "::error::zizmor failed to run (exit $rc)"; exit "$rc" ;;
esac
# Empty or malformed output must fail, not read as "no findings".
# -s: exactly one JSON document, so a second one cannot decide the verdict.
if ! jq -es 'length == 1 and (.[0] | type == "array" and all(.[]; (.ident | type) == "string"))' "$RUNNER_TEMP/zizmor.json" > /dev/null; then
  echo "::error::zizmor output is not a findings array"
  exit 1
fi
# Annotate the Primary location: locations[0] can be a Related one.
jq -r '
  .[]
  | select(.ident == "artipacked" or .ident == "excessive-permissions")
  | (first(.locations[] | select(.symbolic.kind == "Primary")) // error("finding without a primary location")) as $l
  | "::error file=\\($l.symbolic.key.Local.verbatim_path | ltrimstr("./")),line=\\($l.concrete.location.start_point.row + 1)::\\(.ident): \\($l.symbolic.annotation)"
' "$RUNNER_TEMP/zizmor.json" | tee "$RUNNER_TEMP/zizmor-errors.txt"
if [ -s "$RUNNER_TEMP/zizmor-errors.txt" ]; then
  exit 1
fi
echo "zizmor: no artipacked or excessive-permissions findings"
`,
    },
  ],
});

project.synth();
