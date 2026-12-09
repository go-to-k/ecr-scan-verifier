import { join } from 'path';
import {
  Annotations,
  Aspects,
  CustomResource,
  Duration,
  IgnoreMode,
  Stack,
  Token,
} from 'aws-cdk-lib';
import { IRepository } from 'aws-cdk-lib/aws-ecr';
import { Platform } from 'aws-cdk-lib/aws-ecr-assets';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import {
  Architecture,
  AssetCode,
  Handler,
  Runtime,
  SingletonFunction,
} from 'aws-cdk-lib/aws-lambda';
import { ILogGroup } from 'aws-cdk-lib/aws-logs';
import { ITopic } from 'aws-cdk-lib/aws-sns';
import { Provider } from 'aws-cdk-lib/custom-resources';
import { Construct, IConstruct } from 'constructs';
import { ScannerCustomResourceProps } from './custom-resource-props';
import { ScanConfig } from './scan-config';
import { ScanLogsOutput } from './scan-logs-output';
import { SignatureVerification } from './signature-verification';
import { Severity } from './types';

/**
 * Properties for EcrScanVerifier Construct.
 */
export interface EcrScanVerifierProps {
  /**
   * ECR Repository to scan.
   */
  readonly repository: IRepository;

  /**
   * Image tag or digest to scan.
   *
   * You can specify a tag (e.g., 'v1.0', 'latest') or a digest (e.g., 'sha256:abc123...').
   * If the value starts with 'sha256:', it is treated as a digest.
   *
   * @default 'latest'
   */
  readonly imageTag?: string;

  /**
   * Scan configuration — choose based on your ECR repository/account settings:
   *
   * - `ScanConfig.basic()` (default: `startScan: true`) — starts a scan via the ECR API.
   *   No additional ECR configuration required.
   * - `ScanConfig.basic({ startScan: false })` — polls for existing results.
   *   Requires Basic scan-on-push to be enabled on the repository.
   * - `ScanConfig.enhanced()` — uses Amazon Inspector enhanced scanning.
   *   Requires Enhanced scanning to be enabled on the account.
   *
   * If the required scanning configuration is not in place and no prior scan results exist,
   * the deployment will fail — immediately when the scanning configuration shows the scan
   * will never run, without waiting for the polling timeout.
   */
  readonly scanConfig: ScanConfig;

  /**
   * Severity threshold for vulnerability detection.
   *
   * If vulnerabilities at or above any of the specified severity levels are found,
   * the scan will be considered as having found vulnerabilities.
   *
   * @default [Severity.CRITICAL]
   */
  readonly severity?: Severity[];

  /**
   * Whether to fail the CloudFormation deployment if vulnerabilities are detected
   * above the severity threshold.
   *
   * @default true
   */
  readonly failOnVulnerability?: boolean;

  /**
   * Finding IDs to ignore during vulnerability evaluation.
   *
   * For basic scanning: CVE IDs (e.g., 'CVE-2023-37920')
   * For enhanced scanning: finding ARNs or CVE IDs
   *
   * @default - no findings ignored
   */
  readonly ignoreFindings?: string[];

  /**
   * Configuration for scan logs output.
   *
   * @default - scan logs output to default log group created by Scanner Lambda.
   */
  readonly scanLogsOutput?: ScanLogsOutput;

  /**
   * Signature verification configuration for the container image.
   *
   * Verifies the image signature before scanning using Notation (AWS Signer) or Cosign (Sigstore).
   *
   * @default - no signature verification
   */
  readonly signatureVerification?: SignatureVerification;

  /**
   * The Scanner Lambda function's default log group.
   *
   * If you use EcrScanVerifier construct multiple times in the same stack,
   * you must specify the same log group for each construct.
   *
   * @default - Scanner Lambda creates the default log group.
   */
  readonly defaultLogGroup?: ILogGroup;

  /**
   * Suppress errors during rollback scanner Lambda execution.
   *
   * @default true
   */
  readonly suppressErrorOnRollback?: boolean;

  /**
   * SNS topic for vulnerability notification.
   *
   * Supports AWS Chatbot message format.
   *
   * @default - no notification
   */
  readonly vulnsNotificationTopic?: ITopic;

  /**
   * Constructs to block if vulnerabilities are detected.
   *
   * @default - no constructs to block
   */
  readonly blockConstructs?: IConstruct[];

  /**
   * The system architecture for the Scanner Lambda function.
   *
   * Only `Architecture.ARM_64` and `Architecture.X86_64` are supported.
   * The Docker image asset is built for the matching platform.
   *
   * @default Architecture.ARM_64
   */
  readonly architecture?: Architecture;

  /**
   * Timeout for polling the ECR image scan results.
   *
   * Lower this value to fail fast on stuck scans, or keep the default when using
   * Enhanced scanning (Amazon Inspector), whose initial scan after pushing a new
   * image can take several minutes.
   *
   * Must be between 1 and 840 seconds (14 minutes). The upper bound is not 15
   * minutes because the Scanner Lambda runs on the AWS Lambda 900 second (15
   * minute) hard maximum, and the remaining 60 seconds are reserved as buffer
   * for SBOM export, signature verification, log output, and SNS notifications
   * — work that happens in the same invocation after polling. Setting this to
   * the Lambda hard maximum would let the function be killed by Lambda before
   * emitting the friendly `ECR image scan timed out` error.
   *
   * @default Duration.minutes(14)
   */
  readonly pollingTimeout?: Duration;

  /**
   * The amount of memory, in MB, for the Scanner Lambda function.
   *
   * Increase this value when Enhanced scanning (Amazon Inspector) reports a
   * large number of findings; loading them all can exceed the Lambda memory
   * and crash the function with `Runtime.OutOfMemory`.
   *
   * Must be between 128 and 10240 MB (the AWS Lambda limits).
   *
   * The Scanner Lambda is a singleton shared by all EcrScanVerifier constructs
   * in the same stack, so the memory size of the first construct is used.
   *
   * @default 512
   */
  readonly memorySize?: number;
}

const POLLING_TIMEOUT_MAX_SECONDS = 840;
const POLLING_TIMEOUT_DEFAULT_SECONDS = 840;
const FINDINGS_GRACE_PERIOD_MAX_SECONDS = 840;
// Keep in sync with DEFAULT_FINDINGS_GRACE_PERIOD_SECONDS in assets/lambda/lib/ecr-scan.ts
const FINDINGS_GRACE_PERIOD_DEFAULT_SECONDS = 120;
const MEMORY_SIZE_MIN_MB = 128;
const MEMORY_SIZE_MAX_MB = 10240;
const MEMORY_SIZE_DEFAULT_MB = 512;

/**
 * A Construct that verifies container image scan findings with ECR image scanning.
 * It uses a Lambda function as a Custom Resource provider to call ECR scan APIs
 * and evaluate scan findings.
 */
export class EcrScanVerifier extends Construct {
  private readonly defaultLogGroup?: ILogGroup;

  constructor(scope: Construct, id: string, props: EcrScanVerifierProps) {
    super(scope, id);

    this.defaultLogGroup = props.defaultLogGroup;
    const lambdaPurpose = 'Custom::EcrScanVerifierCustomResourceLambda';

    const architecture = props.architecture ?? Architecture.ARM_64;
    const { platform, targetArch, lambdaArch } = resolveArchitecture(architecture);

    const memorySize = props.memorySize ?? MEMORY_SIZE_DEFAULT_MB;
    if (
      !Token.isUnresolved(memorySize) &&
      (memorySize < MEMORY_SIZE_MIN_MB || memorySize > MEMORY_SIZE_MAX_MB)
    ) {
      throw new Error(
        `memorySize must be between ${MEMORY_SIZE_MIN_MB} and ${MEMORY_SIZE_MAX_MB} MB, got ${memorySize}.`,
      );
    }

    const customResourceLambda = new SingletonFunction(this, 'CustomResourceLambda', {
      uuid: 'c56cee6b-6775-541b-d179-c1535d88a0c8',
      lambdaPurpose,
      runtime: Runtime.FROM_IMAGE,
      handler: Handler.FROM_IMAGE,
      code: AssetCode.fromAssetImage(join(__dirname, '../assets/lambda'), {
        platform,
        ignoreMode: IgnoreMode.DOCKER,
        // pnpm settings file for standalone installs — irrelevant to the image
        // contents, so keep it out of the asset fingerprint to avoid needless
        // image rebuilds.
        exclude: ['pnpm-workspace.yaml'],
        buildArgs: {
          TARGETARCH: targetArch,
          LAMBDA_ARCH: lambdaArch,
        },
      }),
      architecture,
      timeout: Duration.seconds(900),
      memorySize,
      retryAttempts: 0,
      logGroup: this.defaultLogGroup,
    });

    const imageTag = props.imageTag ?? 'latest';

    const pollingTimeoutSeconds = (
      props.pollingTimeout ?? Duration.seconds(POLLING_TIMEOUT_DEFAULT_SECONDS)
    ).toSeconds();
    if (pollingTimeoutSeconds < 1 || pollingTimeoutSeconds > POLLING_TIMEOUT_MAX_SECONDS) {
      throw new Error(
        `pollingTimeout must be between 1 and ${POLLING_TIMEOUT_MAX_SECONDS} seconds, got ${pollingTimeoutSeconds}.`,
      );
    }

    const scanConfigOutput = props.scanConfig.bind();

    const findingsGracePeriodSeconds = scanConfigOutput.findingsGracePeriod?.toSeconds();
    if (
      findingsGracePeriodSeconds !== undefined &&
      !Token.isUnresolved(findingsGracePeriodSeconds) &&
      (findingsGracePeriodSeconds < 0 ||
        findingsGracePeriodSeconds > FINDINGS_GRACE_PERIOD_MAX_SECONDS)
    ) {
      throw new Error(
        `findingsGracePeriod must be between 0 and ${FINDINGS_GRACE_PERIOD_MAX_SECONDS} seconds, got ${findingsGracePeriodSeconds}.`,
      );
    }
    const effectiveGracePeriodSeconds =
      findingsGracePeriodSeconds ?? FINDINGS_GRACE_PERIOD_DEFAULT_SECONDS;
    if (
      scanConfigOutput.scanType === 'ENHANCED' &&
      !Token.isUnresolved(effectiveGracePeriodSeconds) &&
      effectiveGracePeriodSeconds >= pollingTimeoutSeconds
    ) {
      throw new Error(
        `findingsGracePeriod (${effectiveGracePeriodSeconds} seconds) must be shorter than pollingTimeout ` +
          `(${pollingTimeoutSeconds} seconds); otherwise images without findings always time out. ` +
          'Increase pollingTimeout or decrease findingsGracePeriod.',
      );
    }

    // Validate: signatureOnly requires signatureVerification
    if (scanConfigOutput.scanType === 'SIGNATURE_ONLY' && !props.signatureVerification) {
      throw new Error('ScanConfig.signatureOnly() requires signatureVerification to be specified.');
    }

    const outputOptions = props.scanLogsOutput?.bind(customResourceLambda);

    // SBOM output (from scanConfigOutput)
    const sbomConfig = scanConfigOutput.sbomOutput?.bind(customResourceLambda);

    // Signature verification
    const signatureVerificationConfig = props.signatureVerification?.bind(customResourceLambda);

    // ECR permissions
    // DescribeImages is always required (for digest resolution)
    // DescribeImageScanFindings is only required for scanning modes
    const ecrActions = ['ecr:DescribeImages'];
    if (scanConfigOutput.scanType !== 'SIGNATURE_ONLY') {
      ecrActions.push('ecr:DescribeImageScanFindings');
    }
    customResourceLambda.addToRolePolicy(
      new PolicyStatement({
        actions: ecrActions,
        resources: [props.repository.repositoryArn],
      }),
    );

    if (scanConfigOutput.scanType === 'ENHANCED') {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: [
            'inspector2:ListCoverage',
            'inspector2:ListFindings',
            'inspector2:ListFindingAggregations',
          ],
          resources: ['*'],
        }),
      );
    }

    // ScanConfig.basic({ startScan: false }) may read Amazon Inspector findings
    // on an Enhanced scanning registry, so it must wait for them to settle too.
    if (scanConfigOutput.scanType === 'BASIC' && !scanConfigOutput.startScan) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['inspector2:ListFindingAggregations'],
          resources: ['*'],
        }),
      );
    }

    // Scanning-configuration APIs let the handler fail fast when no scan will
    // ever start (repository not covered by scan filters / scan-on-push
    // disabled). Only needed when the handler waits for a scan it does not
    // start itself.
    if (scanConfigOutput.scanType !== 'SIGNATURE_ONLY' && !scanConfigOutput.startScan) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['ecr:BatchGetRepositoryScanningConfiguration'],
          resources: [props.repository.repositoryArn],
        }),
      );
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['ecr:GetRegistryScanningConfiguration'],
          resources: ['*'],
        }),
      );
    }

    if (scanConfigOutput.startScan) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['ecr:StartImageScan'],
          resources: [props.repository.repositoryArn],
        }),
      );
    }

    // Signature verification permissions
    if (signatureVerificationConfig) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['ecr:GetAuthorizationToken'],
          resources: ['*'],
        }),
      );
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['ecr:BatchGetImage', 'ecr:GetDownloadUrlForLayer'],
          resources: [props.repository.repositoryArn],
        }),
      );

      if (signatureVerificationConfig.type === 'NOTATION') {
        customResourceLambda.addToRolePolicy(
          new PolicyStatement({
            actions: ['signer:GetRevocationStatus'],
            resources: ['*'],
          }),
        );
      }
      // Cosign KMS permissions are granted by key.grant() in bind()
    }

    // SBOM export permissions (Inspector CreateSbomExport)
    if (sbomConfig) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['inspector2:CreateSbomExport', 'inspector2:GetSbomExport'],
          resources: ['*'],
        }),
      );
    }

    if (props.vulnsNotificationTopic) {
      props.vulnsNotificationTopic.grantPublish(customResourceLambda);
    }

    const suppressErrorOnRollback = props.suppressErrorOnRollback ?? true;
    if (suppressErrorOnRollback) {
      customResourceLambda.addToRolePolicy(
        new PolicyStatement({
          actions: ['cloudformation:DescribeStacks'],
          resources: [Stack.of(this).stackId],
        }),
      );
    }

    // Check for defaultLogGroup consistency across multiple instances in the same stack
    Aspects.of(Stack.of(this)).add({
      visit: (node) => {
        if (
          node instanceof EcrScanVerifier &&
          node._defaultLogGroup?.node.path !== this.defaultLogGroup?.node.path
        ) {
          Annotations.of(this).addWarningV2(
            '@ecr-scan-verifier:duplicateLambdaDefaultLogGroup',
            "You have to set the same log group for 'defaultLogGroup' for each EcrScanVerifier construct in the same stack.",
          );
        }
      },
    });

    const verifierProvider = new Provider(this, 'Provider', {
      onEventHandler: customResourceLambda,
    });

    const verifierProperties: ScannerCustomResourceProps = {
      addr: this.node.addr,
      repositoryName: props.repository.repositoryName,
      imageTag,
      scanType: scanConfigOutput.scanType,
      startScan: String(scanConfigOutput.startScan),
      severity: props.severity ?? [Severity.CRITICAL],
      failOnVulnerability: String(props.failOnVulnerability ?? true),
      ignoreFindings: props.ignoreFindings ?? [],
      output: outputOptions,
      sbom: sbomConfig,
      signatureVerification: signatureVerificationConfig
        ? {
            type: signatureVerificationConfig.type,
            trustedIdentities: signatureVerificationConfig.trustedIdentities,
            publicKey: signatureVerificationConfig.publicKey,
            kmsKeyArn: signatureVerificationConfig.kmsKeyArn,
            failOnUnsigned: String(signatureVerificationConfig.failOnUnsigned),
          }
        : undefined,
      suppressErrorOnRollback: String(suppressErrorOnRollback),
      vulnsTopicArn: props.vulnsNotificationTopic?.topicArn,
      defaultLogGroupName:
        this.defaultLogGroup?.logGroupName ?? `/aws/lambda/${customResourceLambda.functionName}`,
      pollingTimeoutSeconds: String(pollingTimeoutSeconds),
      findingsGracePeriodSeconds:
        findingsGracePeriodSeconds !== undefined ? String(findingsGracePeriodSeconds) : undefined,
    };

    new CustomResource(this, 'Resource', {
      resourceType: 'Custom::EcrScanVerifier',
      properties: verifierProperties,
      serviceToken: verifierProvider.serviceToken,
    });

    props.blockConstructs?.forEach((construct) => {
      construct.node.addDependency(this);
    });
  }

  /** @internal */
  get _defaultLogGroup(): ILogGroup | undefined {
    return this.defaultLogGroup;
  }
}

/**
 * Resolve a Lambda `Architecture` to the Docker `Platform` and the build args
 * (`TARGETARCH`, `LAMBDA_ARCH`) that the asset Dockerfile expects.
 */
function resolveArchitecture(architecture: Architecture): {
  platform: Platform;
  targetArch: string;
  lambdaArch: string;
} {
  // Compare by `name` rather than reference so equivalent `Architecture.custom()`
  // values are handled correctly.
  if (architecture.name === Architecture.ARM_64.name) {
    return { platform: Platform.LINUX_ARM64, targetArch: 'arm64', lambdaArch: 'arm64' };
  }
  if (architecture.name === Architecture.X86_64.name) {
    return { platform: Platform.LINUX_AMD64, targetArch: 'amd64', lambdaArch: 'x86_64' };
  }
  throw new Error(
    `Unsupported architecture '${architecture.name}'. Only Architecture.ARM_64 and Architecture.X86_64 are supported.`,
  );
}
