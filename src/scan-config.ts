import { Duration } from 'aws-cdk-lib';
import { SbomOutput } from './sbom-output';

/**
 * Options for basic ECR image scanning.
 */
export interface BasicScanConfigOptions {
  /**
   * Whether to start an image scan via StartImageScan API.
   *
   * If false, the construct will poll for existing scan results
   * (useful when scan-on-push is configured).
   *
   * **Note**: If `startScan` is false and no scan has been performed,
   * the deployment will fail. When the scanning configuration shows that
   * no scan will ever run (scan-on-push is disabled), it fails immediately;
   * otherwise it fails after polling times out.
   *
   * **Note**: If scan-on-push is configured and `startScan` is true,
   * the `StartImageScan` API may return a `LimitExceededException`
   * because a scan has already been performed. The construct handles
   * this gracefully by falling back to polling for the existing results.
   *
   * **Note**: If Enhanced scanning (Amazon Inspector) is enabled on your account,
   * the `StartImageScan` API is disabled. In that case, you must use
   * `ScanConfig.enhanced()` instead. Using `ScanConfig.basic()` with an
   * Enhanced scanning account will result in a deployment error.
   *
   * @default true
   */
  readonly startScan?: boolean;
}

/**
 * Options for enhanced ECR image scanning (Amazon Inspector).
 */
export interface EnhancedScanConfigOptions {
  /**
   * SBOM (Software Bill of Materials) output configuration.
   *
   * SBOM export uses Amazon Inspector's CreateSbomExport API to generate SBOM
   * and uploads it to S3.
   *
   * @default - no SBOM output
   */
  readonly sbomOutput?: SbomOutput;

  /**
   * How long to wait, once the scan is seen finished, before treating an image as
   * having no findings.
   *
   * Amazon Inspector reports the scan as finished before it has published all
   * findings, so the construct waits until the findings list matches Amazon
   * Inspector's finding aggregation before evaluating it. For an image without
   * active findings, Amazon Inspector returns no aggregation at all, which cannot
   * be told apart from an aggregation that is not ready yet. In that case the
   * image is treated as having no findings once this period has passed since the
   * Scanner Lambda first saw the scan finished and the findings list is still
   * empty. Every deployment of an image without active findings therefore waits
   * this long, including redeployments of images scanned long ago.
   *
   * AWS does not document an upper bound for this delay. Increase this value if
   * Amazon Inspector publishes findings slowly in your environment. It must be
   * shorter than `pollingTimeout`.
   *
   * Must be between 0 and 840 seconds (14 minutes).
   *
   * @default Duration.minutes(2)
   */
  readonly findingsGracePeriod?: Duration;
}

/**
 * Options for signature-only verification (no scanning).
 */
export interface SignatureOnlyConfigOptions {
  // Reserved for future options.
}

/**
 * Output of ScanConfig.bind().
 */
export interface ScanConfigBindOutput {
  /**
   * The scan type ('BASIC', 'ENHANCED', or 'SIGNATURE_ONLY').
   */
  readonly scanType: string;

  /**
   * Whether to start an image scan via StartImageScan API.
   */
  readonly startScan: boolean;

  /**
   * SBOM output configuration (Enhanced scanning only).
   */
  readonly sbomOutput?: SbomOutput;

  /**
   * How long to wait before treating an image as having no findings
   * (Enhanced scanning only).
   */
  readonly findingsGracePeriod?: Duration;
}

/**
 * Configuration for ECR image scan type.
 *
 * Use `ScanConfig.basic()` for ECR native basic scanning,
 * `ScanConfig.enhanced()` for Amazon Inspector enhanced scanning,
 * or `ScanConfig.signatureOnly()` for signature verification without scanning.
 */
export abstract class ScanConfig {
  /**
   * Basic scanning using Amazon ECR native scanning.
   *
   * Basic scanning scans for known CVEs in the OS packages of your container image.
   */
  public static basic(options?: BasicScanConfigOptions): ScanConfig {
    return new BasicScanConfig(options);
  }

  /**
   * Enhanced scanning using Amazon Inspector.
   *
   * Enhanced scanning provides more detailed findings including
   * programming language package vulnerabilities.
   * Ensure Amazon Inspector is enabled for your registry.
   *
   * If Enhanced scanning is not enabled on the account, or the repository
   * is not covered by any Enhanced scanning filter, the deployment fails
   * immediately without waiting for the polling timeout.
   */
  public static enhanced(options?: EnhancedScanConfigOptions): ScanConfig {
    return new EnhancedScanConfig(options);
  }

  /**
   * Signature verification only (no vulnerability scanning).
   *
   * Verifies the image signature without performing vulnerability scanning.
   * This mode skips ECR/Inspector scanning entirely and only validates the image signature.
   *
   * **Requirements**:
   * - `signatureVerification` must be specified in EcrScanVerifierProps
   */
  public static signatureOnly(options?: SignatureOnlyConfigOptions): ScanConfig {
    return new SignatureOnlyScanConfig(options);
  }

  /**
   * Returns the scan configuration.
   */
  public abstract bind(): ScanConfigBindOutput;
}

class BasicScanConfig extends ScanConfig {
  private readonly startScan: boolean;

  constructor(options?: BasicScanConfigOptions) {
    super();
    this.startScan = options?.startScan ?? true;
  }

  public bind(): ScanConfigBindOutput {
    return {
      scanType: 'BASIC',
      startScan: this.startScan,
    };
  }
}

class EnhancedScanConfig extends ScanConfig {
  private readonly sbomOutput?: SbomOutput;
  private readonly findingsGracePeriod?: Duration;

  constructor(options?: EnhancedScanConfigOptions) {
    super();
    this.sbomOutput = options?.sbomOutput;
    this.findingsGracePeriod = options?.findingsGracePeriod;
  }

  public bind(): ScanConfigBindOutput {
    return {
      scanType: 'ENHANCED',
      startScan: false,
      sbomOutput: this.sbomOutput,
      findingsGracePeriod: this.findingsGracePeriod,
    };
  }
}

class SignatureOnlyScanConfig extends ScanConfig {
  constructor(_options?: SignatureOnlyConfigOptions) {
    super();
  }

  public bind(): ScanConfigBindOutput {
    return {
      scanType: 'SIGNATURE_ONLY',
      startScan: false,
    };
  }
}
