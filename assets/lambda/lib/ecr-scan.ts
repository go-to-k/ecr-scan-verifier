import {
  ECRClient,
  StartImageScanCommand,
  DescribeImageScanFindingsCommand,
  DescribeImageScanFindingsCommandOutput,
  GetRegistryScanningConfigurationCommand,
  BatchGetRepositoryScanningConfigurationCommand,
  ImageIdentifier,
  ImageScanFinding,
  EnhancedImageScanFinding,
  RepositoryScanningConfiguration,
  ScanFrequency,
  ScanType,
} from '@aws-sdk/client-ecr';
import {
  Inspector2Client,
  ListFindingAggregationsCommand,
  SeverityCounts,
} from '@aws-sdk/client-inspector2';
import { Logger } from './logger';

const ecrClient = new ECRClient();
const inspectorClient = new Inspector2Client();

export const DEFAULT_FINDINGS_GRACE_PERIOD_SECONDS = 120;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export interface ScanFindings {
  scanType: string;
  status: string;
  basicFindings: ImageScanFinding[];
  enhancedFindings: EnhancedImageScanFinding[];
  severityCounts: Record<string, number>;
  rawResponse: DescribeImageScanFindingsCommandOutput;
}

const buildImageIdentifier = (imageTag: string): ImageIdentifier => {
  if (imageTag.startsWith('sha256:')) {
    return { imageDigest: imageTag };
  }
  return { imageTag };
};

export const startAndWaitForScan = async (
  repositoryName: string,
  imageTag: string,
  scanType: string,
  pollingIntervalSeconds: number,
  pollingMaxRetries: number,
  logger: Logger,
): Promise<ScanFindings> => {
  const imageIdentifier = buildImageIdentifier(imageTag);

  logger.log(`Starting image scan for ${repositoryName}...`);
  try {
    await ecrClient.send(
      new StartImageScanCommand({
        repositoryName,
        imageId: imageIdentifier,
      }),
    );
    logger.log('Image scan started successfully.');
  } catch (error: any) {
    if (
      error.name === 'LimitExceededException' ||
      (error.message && error.message.includes('scan frequency limit'))
    ) {
      logger.log('Scan already in progress or recently completed, polling for results...');
    } else if (
      error.name === 'ValidationException' &&
      error.message && error.message.includes('This feature is disabled')
    ) {
      throw new Error(
        `StartImageScan is disabled because Enhanced scanning (Amazon Inspector) is enabled on this account. ` +
          `Use ScanConfig.enhanced() instead of ScanConfig.basic().`,
      );
    } else {
      throw error;
    }
  }

  return waitForScanResults(
    repositoryName,
    imageTag,
    scanType,
    pollingIntervalSeconds,
    pollingMaxRetries,
    logger,
  );
};

export const waitForScanResults = async (
  repositoryName: string,
  imageTag: string,
  scanType: string,
  pollingIntervalSeconds: number,
  pollingMaxRetries: number,
  logger: Logger,
  checkScanCoverage: boolean = false,
  findingsGracePeriodSeconds: number = DEFAULT_FINDINGS_GRACE_PERIOD_SECONDS,
): Promise<ScanFindings> => {
  const imageIdentifier = buildImageIdentifier(imageTag);
  let scanCoverageChecked = false;
  let scanFinishedFirstSeenAt: number | undefined;
  let enhancedRegistry: boolean | undefined;

  for (let attempt = 0; attempt < pollingMaxRetries; attempt++) {
    logger.log(`Polling scan results (attempt ${attempt + 1}/${pollingMaxRetries})...`);

    try {
      const result = await getAllFindings(repositoryName, imageIdentifier);
      const status = result.rawResponse.imageScanStatus?.status;

      if (status === 'COMPLETE' || status === 'ACTIVE') {
        enhancedRegistry ??=
          scanType === 'ENHANCED' || (checkScanCoverage && (await isRegistryEnhanced(logger)));
        if (!enhancedRegistry) {
          logger.log(`Scan completed with status: ${status}`);
          return result;
        }

        scanFinishedFirstSeenAt ??= Date.now();
        if (
          await areEnhancedFindingsSettled(
            repositoryName,
            result,
            scanFinishedFirstSeenAt,
            findingsGracePeriodSeconds,
            logger,
          )
        ) {
          logger.log(`Scan completed with status: ${status}`);
          return result;
        }

        logger.log(
          `Scan status: ${status}, but the findings list is not complete yet, ` +
            `waiting ${pollingIntervalSeconds}s...`,
        );
        await sleep(pollingIntervalSeconds * 1000);
        continue;
      }

      if (status === 'FAILED') {
        const description =
          result.rawResponse.imageScanStatus?.description || 'Unknown error';
        throw new Error(`ECR image scan failed: ${description}`);
      }

      if (status === 'UNSUPPORTED_IMAGE') {
        throw new Error(
          'ECR image scan failed: Image is not supported for scanning.',
        );
      }

      if (status === 'SCAN_ELIGIBILITY_EXPIRED') {
        throw new Error(
          'ECR image scan failed: scan eligibility for the image has expired. ' +
            "The image is older than Amazon Inspector's ECR re-scan duration, " +
            'so its findings are no longer available. Push the image again, or extend ' +
            'the re-scan duration (aws inspector2 update-configuration).',
        );
      }

      if (status === 'IMAGE_ARCHIVED') {
        throw new Error(
          'ECR image scan failed: the image is archived. Archived images cannot be ' +
            'scanned or pulled. Restore the image to the active tier before deploying it.',
        );
      }

      logger.log(`Scan status: ${status}, waiting ${pollingIntervalSeconds}s...`);
    } catch (error: any) {
      if (error.name === 'ScanNotFoundException') {
        if (checkScanCoverage && !scanCoverageChecked) {
          scanCoverageChecked = true;
          await verifyScanCoverage(repositoryName, scanType, logger);
        }
        if (attempt < pollingMaxRetries - 1) {
          logger.log(
            `Scan not found yet (attempt ${attempt + 1}/${pollingMaxRetries}), ` +
              `waiting ${pollingIntervalSeconds}s before retrying...`,
          );
          await sleep(pollingIntervalSeconds * 1000);
          continue;
        }
        throw new Error(
          `No scan results found for the image after ${pollingMaxRetries * pollingIntervalSeconds} seconds. ` +
            `Ensure that image scanning is enabled for this repository. ` +
            `If using Enhanced scanning (Amazon Inspector), verify that the repository is included in Inspector's coverage.`,
        );
      }
      throw error;
    }

    await sleep(pollingIntervalSeconds * 1000);
  }

  if (scanFinishedFirstSeenAt !== undefined) {
    throw new Error(
      `ECR image scan timed out after ${pollingMaxRetries * pollingIntervalSeconds} seconds. ` +
        'The scan finished, but Amazon Inspector did not finish publishing its findings in time, ' +
        'so they could not be evaluated. Retry the deployment, or increase pollingTimeout.',
    );
  }

  throw new Error(
    `ECR image scan timed out after ${pollingMaxRetries * pollingIntervalSeconds} seconds. ` +
      `The scan may still be in progress. Check the ECR console for results.`,
  );
};

/**
 * Decides whether the Enhanced scanning findings list is complete.
 *
 * Amazon Inspector reports COMPLETE / ACTIVE before it has published all
 * findings: DescribeImageScanFindings keeps growing for a minute or more
 * afterwards. ListFindingAggregations, on the other hand, stays empty until
 * the results are ready and then returns the final counts, so the list is
 * complete once it has caught up with the aggregation.
 *
 * The aggregation also stays empty for an image without (active) findings,
 * which cannot be told apart from "not ready yet". In that case the image is
 * treated as having no findings only when the list has no active findings
 * either and the grace period has passed since this invocation first saw the
 * scan finished. That moment, not the scan completion time, starts the grace
 * period, so a rescan of an image scanned long ago still gets the full period
 * to publish its findings. If the list
 * already has active findings, the aggregation is just not ready yet, so this
 * keeps waiting instead.
 */
const areEnhancedFindingsSettled = async (
  repositoryName: string,
  result: ScanFindings,
  scanFinishedFirstSeenAt: number,
  findingsGracePeriodSeconds: number,
  logger: Logger,
): Promise<boolean> => {
  const imageDigest = result.rawResponse.imageId?.imageDigest;
  if (!imageDigest) {
    throw new Error('Could not determine the image digest from the scan findings response.');
  }

  // The aggregation does not count suppressed findings, so compare it with the
  // active ones only.
  const activeCounts: Record<string, number> = {};
  for (const finding of result.enhancedFindings) {
    if (finding.status !== 'ACTIVE') continue;
    const severity = finding.severity ?? 'UNDEFINED';
    activeCounts[severity] = (activeCounts[severity] ?? 0) + 1;
  }
  const activeTotal = Object.values(activeCounts).reduce((sum, n) => sum + n, 0);

  const aggregation = await getAggregatedSeverityCounts(repositoryName, imageDigest);

  if (aggregation) {
    const expected = {
      all: aggregation.all ?? 0,
      CRITICAL: aggregation.critical ?? 0,
      HIGH: aggregation.high ?? 0,
      MEDIUM: aggregation.medium ?? 0,
    };
    // `>=` rather than `===`: a continuous rescan can add findings to the list
    // after the aggregation was computed, and a longer list is never less strict.
    const settled =
      activeTotal >= expected.all &&
      (activeCounts.CRITICAL ?? 0) >= expected.CRITICAL &&
      (activeCounts.HIGH ?? 0) >= expected.HIGH &&
      (activeCounts.MEDIUM ?? 0) >= expected.MEDIUM;
    logger.log(
      `Active findings in the list: ${activeTotal}, Amazon Inspector aggregation: ${expected.all} ` +
        `(CRITICAL: ${expected.CRITICAL}, HIGH: ${expected.HIGH}, MEDIUM: ${expected.MEDIUM}).`,
    );
    return settled;
  }

  if (activeTotal > 0) {
    logger.log(
      `The findings list has ${activeTotal} active findings, but the Amazon Inspector aggregation ` +
        'is not ready yet.',
    );
    return false;
  }

  const elapsedSeconds = (Date.now() - scanFinishedFirstSeenAt) / 1000;
  if (elapsedSeconds >= findingsGracePeriodSeconds) {
    logger.log(
      `No active findings and no Amazon Inspector aggregation ${Math.floor(elapsedSeconds)}s after ` +
        `the scan was first seen finished (grace period: ${findingsGracePeriodSeconds}s). Treating the image as having no findings.`,
    );
    return true;
  }

  logger.log(
    `No active findings and no Amazon Inspector aggregation yet ${Math.floor(elapsedSeconds)}s after ` +
      `the scan was first seen finished. Waiting up to the grace period (${findingsGracePeriodSeconds}s) before ` +
      'treating the image as having no findings.',
  );
  return false;
};

/**
 * `ScanConfig.basic({ startScan: false })` also works on an Enhanced scanning
 * registry, where it reads Amazon Inspector's findings through the same API, so
 * the findings must settle there too. When the registry scan type cannot be
 * read, assume Enhanced: skipping the wait could let an incomplete Enhanced
 * result pass, while on a Basic registry the wait fails closed (it delays the
 * result, or ListFindingAggregations fails when Amazon Inspector is disabled).
 */
const isRegistryEnhanced = async (logger: Logger): Promise<boolean> => {
  try {
    const response = await ecrClient.send(new GetRegistryScanningConfigurationCommand({}));
    return response.scanningConfiguration?.scanType !== ScanType.BASIC;
  } catch (error: any) {
    logger.warn(
      `Could not read the registry scan type: ${error.message || error}. ` +
        'Waiting for Enhanced scanning findings to settle to be safe.',
    );
    return true;
  }
};

const getAggregatedSeverityCounts = async (
  repositoryName: string,
  imageDigest: string,
): Promise<SeverityCounts | undefined> => {
  const response = await inspectorClient.send(
    new ListFindingAggregationsCommand({
      aggregationType: 'AWS_ECR_CONTAINER',
      aggregationRequest: {
        awsEcrContainerAggregation: {
          repositories: [{ comparison: 'EQUALS', value: repositoryName }],
          imageShas: [{ comparison: 'EQUALS', value: imageDigest }],
        },
      },
    }),
  );
  return response.responses?.find(
    (r) => r.awsEcrContainerAggregation?.imageSha === imageDigest,
  )?.awsEcrContainerAggregation?.severityCounts;
};

/**
 * Fails fast when the repository will never be scanned, instead of letting the
 * caller poll until the timeout (up to 14 minutes) for a scan that cannot happen.
 *
 * Called once, on the first ScanNotFoundException. Throws only when the scanning
 * configuration definitively shows the scan will never run; any inconclusive
 * response or API error falls back to the previous behavior (keep polling), so
 * a false positive can never block a deployment that would otherwise succeed.
 */
const verifyScanCoverage = async (
  repositoryName: string,
  scanType: string,
  logger: Logger,
): Promise<void> => {
  let registryScanType: string | undefined;
  let repositoryConfig: RepositoryScanningConfiguration | undefined;

  try {
    const [registryResponse, repositoryResponse] = await Promise.all([
      ecrClient.send(new GetRegistryScanningConfigurationCommand({})),
      ecrClient.send(
        new BatchGetRepositoryScanningConfigurationCommand({
          repositoryNames: [repositoryName],
        }),
      ),
    ]);

    registryScanType = registryResponse.scanningConfiguration?.scanType;
    repositoryConfig = repositoryResponse.scanningConfigurations?.find(
      (config) => config.repositoryName === repositoryName,
    );

    const failure = repositoryResponse.failures?.[0];
    if (failure) {
      logger.warn(
        `Could not verify the scanning configuration for repository '${repositoryName}' ` +
          `(${failure.failureCode}: ${failure.failureReason}). Continuing to poll.`,
      );
      return;
    }
  } catch (error: any) {
    logger.warn(
      `Could not verify the registry scanning configuration: ${error.message || error}. ` +
        'Continuing to poll.',
    );
    return;
  }

  if (registryScanType === ScanType.ENHANCED) {
    const appliedScanFilters = repositoryConfig?.appliedScanFilters ?? [];
    const scanFrequency = repositoryConfig?.scanFrequency;
    const covered =
      appliedScanFilters.length > 0 ||
      scanFrequency === ScanFrequency.SCAN_ON_PUSH ||
      scanFrequency === ScanFrequency.CONTINUOUS_SCAN;

    if (repositoryConfig && !covered) {
      throw new Error(
        `Repository '${repositoryName}' is not covered by any Enhanced scanning filter, ` +
          'so it will never be scanned. Check the registry scanning configuration ' +
          '(aws ecr get-registry-scanning-configuration) and add a filter rule that matches this repository.',
      );
    }

    logger.log(
      `Repository '${repositoryName}' is covered by the Enhanced scanning configuration ` +
        `(scan frequency: ${scanFrequency}). Waiting for the scan to start...`,
    );
    return;
  }

  if (registryScanType === ScanType.BASIC) {
    if (scanType === 'ENHANCED') {
      throw new Error(
        'Enhanced scanning (Amazon Inspector) is not enabled for this registry ' +
          `(current scan type: BASIC), so the scan for repository '${repositoryName}' will never run. ` +
          'Enable Enhanced scanning on the registry (aws ecr put-registry-scanning-configuration ' +
          '--scan-type ENHANCED) or use ScanConfig.basic().',
      );
    }

    if (repositoryConfig?.scanOnPush === false) {
      throw new Error(
        `Scan on push is not enabled for repository '${repositoryName}' and no existing scan results were found, ` +
          'so no scan results will ever appear. Enable scan on push for the repository, ' +
          'or use ScanConfig.basic() with startScan: true (default) to start a scan explicitly.',
      );
    }

    logger.log(
      `Scan on push is enabled for repository '${repositoryName}'. Waiting for the scan to start...`,
    );
    return;
  }

  logger.warn(
    `Could not determine the registry scan type (got: ${registryScanType}). Continuing to poll.`,
  );
};

const getAllFindings = async (
  repositoryName: string,
  imageIdentifier: ImageIdentifier,
): Promise<ScanFindings> => {
  const allBasicFindings: ImageScanFinding[] = [];
  const allEnhancedFindings: EnhancedImageScanFinding[] = [];
  let nextToken: string | undefined;
  let lastResponse: DescribeImageScanFindingsCommandOutput | undefined;

  do {
    const response = await ecrClient.send(
      new DescribeImageScanFindingsCommand({
        repositoryName,
        imageId: imageIdentifier,
        nextToken,
        maxResults: 1000,
      }),
    );

    lastResponse = response;

    if (response.imageScanFindings?.findings) {
      allBasicFindings.push(...response.imageScanFindings.findings);
    }
    if (response.imageScanFindings?.enhancedFindings) {
      allEnhancedFindings.push(...response.imageScanFindings.enhancedFindings);
    }

    nextToken = response.nextToken;
  } while (nextToken);

  const severityCounts: Record<string, number> =
    lastResponse?.imageScanFindings?.findingSeverityCounts
      ? Object.fromEntries(
          Object.entries(lastResponse.imageScanFindings.findingSeverityCounts).map(
            ([k, v]) => [k, v ?? 0],
          ),
        )
      : {};

  const scanType = allEnhancedFindings.length > 0 ? 'ENHANCED' : 'BASIC';

  return {
    scanType,
    status: lastResponse?.imageScanStatus?.status ?? 'UNKNOWN',
    basicFindings: allBasicFindings,
    enhancedFindings: allEnhancedFindings,
    severityCounts,
    rawResponse: lastResponse!,
  };
};
