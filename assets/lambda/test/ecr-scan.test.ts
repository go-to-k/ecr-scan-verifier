import {
  ECRClient,
  StartImageScanCommand,
  DescribeImageScanFindingsCommand,
  GetRegistryScanningConfigurationCommand,
  BatchGetRepositoryScanningConfigurationCommand,
} from '@aws-sdk/client-ecr';
import { Inspector2Client, ListFindingAggregationsCommand } from '@aws-sdk/client-inspector2';
import { mockClient } from 'aws-sdk-client-mock';
import { startAndWaitForScan, waitForScanResults } from '../lib/ecr-scan';
import { Logger } from '../lib/logger';

const ecrMock = mockClient(ECRClient);
const inspectorMock = mockClient(Inspector2Client);

const imageDigest = 'sha256:0123456789abcdef';

const aggregationResponse = (counts: { all: number; critical?: number; high?: number; medium?: number }) => ({
  responses: [
    {
      awsEcrContainerAggregation: {
        imageSha: imageDigest,
        severityCounts: { critical: 0, high: 0, medium: 0, ...counts },
      },
    },
  ],
});

const activeFinding = (severity: string, id: string) => ({
  severity,
  status: 'ACTIVE',
  findingArn: `arn:aws:inspector2:us-east-1:123456789012:finding/${id}`,
  packageVulnerabilityDetails: { vulnerabilityId: id },
});

const createMockLogger = (): Logger => ({
  log: jest.fn(),
  warn: jest.fn(),
  error: jest.fn(),
} as any);

describe('ecr-scan', () => {
  beforeEach(() => {
    ecrMock.reset();
    inspectorMock.reset();
    jest.spyOn(console, 'log').mockImplementation();
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  const imageTag = 'v1.0';

  describe('startAndWaitForScan', () => {
    test('should start scan and return findings on COMPLETE', async () => {
      ecrMock.on(StartImageScanCommand).resolves({});
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: {
          findings: [
            { name: 'CVE-2023-1234', severity: 'HIGH' },
          ],
          findingSeverityCounts: { HIGH: 1 },
        },
      });

      const result = await startAndWaitForScan('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.status).toBe('COMPLETE');
      expect(result.basicFindings).toHaveLength(1);
      expect(result.severityCounts).toEqual({ HIGH: 1 });
      expect(ecrMock.commandCalls(StartImageScanCommand)).toHaveLength(1);
    });

    test('should continue when LimitExceededException occurs on StartImageScan', async () => {
      const limitError = new Error('scan frequency limit exceeded');
      limitError.name = 'LimitExceededException';
      ecrMock.on(StartImageScanCommand).rejects(limitError);
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: {
          findings: [],
          findingSeverityCounts: {},
        },
      });

      const result = await startAndWaitForScan('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.status).toBe('COMPLETE');
    });

    test('should throw when Enhanced scanning disables StartImageScan', async () => {
      const validationError = new Error('This feature is disabled');
      validationError.name = 'ValidationException';
      ecrMock.on(StartImageScanCommand).rejects(validationError);

      await expect(
        startAndWaitForScan('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger()),
      ).rejects.toThrow('Use ScanConfig.enhanced() instead of ScanConfig.basic().');
    });

    test('should throw non-LimitExceededException errors from StartImageScan', async () => {
      ecrMock.on(StartImageScanCommand).rejects(new Error('Access denied'));

      await expect(
        startAndWaitForScan('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger()),
      ).rejects.toThrow('Access denied');
    });

    test('should use imageDigest when sha256: prefix is provided', async () => {
      ecrMock.on(StartImageScanCommand).resolves({});
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: {
          findings: [],
          findingSeverityCounts: {},
        },
      });

      await startAndWaitForScan(
        'my-repo',
        'sha256:abc123',
        'BASIC',
        0,
        3,
        createMockLogger(),
      );

      const startCall = ecrMock.commandCalls(StartImageScanCommand)[0];
      expect(startCall.args[0].input.imageId).toEqual({
        imageDigest: 'sha256:abc123',
      });
    });
  });

  describe('waitForScanResults', () => {
    test('should return findings when scan status is COMPLETE', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: {
          findings: [
            { name: 'CVE-2023-5678', severity: 'CRITICAL' },
          ],
          findingSeverityCounts: { CRITICAL: 1 },
        },
      });

      const result = await waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.status).toBe('COMPLETE');
      expect(result.basicFindings).toHaveLength(1);
    });

    test('should return findings when scan status is ACTIVE (enhanced)', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 1, high: 1 }));
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageId: { imageDigest },
        imageScanStatus: { status: 'ACTIVE' },
        imageScanFindings: {
          enhancedFindings: [activeFinding('HIGH', 'CVE-2023-1234')],
          findingSeverityCounts: { HIGH: 1 },
        },
      });

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger());

      expect(result.status).toBe('ACTIVE');
      expect(result.enhancedFindings).toHaveLength(1);
      expect(result.scanType).toBe('ENHANCED');
    });

    test('should throw error when scan status is FAILED', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: {
          status: 'FAILED',
          description: 'Internal error',
        },
        imageScanFindings: {},
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger()),
      ).rejects.toThrow('ECR image scan failed: Internal error');
    });

    test('should throw error when scan status is UNSUPPORTED_IMAGE', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'UNSUPPORTED_IMAGE' },
        imageScanFindings: {},
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger()),
      ).rejects.toThrow('Image is not supported for scanning');
    });

    test('should throw immediately when scan status is SCAN_ELIGIBILITY_EXPIRED', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'SCAN_ELIGIBILITY_EXPIRED' },
        imageScanFindings: {},
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 100, createMockLogger()),
      ).rejects.toThrow('scan eligibility for the image has expired');

      // Fails on the first poll instead of exhausting all retries
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(1);
    });

    test('should throw immediately when scan status is IMAGE_ARCHIVED', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'IMAGE_ARCHIVED' },
        imageScanFindings: {},
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 100, createMockLogger()),
      ).rejects.toThrow('the image is archived');

      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(1);
    });

    test('should retry on ScanNotFoundException and eventually succeed', async () => {
      const scanNotFoundError = new Error('Scan not found');
      scanNotFoundError.name = 'ScanNotFoundException';

      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 1, high: 1 }));
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .rejectsOnce(scanNotFoundError)
        .rejectsOnce(scanNotFoundError)
        .resolves({
          imageId: { imageDigest },
          imageScanStatus: { status: 'ACTIVE' },
          imageScanFindings: {
            enhancedFindings: [activeFinding('HIGH', 'CVE-2023-1234')],
            findingSeverityCounts: { HIGH: 1 },
          },
        });

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 5, createMockLogger());

      expect(result.status).toBe('ACTIVE');
      expect(result.enhancedFindings).toHaveLength(1);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(3);
    });

    test('should throw after all retries on ScanNotFoundException', async () => {
      const scanNotFoundError = new Error('Scan not found');
      scanNotFoundError.name = 'ScanNotFoundException';

      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);

      await expect(
        waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger()),
      ).rejects.toThrow('No scan results found for the image after');
    });

    test('should poll until scan completes', async () => {
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce({
          imageScanStatus: { status: 'IN_PROGRESS' },
          imageScanFindings: {},
        })
        .resolves({
          imageScanStatus: { status: 'COMPLETE' },
          imageScanFindings: {
            findings: [],
            findingSeverityCounts: {},
          },
        });

      const result = await waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.status).toBe('COMPLETE');
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('should timeout after max retries', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'IN_PROGRESS' },
        imageScanFindings: {},
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'BASIC', 0, 2, createMockLogger()),
      ).rejects.toThrow('ECR image scan timed out');
    });

    test('should handle pagination with nextToken', async () => {
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce({
          imageScanStatus: { status: 'COMPLETE' },
          imageScanFindings: {
            findings: [
              { name: 'CVE-2023-0001', severity: 'HIGH' },
            ],
            findingSeverityCounts: { HIGH: 2 },
          },
          nextToken: 'token-1',
        })
        .resolves({
          imageScanStatus: { status: 'COMPLETE' },
          imageScanFindings: {
            findings: [
              { name: 'CVE-2023-0002', severity: 'HIGH' },
            ],
            findingSeverityCounts: { HIGH: 2 },
          },
        });

      const result = await waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.basicFindings).toHaveLength(2);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('should not check scan coverage when checkScanCoverage is not set', async () => {
      const scanNotFoundError = new Error('Scan not found');
      scanNotFoundError.name = 'ScanNotFoundException';

      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 2, createMockLogger()),
      ).rejects.toThrow('No scan results found for the image after');

      expect(ecrMock.commandCalls(GetRegistryScanningConfigurationCommand as any)).toHaveLength(0);
      expect(ecrMock.commandCalls(BatchGetRepositoryScanningConfigurationCommand)).toHaveLength(0);
    });

    test('should use tag as-is when no sha256: prefix', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: {
          findings: [],
          findingSeverityCounts: {},
        },
      });

      await waitForScanResults('my-repo', 'latest', 'BASIC', 0, 3, createMockLogger());

      const call = ecrMock.commandCalls(DescribeImageScanFindingsCommand)[0];
      expect(call.args[0].input.imageId).toEqual({ imageTag: 'latest' });
    });
  });

  describe('waitForScanResults waits for Enhanced scanning findings to settle', () => {
    const scanResponse = (findings: any[], completedAt: Date = new Date()) => ({
      imageId: { imageDigest },
      imageScanStatus: { status: 'ACTIVE' },
      imageScanFindings: { enhancedFindings: findings, imageScanCompletedAt: completedAt },
    });

    test('keeps polling until the findings list catches up with the aggregation', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves(
        aggregationResponse({ all: 3, critical: 1, high: 2 }),
      );
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce(scanResponse([]))
        .resolvesOnce(scanResponse([activeFinding('HIGH', 'CVE-1')]))
        .resolves(scanResponse([
          activeFinding('HIGH', 'CVE-1'),
          activeFinding('HIGH', 'CVE-2'),
          activeFinding('CRITICAL', 'CVE-3'),
        ]));

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 10, createMockLogger());

      expect(result.enhancedFindings).toHaveLength(3);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(3);
      expect(inspectorMock.commandCalls(ListFindingAggregationsCommand)[0].args[0].input).toEqual({
        aggregationType: 'AWS_ECR_CONTAINER',
        aggregationRequest: {
          awsEcrContainerAggregation: {
            repositories: [{ comparison: 'EQUALS', value: 'my-repo' }],
            imageShas: [{ comparison: 'EQUALS', value: imageDigest }],
          },
        },
      });
    });

    test('waits for each severity, not just the total', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves(
        aggregationResponse({ all: 2, critical: 1, medium: 1 }),
      );
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        // Two findings, but the CRITICAL one has not been published yet
        .resolvesOnce(scanResponse([activeFinding('MEDIUM', 'CVE-1'), activeFinding('LOW', 'CVE-2')]))
        .resolves(scanResponse([
          activeFinding('MEDIUM', 'CVE-1'),
          activeFinding('LOW', 'CVE-2'),
          activeFinding('CRITICAL', 'CVE-3'),
        ]));

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 10, createMockLogger());

      expect(result.enhancedFindings.map((f) => f.severity)).toContain('CRITICAL');
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('compares the aggregation with active findings only', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 1, high: 1 }));
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce(scanResponse([{ ...activeFinding('HIGH', 'CVE-1'), status: 'SUPPRESSED' }]))
        .resolves(scanResponse([
          { ...activeFinding('HIGH', 'CVE-1'), status: 'SUPPRESSED' },
          activeFinding('HIGH', 'CVE-2'),
        ]));

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 10, createMockLogger());

      expect(result.enhancedFindings).toHaveLength(2);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('ignores aggregation entries for other images', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves({
        responses: [{ awsEcrContainerAggregation: { imageSha: 'sha256:other', severityCounts: { all: 0 } } }],
      });
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([], new Date()));

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger()),
      ).rejects.toThrow('did not finish publishing its findings in time');
    });

    test('does not treat an empty list as no findings before the grace period passes', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves({ responses: [] });
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([], new Date()));

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger(), false, 120),
      ).rejects.toThrow('did not finish publishing its findings in time');
    });

    test('treats an empty list as no findings once the grace period has passed', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves({ responses: [] });
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([]));

      const result = await waitForScanResults(
        'my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger(), false, 0,
      );

      expect(result.enhancedFindings).toHaveLength(0);
    });

    test('counts the grace period from when the scan is first seen finished, not from the scan completion time', async () => {
      // A scan that completed long ago (e.g. an image being rescanned by continuous
      // scanning) must still get the full grace period to publish its findings.
      inspectorMock.on(ListFindingAggregationsCommand).resolves({ responses: [] });
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([], new Date(0)));

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger(), false, 120),
      ).rejects.toThrow('did not finish publishing its findings in time');
    });

    test('waits across polls until the grace period passes', async () => {
      jest.useFakeTimers({ doNotFake: ['setTimeout', 'setImmediate', 'nextTick'] });
      try {
        inspectorMock.on(ListFindingAggregationsCommand).resolves({ responses: [] });
        let calls = 0;
        ecrMock.on(DescribeImageScanFindingsCommand).callsFake(() => {
          // Each poll moves the clock 50 seconds forward.
          if (calls++ > 0) jest.setSystemTime(Date.now() + 50_000);
          return scanResponse([], new Date(0));
        });

        const result = await waitForScanResults(
          'my-repo', imageTag, 'ENHANCED', 0, 10, createMockLogger(), false, 120,
        );

        expect(result.enhancedFindings).toHaveLength(0);
        // First seen at poll 1, then +50s per poll: 50, 100, 150 -> passes at poll 4.
        expect(calls).toBe(4);
      } finally {
        jest.useRealTimers();
      }
    });

    test('keeps waiting when the list has active findings but the aggregation is not ready, even after the grace period', async () => {
      inspectorMock
        .on(ListFindingAggregationsCommand)
        .resolvesOnce({ responses: [] })
        .resolves(aggregationResponse({ all: 2, critical: 1, high: 1 }));
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce(scanResponse([activeFinding('HIGH', 'CVE-1')], new Date(0)))
        .resolves(scanResponse([activeFinding('HIGH', 'CVE-1'), activeFinding('CRITICAL', 'CVE-2')], new Date(0)));

      const result = await waitForScanResults(
        'my-repo', imageTag, 'ENHANCED', 0, 10, createMockLogger(), false, 0,
      );

      expect(result.enhancedFindings).toHaveLength(2);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('accepts a findings list longer than the aggregation', async () => {
      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 1, high: 1 }));
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([
        activeFinding('HIGH', 'CVE-1'),
        activeFinding('CRITICAL', 'CVE-2'),
      ]));

      const result = await waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger());

      expect(result.enhancedFindings).toHaveLength(2);
    });

    test('waits for the findings to settle with ScanConfig.basic() on an Enhanced scanning registry', async () => {
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'ENHANCED', rules: [] },
      });
      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 2, critical: 1, high: 1 }));
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce(scanResponse([]))
        .resolves(scanResponse([activeFinding('HIGH', 'CVE-1'), activeFinding('CRITICAL', 'CVE-2')]));

      const result = await waitForScanResults(
        'my-repo', imageTag, 'BASIC', 0, 5, createMockLogger(), true,
      );

      expect(result.enhancedFindings).toHaveLength(2);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
      expect(ecrMock.commandCalls(GetRegistryScanningConfigurationCommand as any)).toHaveLength(1);
    });

    test('does not wait with ScanConfig.basic() on a Basic scanning registry', async () => {
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'BASIC', rules: [] },
      });
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: { findings: [] },
      });

      await waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger(), true);

      expect(inspectorMock.commandCalls(ListFindingAggregationsCommand)).toHaveLength(0);
    });

    test('waits for the findings to settle when the registry scan type cannot be read', async () => {
      const accessDenied = new Error('not authorized');
      accessDenied.name = 'AccessDeniedException';
      ecrMock.on(GetRegistryScanningConfigurationCommand).rejects(accessDenied);
      inspectorMock.on(ListFindingAggregationsCommand).resolves(aggregationResponse({ all: 1, critical: 1 }));
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .resolvesOnce(scanResponse([]))
        .resolves(scanResponse([activeFinding('CRITICAL', 'CVE-1')]));

      const result = await waitForScanResults(
        'my-repo', imageTag, 'BASIC', 0, 5, createMockLogger(), true,
      );

      expect(result.enhancedFindings).toHaveLength(1);
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(2);
    });

    test('does not call ListFindingAggregations for basic scanning', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).resolves({
        imageScanStatus: { status: 'COMPLETE' },
        imageScanFindings: { findings: [] },
      });

      await waitForScanResults('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(inspectorMock.commandCalls(ListFindingAggregationsCommand)).toHaveLength(0);
    });

    test('propagates ListFindingAggregations errors instead of passing the image', async () => {
      const accessDenied = new Error('not authorized');
      accessDenied.name = 'AccessDeniedException';
      inspectorMock.on(ListFindingAggregationsCommand).rejects(accessDenied);
      ecrMock.on(DescribeImageScanFindingsCommand).resolves(scanResponse([], new Date(0)));

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, createMockLogger()),
      ).rejects.toThrow('not authorized');
    });
  });

  describe('waitForScanResults with checkScanCoverage', () => {
    const scanNotFoundError = new Error('Scan not found');
    scanNotFoundError.name = 'ScanNotFoundException';

    test('should fail fast when the repository is not covered by Enhanced scanning filters', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'ENHANCED', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [
          {
            repositoryName: 'my-repo',
            scanOnPush: false,
            scanFrequency: 'MANUAL',
            appliedScanFilters: [],
          },
        ],
        failures: [],
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 100, createMockLogger(), true),
      ).rejects.toThrow("Repository 'my-repo' is not covered by any Enhanced scanning filter");

      // Fails on the first poll instead of exhausting all retries
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(1);
    });

    test('should fail fast when Enhanced scanning is requested but the registry uses BASIC', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'BASIC', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [
          { repositoryName: 'my-repo', scanOnPush: true, appliedScanFilters: [] },
        ],
        failures: [],
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 100, createMockLogger(), true),
      ).rejects.toThrow('Enhanced scanning (Amazon Inspector) is not enabled for this registry');
    });

    test('should fail fast when scan on push is disabled for BASIC scanning', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'BASIC', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [
          { repositoryName: 'my-repo', scanOnPush: false, appliedScanFilters: [] },
        ],
        failures: [],
      });

      await expect(
        waitForScanResults('my-repo', imageTag, 'BASIC', 0, 100, createMockLogger(), true),
      ).rejects.toThrow("Scan on push is not enabled for repository 'my-repo'");
    });

    test('should continue polling when the repository is covered by Enhanced scanning filters', async () => {
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .rejectsOnce(scanNotFoundError)
        .rejectsOnce(scanNotFoundError)
        .resolves({
          imageId: { imageDigest },
          imageScanStatus: { status: 'ACTIVE' },
          imageScanFindings: {
            enhancedFindings: [],
            findingSeverityCounts: {},
          },
        });
      inspectorMock.on(ListFindingAggregationsCommand).resolves({ responses: [] });
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'ENHANCED', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [
          {
            repositoryName: 'my-repo',
            scanOnPush: false,
            scanFrequency: 'CONTINUOUS_SCAN',
            appliedScanFilters: [{ filter: 'my-*', filterType: 'WILDCARD' }],
          },
        ],
        failures: [],
      });

      const result = await waitForScanResults(
        'my-repo', imageTag, 'ENHANCED', 0, 5, createMockLogger(), true, 0,
      );

      expect(result.status).toBe('ACTIVE');
      // The coverage check runs only once even across multiple ScanNotFoundException retries
      expect(ecrMock.commandCalls(GetRegistryScanningConfigurationCommand as any)).toHaveLength(1);
      expect(ecrMock.commandCalls(BatchGetRepositoryScanningConfigurationCommand)).toHaveLength(1);
    });

    test('should continue polling when scan on push is enabled for BASIC scanning', async () => {
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .rejectsOnce(scanNotFoundError)
        .resolves({
          imageScanStatus: { status: 'COMPLETE' },
          imageScanFindings: {
            findings: [],
            findingSeverityCounts: {},
          },
        });
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'BASIC', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [
          { repositoryName: 'my-repo', scanOnPush: true, appliedScanFilters: [] },
        ],
        failures: [],
      });

      const result = await waitForScanResults(
        'my-repo', imageTag, 'BASIC', 0, 5, createMockLogger(), true,
      );

      expect(result.status).toBe('COMPLETE');
    });

    test('should continue polling when the coverage check API call fails', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).rejects(new Error('Access denied'));

      const logger = createMockLogger();
      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, logger, true),
      ).rejects.toThrow('No scan results found for the image after');

      expect(logger.warn).toHaveBeenCalledWith(
        expect.stringContaining('Could not verify the registry scanning configuration'),
      );
      expect(ecrMock.commandCalls(DescribeImageScanFindingsCommand)).toHaveLength(3);
    });

    test('should continue polling when the repository scanning configuration returns a failure', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({
        scanningConfiguration: { scanType: 'ENHANCED', rules: [] },
      });
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [],
        failures: [
          {
            repositoryName: 'my-repo',
            failureCode: 'REPOSITORY_NOT_FOUND',
            failureReason: 'Repository not found',
          },
        ],
      });

      const logger = createMockLogger();
      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, logger, true),
      ).rejects.toThrow('No scan results found for the image after');

      expect(logger.warn).toHaveBeenCalledWith(
        expect.stringContaining("Could not verify the scanning configuration for repository 'my-repo'"),
      );
    });

    test('should continue polling when the registry scan type cannot be determined', async () => {
      ecrMock.on(DescribeImageScanFindingsCommand).rejects(scanNotFoundError);
      ecrMock.on(GetRegistryScanningConfigurationCommand).resolves({});
      ecrMock.on(BatchGetRepositoryScanningConfigurationCommand).resolves({
        scanningConfigurations: [],
        failures: [],
      });

      const logger = createMockLogger();
      await expect(
        waitForScanResults('my-repo', imageTag, 'ENHANCED', 0, 3, logger, true),
      ).rejects.toThrow('No scan results found for the image after');

      expect(logger.warn).toHaveBeenCalledWith(
        expect.stringContaining('Could not determine the registry scan type'),
      );
    });

    test('startAndWaitForScan should never check scan coverage', async () => {
      ecrMock.on(StartImageScanCommand).resolves({});
      ecrMock
        .on(DescribeImageScanFindingsCommand)
        .rejectsOnce(scanNotFoundError)
        .resolves({
          imageScanStatus: { status: 'COMPLETE' },
          imageScanFindings: {
            findings: [],
            findingSeverityCounts: {},
          },
        });

      const result = await startAndWaitForScan('my-repo', imageTag, 'BASIC', 0, 3, createMockLogger());

      expect(result.status).toBe('COMPLETE');
      expect(ecrMock.commandCalls(GetRegistryScanningConfigurationCommand as any)).toHaveLength(0);
      expect(ecrMock.commandCalls(BatchGetRepositoryScanningConfigurationCommand)).toHaveLength(0);
    });
  });
});
