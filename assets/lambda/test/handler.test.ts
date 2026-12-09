import { CdkCustomResourceEvent, Context } from 'aws-lambda';
import { handler } from '../lib/handler';
import * as ecrScan from '../lib/ecr-scan';
import * as findingsEvaluator from '../lib/findings-evaluator';
import * as cloudwatchLogs from '../lib/cloudwatch-logs';
import * as s3Output from '../lib/s3-output';
import * as snsNotification from '../lib/sns-notification';
import * as cloudformationUtils from '../lib/cloudformation-utils';
import * as sbomExport from '../lib/sbom-export';
import * as signatureVerification from '../lib/signature-verification';
import { ScanLogsOutputType } from '../../../src/scan-logs-output';

jest.mock('../lib/ecr-scan');
jest.mock('../lib/findings-evaluator');
jest.mock('../lib/cloudwatch-logs');
jest.mock('../lib/s3-output');
jest.mock('../lib/sns-notification');
jest.mock('../lib/cloudformation-utils');
jest.mock('../lib/sbom-export');
jest.mock('../lib/signature-verification');

describe('handler', () => {
  const mockContext = {} as Context;
  const mockCallback = jest.fn();

  const mockScanFindings: ecrScan.ScanFindings = {
    scanType: 'BASIC',
    status: 'COMPLETE',
    basicFindings: [],
    enhancedFindings: [],
    severityCounts: {},
    rawResponse: {
      $metadata: {},
      imageScanFindings: {
        findings: [],
        findingSeverityCounts: {},
      },
    },
  };

  const baseEvent: CdkCustomResourceEvent = {
    RequestType: 'Create',
    ServiceToken: 'token',
    ResponseURL: 'https://example.com',
    StackId: 'stack-id',
    RequestId: 'request-id',
    LogicalResourceId: 'logical-id',
    ResourceType: 'Custom::EcrScanVerifier',
    ResourceProperties: {
      ServiceToken: 'token',
      addr: 'test-addr',
      repositoryName: 'my-repo',
      imageTag: 'v1.0',
      scanType: 'BASIC',
      startScan: 'true',
      severity: ['CRITICAL'],
      failOnVulnerability: 'true',
      ignoreFindings: [],
      suppressErrorOnRollback: 'true',
      defaultLogGroupName: '/aws/lambda/default',
    },
  };

  beforeEach(() => {
    jest.clearAllMocks();
    jest.spyOn(console, 'log').mockImplementation();
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockScanFindings);
    (ecrScan.waitForScanResults as jest.Mock).mockResolvedValue(mockScanFindings);
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: false,
      summary: '',
      filteredSeverityCounts: {},
    });
    (findingsEvaluator.formatScanSummary as jest.Mock).mockReturnValue('summary text');
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  test('should throw error when addr is missing', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        addr: undefined,
      },
    };

    await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
      'addr and repositoryName are required.',
    );
  });

  test('should throw error when repositoryName is missing', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        repositoryName: undefined,
      },
    };

    await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
      'addr and repositoryName are required.',
    );
  });

  describe('error responses fit the CloudFormation custom resource limit', () => {
    // Reproduces how the error reaches CloudFormation: the Lambda runtime sends
    // `trace: error.stack.split('\n')`, the CDK Provider framework builds
    // `Reason` from the message, a logs link and `trace.slice(1)`, and
    // cfn-response sends it in a JSON body that must be at most 4096 bytes.
    const responseBodyBytes = (error: Error): number => {
      const trace = (error.stack ?? '').split('\n');
      const message = [error.message, '', `Logs: /aws/lambda/${'x'.repeat(64)}`, ''].join('\n');
      const reason = [message, ...trace.slice(1)].join('\n');
      return Buffer.byteLength(JSON.stringify({
        Status: 'FAILED',
        Reason: reason,
        StackId: `arn:aws:cloudformation:us-east-1:123456789012:stack/${'s'.repeat(128)}/${'0'.repeat(36)}`,
        RequestId: '0'.repeat(36),
        PhysicalResourceId: 'AWSCDK::CustomResourceProviderFramework::CREATE_FAILED',
        LogicalResourceId: 'L'.repeat(255),
        NoEcho: false,
        Data: {},
      }));
    };

    const rejectionOf = async (thrown: unknown): Promise<Error> => {
      (ecrScan.waitForScanResults as jest.Mock).mockRejectedValueOnce(thrown);
      const event = {
        ...baseEvent,
        ResourceProperties: { ...baseEvent.ResourceProperties, startScan: 'false' },
      };
      return handler(event, mockContext, mockCallback).then(
        () => { throw new Error('expected a rejection'); },
        (e) => e,
      );
    };

    beforeEach(() => {
      jest.spyOn(console, 'error').mockImplementation();
    });

    test.each([
      ['many short lines', 'failed to verify signature\n'.repeat(300)],
      ['one long line', 'x'.repeat(8000)],
      ['multi-byte characters', 'イメージの署名を検証できませんでした。'.repeat(200)],
      ['characters escaped in JSON', '"\t\\'.repeat(2000)],
      ['a message just under the budget', 'a\n'.repeat(1490 / 3)],
      ['DEL characters', '\x7F'.repeat(3000)],
    ])('%s', async (_name, message) => {
      const original = new Error(message);
      const error = await rejectionOf(original);

      expect(responseBodyBytes(error)).toBeLessThanOrEqual(4096);
      expect(message.startsWith(error.message.split('\n... (truncated')[0])).toBe(true);
      expect(console.error).toHaveBeenCalledWith(original);
    });

    test('keeps a short message unchanged but drops the stack frames', async () => {
      const original = new Error('ECR image scan failed: Internal error');
      const error = await rejectionOf(original);

      expect(error.message).toBe('ECR image scan failed: Internal error');
      expect(error.stack).toBe('Error: ECR image scan failed: Internal error');
    });

    test('marks a truncated message', async () => {
      const error = await rejectionOf(new Error('x'.repeat(8000)));

      expect(error.message).toContain('(truncated; see the Lambda logs for the full message)');
    });

    test('handles a thrown value without toString', async () => {
      const error = await rejectionOf(Object.create(null));

      expect(error.message).toBe('Unknown error');
    });

    test('handles non-Error throws', async () => {
      const error = await rejectionOf('y'.repeat(8000));

      expect(error).toBeInstanceOf(Error);
      expect(responseBodyBytes(error)).toBeLessThanOrEqual(4096);
    });
  });

  test('should return early for Delete request', async () => {
    const event = {
      ...baseEvent,
      RequestType: 'Delete' as const,
      PhysicalResourceId: 'test-addr',
    };

    const result = await handler(event, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('test-addr');
    expect(ecrScan.startAndWaitForScan).not.toHaveBeenCalled();
  });

  test('should echo the incoming PhysicalResourceId on Delete even when it differs from addr', async () => {
    // A CREATE that failed without a response leaves a CFN-generated physical
    // ID; the rollback DELETE must echo it or the stack sticks in DELETE_FAILED.
    const event = {
      ...baseEvent,
      RequestType: 'Delete' as const,
      PhysicalResourceId: 'Stack-Scanner-CFNGENERATED',
    };

    const result = await handler(event, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('Stack-Scanner-CFNGENERATED');
    expect(ecrScan.startAndWaitForScan).not.toHaveBeenCalled();
  });

  test('should echo the incoming PhysicalResourceId on Update', async () => {
    const event = {
      ...baseEvent,
      RequestType: 'Update' as const,
      PhysicalResourceId: 'Stack-Scanner-CFNGENERATED',
      OldResourceProperties: { ...baseEvent.ResourceProperties },
    };

    const result = await handler(event, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('Stack-Scanner-CFNGENERATED');
  });

  test('should call startAndWaitForScan when startScan is true', async () => {
    await handler(baseEvent, mockContext, mockCallback);

    expect(ecrScan.startAndWaitForScan).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'BASIC',
      5,
      168,
      expect.any(Object), // logger
    );
  });

  test('should compute pollingMaxRetries from pollingTimeoutSeconds', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        pollingTimeoutSeconds: '600',
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(ecrScan.startAndWaitForScan).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'BASIC',
      5,
      120,
      expect.any(Object),
    );
  });

  test('should default to 168 retries when pollingTimeoutSeconds is missing', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        pollingTimeoutSeconds: undefined,
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(ecrScan.startAndWaitForScan).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'BASIC',
      5,
      168,
      expect.any(Object),
    );
  });

  test('should pass pollingMaxRetries to waitForScanResults when startScan is false', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        startScan: 'false',
        pollingTimeoutSeconds: '450',
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(ecrScan.waitForScanResults).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'BASIC',
      5,
      90,
      expect.any(Object),
      true,
      undefined,
    );
  });

  test('should pass findingsGracePeriodSeconds to waitForScanResults', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'ENHANCED',
        startScan: 'false',
        findingsGracePeriodSeconds: '300',
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(ecrScan.waitForScanResults).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'ENHANCED',
      5,
      168,
      expect.any(Object),
      true,
      300,
    );
  });

  test('should call waitForScanResults when startScan is false', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        startScan: 'false',
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(ecrScan.waitForScanResults).toHaveBeenCalled();
    expect(ecrScan.startAndWaitForScan).not.toHaveBeenCalled();
  });

  test('should return successfully when no vulnerabilities found', async () => {
    const result = await handler(baseEvent, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('test-addr');
    expect(snsNotification.sendVulnsNotification).not.toHaveBeenCalled();
  });

  test('should return successfully when failOnVulnerability is false', async () => {
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: true,
      summary: 'CRITICAL: 1',
      filteredSeverityCounts: { CRITICAL: 1 },
    });

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        failOnVulnerability: 'false',
      },
    };

    const result = await handler(event, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('test-addr');
  });

  test('should suppress error when suppressErrorOnRollback is true and rollback is in progress', async () => {
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: true,
      summary: 'CRITICAL: 1',
      filteredSeverityCounts: { CRITICAL: 1 },
    });
    (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(true);

    const result = await handler(baseEvent, mockContext, mockCallback);

    expect(result?.PhysicalResourceId).toBe('test-addr');
    expect(console.log).toHaveBeenCalledWith(
      expect.stringContaining('suppressing errors during rollback'),
    );
  });

  test('should throw error when vulnerabilities found and failOnVulnerability is true', async () => {
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: true,
      summary: 'CRITICAL: 1',
      filteredSeverityCounts: { CRITICAL: 1 },
    });
    (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(false);

    await expect(handler(baseEvent, mockContext, mockCallback)).rejects.toThrow(
      'ECR Image Scan found vulnerabilities.',
    );
  });

  test('should send SNS notification when vulnsTopicArn is provided', async () => {
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: true,
      summary: 'CRITICAL: 1',
      filteredSeverityCounts: { CRITICAL: 1 },
    });
    (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(false);

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        vulnsTopicArn: 'arn:aws:sns:us-east-1:123456789012:test-topic',
      },
    };

    await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
      'ECR Image Scan found vulnerabilities.',
    );

    expect(snsNotification.sendVulnsNotification).toHaveBeenCalledWith(
      'arn:aws:sns:us-east-1:123456789012:test-topic',
      expect.stringContaining('ECR Image Scan found vulnerabilities.'),
      'my-repo:v1.0',
      expect.objectContaining({ type: 'default' }),
      expect.anything(),
    );
  });

  test('should not send SNS notification when vulnsTopicArn is not provided', async () => {
    (findingsEvaluator.evaluateFindings as jest.Mock).mockReturnValue({
      hasVulnerabilities: true,
      summary: 'CRITICAL: 1',
      filteredSeverityCounts: { CRITICAL: 1 },
    });
    (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(false);

    await expect(handler(baseEvent, mockContext, mockCallback)).rejects.toThrow();

    expect(snsNotification.sendVulnsNotification).not.toHaveBeenCalled();
  });

  test('should call outputScanLogsToCWLogs when output type is CLOUDWATCH_LOGS', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        output: {
          type: ScanLogsOutputType.CLOUDWATCH_LOGS,
          logGroupName: '/aws/lambda/test',
        },
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(cloudwatchLogs.outputScanLogsToCWLogs).toHaveBeenCalled();
  });

  test('should call outputScanLogsToS3 when output type is S3', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        output: {
          type: ScanLogsOutputType.S3,
          bucketName: 'test-bucket',
        },
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(s3Output.outputScanLogsToS3).toHaveBeenCalled();
  });

  test('should call exportSbom when sbom is configured with ENHANCED scan', async () => {
    const mockEnhancedScanFindings: ecrScan.ScanFindings = {
      ...mockScanFindings,
      scanType: 'ENHANCED',
    };
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockEnhancedScanFindings);
    (sbomExport.exportSbom as jest.Mock).mockResolvedValue({
      sbomContent: '{"bomFormat": "CycloneDX"}',
      format: 'CYCLONEDX_1_4',
    });

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'ENHANCED',
        sbom: {
          format: 'CYCLONEDX_1_4',
          bucketName: 'sbom-bucket',
          prefix: 'sbom/',
          kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/test-key',
        },
        output: {
          type: ScanLogsOutputType.S3,
          bucketName: 'sbom-bucket',
        },
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(sbomExport.exportSbom).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'CYCLONEDX_1_4',
      'sbom-bucket',
      'sbom/',
      'arn:aws:kms:us-east-1:123456789012:key/test-key',
      expect.anything(),
    );
    expect(s3Output.outputScanLogsToS3).toHaveBeenCalledWith(
      expect.any(String),
      expect.any(String),
      expect.objectContaining({ type: ScanLogsOutputType.S3 }),
      'my-repo:v1.0',
      { content: '{"bomFormat": "CycloneDX"}', format: 'CYCLONEDX_1_4' },
      expect.anything(),
    );
  });

  test('should pass an undefined prefix to exportSbom when none is configured', async () => {
    const mockEnhancedScanFindings: ecrScan.ScanFindings = {
      ...mockScanFindings,
      scanType: 'ENHANCED',
    };
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockEnhancedScanFindings);
    (sbomExport.exportSbom as jest.Mock).mockResolvedValue({
      sbomContent: '{}',
      format: 'CYCLONEDX_1_4',
    });

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'ENHANCED',
        sbom: {
          format: 'CYCLONEDX_1_4',
          bucketName: 'sbom-bucket',
          kmsKeyArn: 'arn:aws:kms:us-east-1:123456789012:key/test-key',
        },
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(sbomExport.exportSbom).toHaveBeenCalledWith(
      'my-repo',
      'v1.0',
      'CYCLONEDX_1_4',
      'sbom-bucket',
      undefined,
      'arn:aws:kms:us-east-1:123456789012:key/test-key',
      expect.anything(),
    );
  });

  test('should skip SBOM export for BASIC scan type even when sbom is set', async () => {
    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'BASIC',
        sbom: {
          format: 'CYCLONEDX_1_4',
          bucketName: 'sbom-bucket',
        },
      },
    };

    await handler(event, mockContext, mockCallback);

    expect(sbomExport.exportSbom).not.toHaveBeenCalled();
  });

  test('should throw error when SBOM export fails', async () => {
    const mockEnhancedScanFindings: ecrScan.ScanFindings = {
      ...mockScanFindings,
      scanType: 'ENHANCED',
    };
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockEnhancedScanFindings);
    (sbomExport.exportSbom as jest.Mock).mockRejectedValue(new Error('SBOM export failed'));

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'ENHANCED',
        sbom: {
          format: 'CYCLONEDX_1_4',
          bucketName: 'sbom-bucket',
        },
      },
    };

    await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
      'SBOM export failed',
    );
  });

  test('should not call exportSbom when sbom is not set', async () => {
    await handler(baseEvent, mockContext, mockCallback);

    expect(sbomExport.exportSbom).not.toHaveBeenCalled();
  });

  test('should log enhanced findings instead of empty basic findings for Enhanced scanning', async () => {
    const enhancedFinding = {
      packageVulnerabilityDetails: { vulnerabilityId: 'CVE-2024-0001' },
      severity: 'HIGH',
      status: 'ACTIVE',
      title: 'Test vulnerability',
    };
    const mockEnhancedScanFindings: ecrScan.ScanFindings = {
      scanType: 'ENHANCED',
      status: 'ACTIVE',
      basicFindings: [],
      enhancedFindings: [enhancedFinding],
      severityCounts: { HIGH: 1 },
      rawResponse: {
        $metadata: {},
        imageScanFindings: {
          findings: [],
          findingSeverityCounts: {},
        },
      },
    };
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockEnhancedScanFindings);

    const event = {
      ...baseEvent,
      ResourceProperties: {
        ...baseEvent.ResourceProperties,
        scanType: 'ENHANCED',
      },
    };

    await handler(event, mockContext, mockCallback);

    const findingsLog = (console.log as jest.Mock).mock.calls.find(
      (call: unknown[]) => typeof call[0] === 'string' && call[0].includes('findings:'),
    );
    expect(findingsLog).toBeDefined();
    expect(findingsLog![0]).toContain('CVE-2024-0001');
  });

  describe('signature verification', () => {
    test('should call verifySignature before scan when signatureVerification is set', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockResolvedValue({
        verified: true,
        message: 'Signature verification succeeded',
      });

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'true',
          },
        },
      };

      await handler(event, mockContext, mockCallback);

      expect(signatureVerification.verifySignature).toHaveBeenCalledWith(
        'my-repo',
        'v1.0',
        expect.objectContaining({ type: 'NOTATION' }),
        expect.any(Object), // logger
      );
      // Scan should still run after successful verification
      expect(ecrScan.startAndWaitForScan).toHaveBeenCalled();
    });

    test('should not call verifySignature when signatureVerification is not set', async () => {
      await handler(baseEvent, mockContext, mockCallback);

      expect(signatureVerification.verifySignature).not.toHaveBeenCalled();
    });

    test('should throw error when signature verification fails', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockRejectedValue(
        new Error('Signature verification failed: no matching signatures'),
      );
      (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(false);

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'true',
          },
        },
      };

      await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
        'Signature verification failed',
      );
      // Scan should NOT run when verification fails
      expect(ecrScan.startAndWaitForScan).not.toHaveBeenCalled();
    });

    test('should suppress signature verification error during rollback', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockRejectedValue(
        new Error('Signature verification failed'),
      );
      (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(true);

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'true',
          },
        },
      };

      const result = await handler(event, mockContext, mockCallback);

      expect(result?.PhysicalResourceId).toBe('test-addr');
      expect(console.log).toHaveBeenCalledWith(
        expect.stringContaining('suppressing errors during rollback'),
      );
    });

    test('should send SNS notification when signature verification fails and vulnsTopicArn is set', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockRejectedValue(
        new Error('Signature verification failed'),
      );
      (cloudformationUtils.isRollbackInProgress as jest.Mock).mockResolvedValue(false);

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          vulnsTopicArn: 'arn:aws:sns:us-east-1:123456789012:test-topic',
          signatureVerification: {
            type: 'COSIGN',
            publicKey: '-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----',
            failOnUnsigned: 'true',
          },
        },
      };

      await expect(handler(event, mockContext, mockCallback)).rejects.toThrow(
        'Signature verification failed',
      );

      expect(snsNotification.sendVulnsNotification).toHaveBeenCalledWith(
        'arn:aws:sns:us-east-1:123456789012:test-topic',
        expect.stringContaining('Signature verification failed'),
        'my-repo:v1.0',
        expect.objectContaining({ type: 'default' }),
        expect.anything(),
      );
    });

    test('should run signature verification before scan (execution order)', async () => {
      const callOrder: string[] = [];

      (signatureVerification.verifySignature as jest.Mock).mockImplementation(async () => {
        callOrder.push('verifySignature');
        return { verified: true, message: 'ok' };
      });
      (ecrScan.startAndWaitForScan as jest.Mock).mockImplementation(async () => {
        callOrder.push('startAndWaitForScan');
        return mockScanFindings;
      });

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'true',
          },
        },
      };

      await handler(event, mockContext, mockCallback);

      expect(callOrder).toEqual(['verifySignature', 'startAndWaitForScan']);
    });

    test('should continue to scan when signature verification fails with failOnUnsigned=false', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockResolvedValue({
        verified: false,
        message: 'Signature verification failed: no matching signatures',
        verificationType: 'NOTATION',
        timestamp: '2024-01-01T00:00:00.000Z',
      });
      jest.spyOn(console, 'warn').mockImplementation();

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'false',
          },
        },
      };

      const result = await handler(event, mockContext, mockCallback);

      // Should log warning
      expect(console.warn).toHaveBeenCalledWith(
        expect.stringContaining('Signature verification failed for image: my-repo:v1.0'),
      );
      expect(console.warn).toHaveBeenCalledWith(
        expect.stringContaining('Continuing to scan despite unsigned image (failOnUnsigned=false)'),
      );

      // Should continue to scan
      expect(ecrScan.startAndWaitForScan).toHaveBeenCalled();

      // Should return successfully
      expect(result?.PhysicalResourceId).toBe('test-addr');
    });

    test('should send SNS notification when failOnUnsigned=false and verification fails', async () => {
      (signatureVerification.verifySignature as jest.Mock).mockResolvedValue({
        verified: false,
        message: 'Signature verification failed: no matching signatures',
        verificationType: 'NOTATION',
        timestamp: '2024-01-01T00:00:00.000Z',
      });
      jest.spyOn(console, 'warn').mockImplementation();

      const event = {
        ...baseEvent,
        ResourceProperties: {
          ...baseEvent.ResourceProperties,
          vulnsTopicArn: 'arn:aws:sns:us-east-1:123456789012:test-topic',
          signatureVerification: {
            type: 'NOTATION',
            trustedIdentities: ['arn:aws:signer:us-east-1:123456789012:/signing-profiles/MyProfile'],
            failOnUnsigned: 'false',
          },
        },
      };

      await handler(event, mockContext, mockCallback);

      expect(snsNotification.sendVulnsNotification).toHaveBeenCalledWith(
        'arn:aws:sns:us-east-1:123456789012:test-topic',
        expect.stringContaining('Signature verification failed for image: my-repo:v1.0'),
        'my-repo:v1.0',
        expect.objectContaining({ type: 'default' }),
        expect.anything(),
      );
    });
  });

  test('should log basic findings for Basic scanning', async () => {
    const basicFinding = {
      name: 'CVE-2024-0002',
      severity: 'CRITICAL' as const,
      uri: 'https://example.com',
    };
    const mockBasicScanFindings: ecrScan.ScanFindings = {
      scanType: 'BASIC',
      status: 'COMPLETE',
      basicFindings: [basicFinding],
      enhancedFindings: [],
      severityCounts: { CRITICAL: 1 },
      rawResponse: {
        $metadata: {},
        imageScanFindings: {
          findings: [basicFinding],
          findingSeverityCounts: { CRITICAL: 1 },
        },
      },
    };
    (ecrScan.startAndWaitForScan as jest.Mock).mockResolvedValue(mockBasicScanFindings);

    await handler(baseEvent, mockContext, mockCallback);

    const findingsLog = (console.log as jest.Mock).mock.calls.find(
      (call: unknown[]) => typeof call[0] === 'string' && call[0].includes('findings:'),
    );
    expect(findingsLog).toBeDefined();
    expect(findingsLog![0]).toContain('CVE-2024-0002');
  });
});
