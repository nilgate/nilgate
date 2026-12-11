import {
  publishGateReport,
  type ExistingPrComment,
  type PrCommentPort,
  type PublishResult,
} from '@src/features/pr-report/application/publishGateReport.js';
import {
  computeTargetMarkerHash,
  type GateExitCode,
} from '@src/features/pr-report/domain/commentMarker.js';
import { StepSummaryWriter } from '@src/features/pr-report/infrastructure/stepSummaryWriter.js';

export type { ExistingPrComment, GateExitCode, PrCommentPort, PublishResult };
export { computeTargetMarkerHash };

export interface RunActionInput {
  targetKey: string;
  markdownBody: string;
  summaryFilePath: string;
  exitCode?: number;
  pullNumber?: number;
  hasGithubToken?: boolean;
  prCommentPort?: PrCommentPort;
}

// Điểm lắp ráp mỏng tầng presentation nối hạ tầng StepSummaryWriter và PrCommentPort vào publishGateReport.
export async function runAction(input: RunActionInput): Promise<PublishResult> {
  const summaryPort = new StepSummaryWriter(input.summaryFilePath);
  const ports = input.prCommentPort
    ? { summaryPort, prCommentPort: input.prCommentPort }
    : { summaryPort };
  return publishGateReport(ports, {
    targetKey: input.targetKey,
    markdownBody: input.markdownBody,
    exitCode: input.exitCode ?? 0,
    ...(input.pullNumber !== undefined ? { pullNumber: input.pullNumber } : {}),
    ...(input.hasGithubToken !== undefined ? { hasGithubToken: input.hasGithubToken } : {}),
  });
}
