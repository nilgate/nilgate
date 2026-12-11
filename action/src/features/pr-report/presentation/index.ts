import {
  publishGateReport,
  type PublishResult,
} from '@src/features/pr-report/application/publishGateReport.js';
import { StepSummaryWriter } from '@src/features/pr-report/infrastructure/stepSummaryWriter.js';

export interface RunActionInput {
  group: string;
  markdownBody: string;
  summaryFilePath: string;
}

// Điểm lắp ráp mỏng tầng presentation nối hạ tầng StepSummaryWriter vào use case publishGateReport.
export async function runAction(input: RunActionInput): Promise<PublishResult> {
  const writer = new StepSummaryWriter(input.summaryFilePath);
  return publishGateReport(writer, {
    group: input.group,
    markdownBody: input.markdownBody,
  });
}
