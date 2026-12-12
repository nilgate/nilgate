import type { SummaryPort } from '@src/features/pr-report/application/publishGateReport.js';
import {
  appendTextSafely,
  assertSafeFilePath,
} from '@src/features/pr-report/infrastructure/safeFileTarget.js';

// Hiện thực cổng SummaryPort ghi nối tiếp an toàn (chặn symlink, O_NOFOLLOW) vào $GITHUB_STEP_SUMMARY.
export class StepSummaryWriter implements SummaryPort {
  private readonly summaryFilePath: string;

  constructor(summaryFilePath: string) {
    this.summaryFilePath = assertSafeFilePath(summaryFilePath, 'GITHUB_STEP_SUMMARY');
  }

  async appendSummary(markdown: string): Promise<number> {
    return appendTextSafely(this.summaryFilePath, markdown, 'GITHUB_STEP_SUMMARY');
  }
}
