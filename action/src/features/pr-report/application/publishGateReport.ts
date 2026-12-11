import { buildReportMarker } from '@src/features/pr-report/domain/reportMarker.js';
import { PUBLISH_CHANNELS, type PublishChannel } from '@src/shared/enums/publishChannel.js';

export interface SummaryPort {
  appendSummary(markdown: string): Promise<number>;
}

export interface PublishGateReportInput {
  group: string;
  markdownBody: string;
}

export interface PublishResult {
  channel: PublishChannel;
  marker: string;
  bytesWritten: number;
}

// Use case phát hành báo cáo Gate thông qua cổng SummaryPort (không phụ thuộc hạ tầng).
export async function publishGateReport(
  port: SummaryPort,
  input: PublishGateReportInput,
): Promise<PublishResult> {
  const marker = buildReportMarker(input.group);
  const payload = `${marker}\n${input.markdownBody.trimEnd()}\n`;
  const bytesWritten = await port.appendSummary(payload);
  return {
    channel: PUBLISH_CHANNELS.STEP_SUMMARY,
    marker,
    bytesWritten,
  };
}
