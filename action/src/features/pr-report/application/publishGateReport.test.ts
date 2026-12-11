import { describe, expect, it } from 'vitest';
import {
  publishGateReport,
  type SummaryPort,
} from '@src/features/pr-report/application/publishGateReport.js';
import { PUBLISH_CHANNELS } from '@src/shared/enums/publishChannel.js';

describe('publishGateReport', () => {
  it('gắn dấu neo bình luận và ghi nội dung qua cổng SummaryPort giả lập', async () => {
    const written: string[] = [];
    const fakePort: SummaryPort = {
      async appendSummary(markdown: string): Promise<number> {
        written.push(markdown);
        return Buffer.byteLength(markdown, 'utf8');
      },
    };

    const result = await publishGateReport(fakePort, {
      group: 'db',
      markdownBody: '## NilGate DB Gate\nPASS',
    });

    expect(result.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY);
    expect(result.marker).toBe('<!-- nilgate-report:db -->');
    expect(result.bytesWritten).toBeGreaterThan(0);
    expect(written).toEqual(['<!-- nilgate-report:db -->\n## NilGate DB Gate\nPASS\n']);
  });
});
