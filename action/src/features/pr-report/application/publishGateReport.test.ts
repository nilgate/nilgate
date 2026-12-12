import { describe, expect, it, vi } from 'vitest';
import {
  publishGateReport,
  type ExistingPrComment,
  type PrCommentPort,
  type SummaryPort,
} from '@src/features/pr-report/application/publishGateReport.js';
import { buildCommentMarker } from '@src/features/pr-report/domain/commentMarker.js';
import { PUBLISH_CHANNELS } from '@src/shared/enums/publishChannel.js';

function createMemorySummary(): { port: SummaryPort; payloads: string[] } {
  const payloads: string[] = [];
  return {
    payloads,
    port: {
      appendSummary: async (markdown: string) => {
        payloads.push(markdown);
        return Buffer.byteLength(markdown, 'utf8');
      },
    },
  };
}

function createFakePrPort(existing: ExistingPrComment[]): {
  port: PrCommentPort;
  listComments: ReturnType<typeof vi.fn>;
  createComment: ReturnType<typeof vi.fn>;
  updateComment: ReturnType<typeof vi.fn>;
} {
  const listComments = vi.fn(async () => existing);
  const createComment = vi.fn(async () => ({ id: 901 }));
  const updateComment = vi.fn(async (id: number) => ({ id }));
  return {
    listComments,
    createComment,
    updateComment,
    port: { listComments, createComment, updateComment },
  };
}

describe('publishGateReport: nhánh tạo mới và cập nhật bình luận PR ghim', () => {
  it('cập nhật bình luận cũ khi đã tồn tại dấu neo khớp targetKey và không chèn trùng marker', async () => {
    const marker = buildCommentMarker('db');
    const summary = createMemorySummary();
    const pr = createFakePrPort([{ id: 77, body: `${marker}\n### Cũ` }]);

    const res = await publishGateReport(
      { summaryPort: summary.port, prCommentPort: pr.port },
      { targetKey: 'db', markdownBody: `${marker}\n### Mới`, exitCode: 1, pullNumber: 42 },
    );

    expect(res.channel).toBe(PUBLISH_CHANNELS.PR_COMMENT);
    expect(res.commentAction).toBe('updated');
    expect(res.commentId).toBe(77);
    expect(res.preservedExitCode).toBe(1);
    expect(pr.updateComment).toHaveBeenCalledWith(77, `${marker}\n### Mới\n`);
    expect(pr.createComment).not.toHaveBeenCalled();
    expect(summary.payloads).toHaveLength(0);
  });

  it('tạo bình luận mới khi chưa có dấu neo khớp trên PR', async () => {
    const marker = buildCommentMarker('packages/api');
    const summary = createMemorySummary();
    const pr = createFakePrPort([{ id: 12, body: 'bình luận khác' }]);

    const res = await publishGateReport(
      { summaryPort: summary.port, prCommentPort: pr.port },
      { targetKey: 'packages/api', markdownBody: '### PASS', exitCode: 0, pullNumber: 15 },
    );

    expect(res.channel).toBe(PUBLISH_CHANNELS.PR_COMMENT);
    expect(res.commentAction).toBe('created');
    expect(res.commentId).toBe(901);
    expect(res.preservedExitCode).toBe(0);
    expect(pr.createComment).toHaveBeenCalledWith(15, `${marker}\n### PASS\n`);
  });
});

describe('publishGateReport: nhánh hạ cấp Fork PR 403 và bảo toàn exitCode (BR-011)', () => {
  it('hạ cấp sang Step Summary kèm banner khi gặp HTTP 403 và giữ nguyên cả 4 mã thoát 0|1|2|3', async () => {
    for (const exitCode of [0, 1, 2, 3] as const) {
      const summary = createMemorySummary();
      const pr = createFakePrPort([]);
      pr.createComment.mockRejectedValueOnce(
        Object.assign(new Error('Forbidden'), { status: 403 }),
      );

      const res = await publishGateReport(
        { summaryPort: summary.port, prCommentPort: pr.port },
        { targetKey: 'db', markdownBody: '### Report', exitCode, pullNumber: 88 },
      );

      expect(res.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK);
      expect(res.preservedExitCode).toBe(exitCode);
      expect(summary.payloads[0]).toContain('Read-only fork PR: report emitted to Step Summary.');
    }
  });

  it('hạ cấp sang Step Summary khi listComments hoặc updateComment trả lỗi integration 403', async () => {
    const marker = buildCommentMarker('db');
    const summaryList = createMemorySummary();
    const prList = createFakePrPort([]);
    prList.listComments.mockRejectedValueOnce(new Error('Resource not accessible by integration'));
    const res1 = await publishGateReport(
      { summaryPort: summaryList.port, prCommentPort: prList.port },
      { targetKey: 'db', markdownBody: '### A', exitCode: 3, pullNumber: 9 },
    );
    expect(res1.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK);
    expect(res1.preservedExitCode).toBe(3);

    const summaryUpd = createMemorySummary();
    const prUpd = createFakePrPort([{ id: 55, body: `${marker}\nold` }]);
    prUpd.updateComment.mockRejectedValueOnce({ statusCode: 403 });
    const res2 = await publishGateReport(
      { summaryPort: summaryUpd.port, prCommentPort: prUpd.port },
      { targetKey: 'db', markdownBody: '### B', exitCode: 2, pullNumber: 9 },
    );
    expect(res2.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK);
    expect(res2.preservedExitCode).toBe(2);
  });
});

describe('publishGateReport: nhánh không có PR/token, lỗi 5xx và exitCode không hợp lệ', () => {
  it('ghi thẳng Step Summary khi không có pullNumber và fallback khi thiếu token trên PR', async () => {
    const s1 = createMemorySummary();
    const r1 = await publishGateReport(
      { summaryPort: s1.port },
      { targetKey: 'db', markdownBody: '### Push', exitCode: 0 },
    );
    expect(r1.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY);
    expect(s1.payloads[0]).not.toContain('Read-only fork PR');

    const s2 = createMemorySummary();
    const pr = createFakePrPort([]);
    const r2 = await publishGateReport(
      { summaryPort: s2.port, prCommentPort: pr.port },
      {
        targetKey: 'db',
        markdownBody: '### Fork',
        exitCode: 1,
        pullNumber: 7,
        hasGithubToken: false,
      },
    );
    expect(r2.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK);
    expect(r2.preservedExitCode).toBe(1);
    expect(pr.listComments).not.toHaveBeenCalled();
    expect(s2.payloads[0]).toContain('Read-only fork PR: report emitted to Step Summary.');
  });

  it('ném lại lỗi hạ tầng khác 403 (500/401/timeout) và từ chối mã thoát sai', async () => {
    const summary = createMemorySummary();
    const pr = createFakePrPort([]);
    pr.listComments.mockRejectedValueOnce(Object.assign(new Error('Server down'), { status: 500 }));

    await expect(
      publishGateReport(
        { summaryPort: summary.port, prCommentPort: pr.port },
        { targetKey: 'db', markdownBody: '### Fail', exitCode: 1, pullNumber: 5 },
      ),
    ).rejects.toThrow('Server down');
    expect(summary.payloads).toHaveLength(0);

    await expect(
      publishGateReport(
        { summaryPort: summary.port },
        { targetKey: 'db', markdownBody: '### Bad', exitCode: 99 },
      ),
    ).rejects.toThrow();
  });
});
