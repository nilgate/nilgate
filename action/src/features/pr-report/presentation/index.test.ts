import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { StepSummaryWriter } from '@src/features/pr-report/infrastructure/stepSummaryWriter.js';
import { runAction } from '@src/features/pr-report/presentation/index.js';
import { PUBLISH_CHANNELS } from '@src/shared/enums/publishChannel.js';

describe('StepSummaryWriter và runAction', () => {
  it('từ chối đường dẫn tệp summary rỗng hoặc chứa ký tự NUL', () => {
    expect(() => new StepSummaryWriter('   ')).toThrow();
    expect(() => new StepSummaryWriter('/tmp/bad\0summary.md')).toThrow();
  });

  it('ghi báo cáo kèm dấu neo SHA-256 khớp Go CLI xuống tệp summary thật qua runAction', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-summary-'));
    const summaryPath = path.join(tmpDir, 'summary.md');
    try {
      const result = await runAction({
        targetKey: 'db',
        markdownBody: '### Kết quả kiểm chứng\nPASS',
        summaryFilePath: summaryPath,
        exitCode: 0,
      });
      const written = await fs.readFile(summaryPath, 'utf8');
      expect(result.channel).toBe(PUBLISH_CHANNELS.STEP_SUMMARY);
      expect(result.preservedExitCode).toBe(0);
      expect(written).toBe(
        '<!-- nilgate-report:id=7bdc25d1694ef984 -->\n### Kết quả kiểm chứng\nPASS\n',
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('từ chối ghi summary qua symlink nút lá hoặc symlink thư mục cha và bảo toàn tệp gốc', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-summary-sym-'));
    const victimFile = path.join(tmpDir, 'victim.txt');
    const leafLink = path.join(tmpDir, 'leaf-link.md');
    const realDir = path.join(tmpDir, 'real-dir');
    const parentLink = path.join(tmpDir, 'parent-link');
    try {
      await fs.writeFile(victimFile, 'ORIGINAL', 'utf8');
      await fs.symlink(victimFile, leafLink);
      await fs.mkdir(realDir, { recursive: true });
      await fs.symlink(realDir, parentLink);

      await expect(
        runAction({ targetKey: 'db', markdownBody: 'BAD', summaryFilePath: leafLink }),
      ).rejects.toThrow(/symlink/i);
      await expect(
        runAction({
          targetKey: 'db',
          markdownBody: 'BAD',
          summaryFilePath: path.join(parentLink, 'out.md'),
        }),
      ).rejects.toThrow(/symlink/i);
      expect(await fs.readFile(victimFile, 'utf8')).toBe('ORIGINAL');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
