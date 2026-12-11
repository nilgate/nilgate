import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import type { SummaryPort } from '@src/features/pr-report/application/publishGateReport.js';

function isNodeNotFound(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT';
}

async function assertSafeSummaryTarget(resolvedPath: string): Promise<void> {
  const parentDir = path.dirname(resolvedPath);
  const parentStat = await fs.lstat(parentDir);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new Error(`Từ chối ghi summary vào thư mục cha không an toàn hoặc symlink: ${parentDir}`);
  }
  try {
    const targetStat = await fs.lstat(resolvedPath);
    if (targetStat.isSymbolicLink() || !targetStat.isFile()) {
      throw new Error(`Từ chối ghi summary vào symlink hoặc tệp phi thường: ${resolvedPath}`);
    }
  } catch (err: unknown) {
    if (!isNodeNotFound(err)) {
      throw err;
    }
  }
}

// Hiện thực cổng SummaryPort ghi nối tiếp an toàn (chặn symlink, O_NOFOLLOW) vào $GITHUB_STEP_SUMMARY.
export class StepSummaryWriter implements SummaryPort {
  private readonly summaryFilePath: string;

  constructor(summaryFilePath: string) {
    const trimmed = summaryFilePath.trim();
    if (!trimmed || trimmed.includes('\0')) {
      throw new Error('Đường dẫn tệp GITHUB_STEP_SUMMARY không hợp lệ hoặc chứa ký tự rỗng/NUL');
    }
    this.summaryFilePath = trimmed;
  }

  async appendSummary(markdown: string): Promise<number> {
    const resolved = path.resolve(this.summaryFilePath);
    await assertSafeSummaryTarget(resolved);
    const flags =
      fsConstants.O_WRONLY |
      fsConstants.O_CREAT |
      fsConstants.O_APPEND |
      (fsConstants.O_NOFOLLOW ?? 0);
    const bytes = Buffer.byteLength(markdown, 'utf8');
    const fh = await fs.open(resolved, flags, 0o600);
    try {
      await fh.writeFile(markdown, 'utf8');
    } finally {
      await fh.close();
    }
    return bytes;
  }
}
