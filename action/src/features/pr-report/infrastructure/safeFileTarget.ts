import { constants as fsConstants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';

function isNodeNotFound(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT';
}

// Kiểm tra đường dẫn tệp hợp lệ (khác rỗng và không chứa ký tự NUL).
export function assertSafeFilePath(rawPath: string, label: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.includes('\0')) {
    throw new Error(`Đường dẫn tệp ${label} không hợp lệ hoặc chứa ký tự rỗng/NUL`);
  }
  return trimmed;
}

async function assertSafeTargetNotSymlink(resolvedPath: string, label: string): Promise<void> {
  const parentDir = path.dirname(resolvedPath);
  const parentStat = await fs.lstat(parentDir);
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
    throw new Error(
      `Từ chối ghi ${label} vào thư mục cha không an toàn hoặc symlink: ${parentDir}`,
    );
  }
  try {
    const targetStat = await fs.lstat(resolvedPath);
    if (targetStat.isSymbolicLink() || !targetStat.isFile()) {
      throw new Error(`Từ chối ghi ${label} vào symlink hoặc tệp phi thường: ${resolvedPath}`);
    }
  } catch (err: unknown) {
    if (!isNodeNotFound(err)) {
      throw err;
    }
  }
}

// Ghi nối tiếp văn bản UTF-8 an toàn (chặn symlink nút lá/thư mục cha, cờ O_NOFOLLOW, quyền 0o600).
export async function appendTextSafely(
  targetPath: string,
  content: string,
  label: string,
): Promise<number> {
  const safePath = assertSafeFilePath(targetPath, label);
  const resolved = path.resolve(safePath);
  await assertSafeTargetNotSymlink(resolved, label);
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_APPEND |
    (fsConstants.O_NOFOLLOW ?? 0);
  const bytes = Buffer.byteLength(content, 'utf8');
  const fh = await fs.open(resolved, flags, 0o600);
  try {
    await fh.writeFile(content, 'utf8');
  } finally {
    await fh.close();
  }
  return bytes;
}

const UNSAFE_OUTPUT_CHARS = /[\r\n\0]/;

// Ghi cặp key=value vào $GITHUB_OUTPUT an toàn (chặn tiêm dòng mới \r/\n và chặn symlink).
export async function writeKeyValueOutputsSafely(
  outputPath: string,
  entries: Readonly<Record<string, string>>,
): Promise<void> {
  const lines: string[] = [];
  for (const [key, value] of Object.entries(entries)) {
    if (
      !key ||
      UNSAFE_OUTPUT_CHARS.test(key) ||
      key.includes('=') ||
      UNSAFE_OUTPUT_CHARS.test(value)
    ) {
      throw new Error(
        `Cặp đầu ra GITHUB_OUTPUT chứa ký tự điều khiển không an toàn cho khóa "${key}"`,
      );
    }
    lines.push(`${key}=${value}\n`);
  }
  if (lines.length === 0) {
    return;
  }
  await appendTextSafely(outputPath, lines.join(''), 'GITHUB_OUTPUT');
}
