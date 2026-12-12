import { createHash } from 'node:crypto';
import {
  COMMENT_MARKER_PREFIX,
  COMMENT_MARKER_SUFFIX,
} from '@src/shared/constants/commentMarker.js';

export type GateExitCode = 0 | 1 | 2 | 3;

const FORK_FALLBACK_BANNER = '> **Note:** Read-only fork PR: report emitted to Step Summary.';
const FORK_403_PATTERN =
  /\bHTTP\s*403\b|resource not accessible by integration|pull-requests:\s*write/i;

// Tính mã băm SHA-256 16 ký tự hex khớp 100% với report.TargetMarkerHash của Go CLI.
export function computeTargetMarkerHash(targetKey: string): string {
  const normalized = targetKey.trim() === '' ? 'default' : targetKey.trim();
  return createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 16);
}

// Xây dựng dấu neo HTML duy nhất cho từng targetKey monorepo (chống tiêm HTML comment).
export function buildCommentMarker(targetKey: string): string {
  return `${COMMENT_MARKER_PREFIX}id=${computeTargetMarkerHash(targetKey)}${COMMENT_MARKER_SUFFIX}`;
}

// Bảo đảm nội dung Markdown chứa đúng 1 dấu neo cho targetKey mà không chèn trùng khi Go CLI đã gắn sẵn.
export function ensureCommentMarker(markdownBody: string, targetKey: string): string {
  const marker = buildCommentMarker(targetKey);
  const trimmed = markdownBody.trimEnd();
  if (trimmed.includes(marker)) {
    return `${trimmed}\n`;
  }
  return `${marker}\n${trimmed}\n`;
}

// Tìm mã bình luận PR cũ khớp dấu neo của targetKey để cập nhật tại chỗ thay vì tạo trùng lặp.
export function findStickyCommentId(
  comments: ReadonlyArray<{ id: number; body: string }>,
  targetKey: string,
): number | null {
  const marker = buildCommentMarker(targetKey);
  const found = comments.find((comment) => comment.body.includes(marker));
  return found ? found.id : null;
}

// Nhận diện lỗi HTTP 403 / thiếu quyền ghi PR trên Fork PR chỉ-đọc (không nuốt lỗi 401/404/5xx).
export function isReadOnlyForkError(error: unknown): boolean {
  if (error === null || typeof error !== 'object') {
    return false;
  }
  const candidate = error as { status?: unknown; statusCode?: unknown; message?: unknown };
  if (candidate.status === 403 || candidate.statusCode === 403) {
    return true;
  }
  return typeof candidate.message === 'string' && FORK_403_PATTERN.test(candidate.message);
}

// Chèn ghi chú chuẩn khi hạ cấp Fork PR chỉ-đọc sang $GITHUB_STEP_SUMMARY (09-design-criteria §5).
export function prependForkFallbackBanner(markedMarkdown: string): string {
  const normalized = `${markedMarkdown.trimEnd()}\n`;
  if (!normalized.startsWith(COMMENT_MARKER_PREFIX)) {
    return `${FORK_FALLBACK_BANNER}\n\n${normalized}`;
  }
  const newlineIdx = normalized.indexOf('\n');
  if (newlineIdx === -1) {
    return `${normalized}${FORK_FALLBACK_BANNER}\n`;
  }
  const markerLine = normalized.slice(0, newlineIdx);
  const rest = normalized.slice(newlineIdx + 1).replace(/^\n+/, '');
  return `${markerLine}\n${FORK_FALLBACK_BANNER}\n\n${rest}`;
}

// Khẳng định mã thoát Gate hợp lệ trong tập 0|1|2|3 theo BR-001/BR-011.
export function assertGateExitCode(code: number): GateExitCode {
  if (code === 0 || code === 1 || code === 2 || code === 3) {
    return code;
  }
  throw new Error(`Mã thoát Gate không hợp lệ: ${String(code)} (chỉ chấp nhận 0, 1, 2 hoặc 3)`);
}
