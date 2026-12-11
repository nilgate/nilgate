import { describe, expect, it } from 'vitest';
import {
  assertGateExitCode,
  buildCommentMarker,
  computeTargetMarkerHash,
  ensureCommentMarker,
  findStickyCommentId,
  isReadOnlyForkError,
  prependForkFallbackBanner,
} from '@src/features/pr-report/domain/commentMarker.js';

describe('commentMarker: tính dấu neo SHA-256 khớp Go TargetMarkerHash', () => {
  it('tính đúng 16 ký tự hex cho db, default khi rỗng và đường dẫn monorepo', () => {
    expect(computeTargetMarkerHash('db')).toBe('7bdc25d1694ef984');
    expect(computeTargetMarkerHash('')).toBe('37a8eec1ce19687d');
    expect(computeTargetMarkerHash('   ')).toBe('37a8eec1ce19687d');
    expect(computeTargetMarkerHash('packages/api')).toBe('13eb6eb8c178e72b');
    expect(buildCommentMarker('db')).toBe('<!-- nilgate-report:id=7bdc25d1694ef984 -->');
  });

  it('vô hiệu hóa mọi ký tự tiêm HTML comment từ targetKey bằng hàm băm hex', () => {
    const marker = buildCommentMarker('db --><script>alert(1)</script>');
    expect(marker).toMatch(/^<!-- nilgate-report:id=[0-9a-f]{16} -->$/);
    expect(marker).not.toContain('<script>');
  });
});

describe('commentMarker: chống chèn trùng dấu neo và tìm bình luận ghim', () => {
  it('chèn dấu neo nếu chưa có và không chèn trùng nếu Markdown từ Go CLI đã có sẵn', () => {
    const marker = buildCommentMarker('db');
    expect(ensureCommentMarker('### Report\nPASS   ', 'db')).toBe(`${marker}\n### Report\nPASS\n`);
    const fromGoCli = `${marker}\n### [PASS] nilgate\n`;
    expect(ensureCommentMarker(fromGoCli, 'db')).toBe(`${marker}\n### [PASS] nilgate\n`);
  });

  it('tìm đúng id bình luận ghim khớp targetKey và bỏ qua targetKey khác', () => {
    const comments = [
      { id: 10, body: 'bình luận thường của reviewer' },
      { id: 21, body: `${buildCommentMarker('packages/api')}\n### API` },
      { id: 35, body: `${buildCommentMarker('db')}\n### DB cũ` },
    ];
    expect(findStickyCommentId(comments, 'db')).toBe(35);
    expect(findStickyCommentId(comments, 'packages/api')).toBe(21);
    expect(findStickyCommentId(comments, 'other')).toBeNull();
  });
});

describe('commentMarker: nhận diện lỗi Fork PR 403, banner hạ cấp và kiểm mã thoát', () => {
  it('nhận diện chính xác HTTP 403 / integration permission và không nuốt nhầm 401/404/500', () => {
    expect(isReadOnlyForkError({ status: 403 })).toBe(true);
    expect(isReadOnlyForkError({ statusCode: 403 })).toBe(true);
    expect(isReadOnlyForkError(new Error('Resource not accessible by integration'))).toBe(true);
    expect(isReadOnlyForkError(new Error('GitHub API HTTP 403 Forbidden'))).toBe(true);
    expect(isReadOnlyForkError(new Error('Missing pull-requests: write permission'))).toBe(true);
    expect(isReadOnlyForkError({ status: 500, message: 'Internal Server Error' })).toBe(false);
    expect(isReadOnlyForkError({ status: 401 })).toBe(false);
    expect(isReadOnlyForkError(new Error('network timeout'))).toBe(false);
    expect(isReadOnlyForkError(null)).toBe(false);
  });

  it('chèn banner Fork PR ngay sau dòng dấu neo và giữ nguyên Markdown đã mã hóa', () => {
    const marker = buildCommentMarker('db');
    const out = prependForkFallbackBanner(`${marker}\n### [FAIL] nilgate\n`);
    expect(out).toBe(
      `${marker}\n> **Note:** Read-only fork PR: report emitted to Step Summary.\n\n### [FAIL] nilgate\n`,
    );
    const noMarkerOut = prependForkFallbackBanner('### [PASS] nilgate\n');
    expect(noMarkerOut).toBe(
      '> **Note:** Read-only fork PR: report emitted to Step Summary.\n\n### [PASS] nilgate\n',
    );
  });

  it('chỉ chấp nhận mã thoát hợp lệ 0|1|2|3 và từ chối mọi mã ngoài tập', () => {
    for (const code of [0, 1, 2, 3] as const) {
      expect(assertGateExitCode(code)).toBe(code);
    }
    for (const bad of [-1, 4, 1.5, Number.NaN]) {
      expect(() => assertGateExitCode(bad)).toThrow();
    }
  });
});
