import { describe, expect, it } from 'vitest';
import { buildReportMarker } from '@src/features/pr-report/domain/reportMarker.js';

describe('buildReportMarker', () => {
  it('tạo dấu neo HTML chuẩn cho tên nhóm hợp lệ', () => {
    expect(buildReportMarker('db')).toBe('<!-- nilgate-report:db -->');
    expect(buildReportMarker('  db-stage1  ')).toBe('<!-- nilgate-report:db-stage1 -->');
  });

  it('từ chối tên nhóm rỗng, chứa khoảng trắng hoặc ký tự nguy hiểm', () => {
    for (const bad of ['', 'DB', 'db/prod', 'db --> <script>', '-db']) {
      expect(() => buildReportMarker(bad)).toThrow();
    }
  });
});
