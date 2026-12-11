import {
  COMMENT_MARKER_PREFIX,
  COMMENT_MARKER_SUFFIX,
} from '@src/shared/constants/commentMarker.js';

const GROUP_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

// Xây dựng dấu neo bình luận duy nhất theo nhóm kiểm chứng (thuần khiết, không IO).
export function buildReportMarker(group: string): string {
  const normalized = group.trim();
  if (!GROUP_PATTERN.test(normalized)) {
    throw new Error(`Tên nhóm kiểm chứng không hợp lệ: "${group}"`);
  }
  return `${COMMENT_MARKER_PREFIX}${normalized}${COMMENT_MARKER_SUFFIX}`;
}
