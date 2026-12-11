// Danh sách kênh phát hành báo cáo hợp lệ dùng union as const (cấm TS enum).
export const PUBLISH_CHANNELS = {
  PR_COMMENT: 'pr_comment',
  STEP_SUMMARY: 'step_summary',
} as const;

export type PublishChannel = (typeof PUBLISH_CHANNELS)[keyof typeof PUBLISH_CHANNELS];
