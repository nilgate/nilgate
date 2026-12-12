import {
  assertGateExitCode,
  buildCommentMarker,
  ensureCommentMarker,
  findStickyCommentId,
  isReadOnlyForkError,
  prependForkFallbackBanner,
  type GateExitCode,
} from '@src/features/pr-report/domain/commentMarker.js';
import { PUBLISH_CHANNELS, type PublishChannel } from '@src/shared/enums/publishChannel.js';

export interface ExistingPrComment {
  id: number;
  body: string;
}

export interface PrCommentPort {
  listComments(pullNumber: number): Promise<ReadonlyArray<ExistingPrComment>>;
  createComment(pullNumber: number, body: string): Promise<{ id: number }>;
  updateComment(commentId: number, body: string): Promise<{ id: number }>;
}

export interface SummaryPort {
  appendSummary(markdown: string): Promise<number>;
}

export interface PublishGateReportPorts {
  summaryPort: SummaryPort;
  prCommentPort?: PrCommentPort;
}

export interface PublishGateReportInput {
  targetKey: string;
  markdownBody: string;
  exitCode: number;
  pullNumber?: number;
  hasGithubToken?: boolean;
}

export interface PublishResult {
  channel: PublishChannel;
  marker: string;
  preservedExitCode: GateExitCode;
  bytesWritten: number;
  commentId?: number;
  commentAction?: 'created' | 'updated';
}

async function emitStepSummary(
  summaryPort: SummaryPort,
  channel: PublishChannel,
  marker: string,
  body: string,
  preservedExitCode: GateExitCode,
): Promise<PublishResult> {
  const bytesWritten = await summaryPort.appendSummary(body);
  return { channel, marker, preservedExitCode, bytesWritten };
}

async function upsertPrComment(
  prPort: PrCommentPort,
  pullNumber: number,
  targetKey: string,
  marker: string,
  markedBody: string,
  preservedExitCode: GateExitCode,
): Promise<PublishResult> {
  const comments = await prPort.listComments(pullNumber);
  const existingId = findStickyCommentId(comments, targetKey);
  const bytesWritten = Buffer.byteLength(markedBody, 'utf8');
  if (existingId !== null) {
    const updated = await prPort.updateComment(existingId, markedBody);
    return {
      channel: PUBLISH_CHANNELS.PR_COMMENT,
      marker,
      preservedExitCode,
      bytesWritten,
      commentId: updated.id,
      commentAction: 'updated',
    };
  }
  const created = await prPort.createComment(pullNumber, markedBody);
  return {
    channel: PUBLISH_CHANNELS.PR_COMMENT,
    marker,
    preservedExitCode,
    bytesWritten,
    commentId: created.id,
    commentAction: 'created',
  };
}

// Use case phát hành báo cáo Gate: ghim/cập nhật bình luận PR, tự hạ cấp Step Summary khi Fork PR 403 và bảo toàn exitCode (BR-011).
export async function publishGateReport(
  ports: PublishGateReportPorts,
  input: PublishGateReportInput,
): Promise<PublishResult> {
  const preservedExitCode = assertGateExitCode(input.exitCode);
  const marker = buildCommentMarker(input.targetKey);
  const markedBody = ensureCommentMarker(input.markdownBody, input.targetKey);

  if (input.pullNumber === undefined || input.pullNumber <= 0) {
    return emitStepSummary(
      ports.summaryPort,
      PUBLISH_CHANNELS.STEP_SUMMARY,
      marker,
      markedBody,
      preservedExitCode,
    );
  }
  if (!ports.prCommentPort || input.hasGithubToken === false) {
    return emitStepSummary(
      ports.summaryPort,
      PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK,
      marker,
      prependForkFallbackBanner(markedBody),
      preservedExitCode,
    );
  }
  try {
    return await upsertPrComment(
      ports.prCommentPort,
      input.pullNumber,
      input.targetKey,
      marker,
      markedBody,
      preservedExitCode,
    );
  } catch (err: unknown) {
    if (!isReadOnlyForkError(err)) {
      throw err;
    }
    return emitStepSummary(
      ports.summaryPort,
      PUBLISH_CHANNELS.STEP_SUMMARY_FALLBACK,
      marker,
      prependForkFallbackBanner(markedBody),
      preservedExitCode,
    );
  }
}
