import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  publishGateReport,
  type ExistingPrComment,
  type PrCommentPort,
  type PublishResult,
} from '@src/features/pr-report/application/publishGateReport.js';
import {
  computeTargetMarkerHash,
  type GateExitCode,
} from '@src/features/pr-report/domain/commentMarker.js';
import { GitHubCommentClient } from '@src/features/pr-report/infrastructure/githubClient.js';
import {
  runNilgateCheck,
  type NilgateRunInput,
} from '@src/features/pr-report/infrastructure/nilgateRunner.js';
import {
  checkGitFetchDepth,
  resolveDefaultDiffBase,
  verifySquawkCache,
} from '@src/features/pr-report/infrastructure/preflight.js';
import { writeKeyValueOutputsSafely } from '@src/features/pr-report/infrastructure/safeFileTarget.js';
import { StepSummaryWriter } from '@src/features/pr-report/infrastructure/stepSummaryWriter.js';

export type { ExistingPrComment, GateExitCode, PrCommentPort, PublishResult };
export { computeTargetMarkerHash };

export interface RunActionInput {
  targetKey: string;
  markdownBody: string;
  summaryFilePath: string;
  exitCode?: number;
  pullNumber?: number;
  hasGithubToken?: boolean;
  prCommentPort?: PrCommentPort;
}

// Điểm lắp ráp mỏng tầng presentation nối hạ tầng StepSummaryWriter và PrCommentPort vào publishGateReport.
export async function runAction(input: RunActionInput): Promise<PublishResult> {
  const summaryPort = new StepSummaryWriter(input.summaryFilePath);
  const ports = input.prCommentPort
    ? { summaryPort, prCommentPort: input.prCommentPort }
    : { summaryPort };
  return publishGateReport(ports, {
    targetKey: input.targetKey,
    markdownBody: input.markdownBody,
    exitCode: input.exitCode ?? 0,
    ...(input.pullNumber !== undefined ? { pullNumber: input.pullNumber } : {}),
    ...(input.hasGithubToken !== undefined ? { hasGithubToken: input.hasGithubToken } : {}),
  });
}

async function readPullNumberFromEvent(eventPath: string | undefined): Promise<number | undefined> {
  if (!eventPath || !eventPath.trim()) {
    return undefined;
  }
  try {
    const raw = await fs.readFile(eventPath, 'utf8');
    const parsed = JSON.parse(raw) as { pull_request?: { number?: unknown } };
    const num = parsed.pull_request?.number;
    return typeof num === 'number' && Number.isInteger(num) && num > 0 ? num : undefined;
  } catch {
    return undefined;
  }
}

function envStr(env: NodeJS.ProcessEnv, key: string): string | undefined {
  const value = env[key]?.trim();
  return value ? value : undefined;
}

function buildRunInputFromEnv(env: NodeJS.ProcessEnv): NilgateRunInput {
  const workDir = envStr(env, 'INPUT_WORKING_DIRECTORY') ?? '.';
  const policyBase = envStr(env, 'INPUT_POLICY_BASE');
  const diffBase =
    envStr(env, 'INPUT_BASE') ?? resolveDefaultDiffBase(workDir, envStr(env, 'GITHUB_BASE_REF'));
  const configPath = envStr(env, 'INPUT_CONFIG_PATH') ?? envStr(env, 'INPUT_CONFIG');
  const runnerTemp = envStr(env, 'RUNNER_TEMP');
  const squawkCacheDir = envStr(env, 'INPUT_SQUAWK_CACHE_DIR');
  return {
    binaryPath: envStr(env, 'INPUT_BINARY_PATH') ?? 'nilgate',
    workDir,
    targetKey: envStr(env, 'INPUT_TARGET') ?? 'db',
    lang: envStr(env, 'INPUT_LANG') ?? 'en',
    ...(policyBase ? { policyBase } : {}),
    ...(diffBase ? { diffBase } : {}),
    ...(configPath ? { configPath } : {}),
    ...(runnerTemp ? { runnerTemp } : {}),
    ...(squawkCacheDir ? { squawkCacheDir } : {}),
  };
}

function buildPrClientFromEnv(
  env: NodeJS.ProcessEnv,
  pullNumber: number | undefined,
  token: string | undefined,
): PrCommentPort | undefined {
  const repository = envStr(env, 'GITHUB_REPOSITORY');
  if (pullNumber === undefined || !repository || !token) {
    return undefined;
  }
  const apiBaseUrl = envStr(env, 'GITHUB_API_URL');
  return new GitHubCommentClient({
    repository,
    token,
    ...(apiBaseUrl ? { apiBaseUrl } : {}),
  });
}

// Điểm thực thi đầy đủ cho GitHub Action runner đọc biến môi trường INPUT_* và GITHUB_*.
export async function executeActionFromEnv(
  env: NodeJS.ProcessEnv,
  stderrWrite: (line: string) => void = (line) => {
    process.stderr.write(`${line}\n`);
  },
): Promise<PublishResult> {
  const runInput = buildRunInputFromEnv(env);
  const depthCheck = checkGitFetchDepth(runInput.workDir, runInput.policyBase ?? runInput.diffBase);
  if (depthCheck.warning) {
    stderrWrite(`nilgate action warning: ${depthCheck.warning}`);
  }
  if (runInput.squawkCacheDir) {
    await verifySquawkCache(runInput.squawkCacheDir);
  }

  const runOut = await runNilgateCheck(runInput);
  const pullNumber = await readPullNumberFromEvent(envStr(env, 'GITHUB_EVENT_PATH'));
  const token = envStr(env, 'INPUT_GITHUB_TOKEN') ?? envStr(env, 'GITHUB_TOKEN');
  const prCommentPort = buildPrClientFromEnv(env, pullNumber, token);
  const summaryFilePath =
    envStr(env, 'GITHUB_STEP_SUMMARY') ??
    path.join(path.dirname(runOut.reportMarkdownPath), 'step-summary.md');
  const result = await runAction({
    targetKey: runInput.targetKey,
    markdownBody: runOut.markdownBody,
    summaryFilePath,
    exitCode: runOut.exitCode,
    ...(pullNumber !== undefined ? { pullNumber } : {}),
    hasGithubToken: Boolean(token),
    ...(prCommentPort ? { prCommentPort } : {}),
  });

  const outputPath = envStr(env, 'GITHUB_OUTPUT');
  if (outputPath) {
    await writeKeyValueOutputsSafely(outputPath, {
      channel: result.channel,
      'exit-code': String(result.preservedExitCode),
      marker: result.marker,
      'report-json-path': runOut.reportJsonPath,
      'report-sarif-path': runOut.reportSarifPath,
      'report-markdown-path': runOut.reportMarkdownPath,
    });
  }
  return result;
}

function isDirectCliEntrypoint(): boolean {
  const argv1 = process.argv[1];
  return Boolean(argv1 && path.resolve(argv1) === fileURLToPath(import.meta.url));
}

if (isDirectCliEntrypoint()) {
  const token = envStr(process.env, 'INPUT_GITHUB_TOKEN') ?? envStr(process.env, 'GITHUB_TOKEN');
  executeActionFromEnv(process.env)
    .then((res) => {
      process.exitCode = res.preservedExitCode;
    })
    .catch((err: unknown) => {
      const raw = err instanceof Error ? err.message : String(err);
      const safe = token ? raw.replaceAll(token, '[REDACTED:GITHUB_TOKEN]') : raw;
      process.stderr.write(`nilgate action error: ${safe}\n`);
      process.exitCode = 2;
    });
}
