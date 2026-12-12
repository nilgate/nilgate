import { spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  assertGateExitCode,
  type GateExitCode,
} from '@src/features/pr-report/domain/commentMarker.js';
import { cleanRepoGitEnv } from '@src/features/pr-report/infrastructure/preflight.js';

export interface NilgateRunInput {
  binaryPath: string;
  workDir: string;
  targetKey: string;
  lang: string;
  policyBase?: string;
  diffBase?: string;
  configPath?: string;
  runnerTemp?: string;
  squawkCacheDir?: string;
}

export interface NilgateRunOutput {
  exitCode: GateExitCode;
  markdownBody: string;
  reportJsonPath: string;
  reportSarifPath: string;
  reportMarkdownPath: string;
}

function buildCommonArgs(input: NilgateRunInput): string[] {
  const args = ['db', 'check', '--lang', input.lang, '--target', input.targetKey];
  if (input.configPath) {
    args.push('--config', input.configPath);
  }
  if (input.policyBase) {
    args.push('--policy-base', input.policyBase);
  }
  if (input.diffBase) {
    args.push('--base', input.diffBase);
  } else if (!input.policyBase) {
    args.push('--no-diff');
  }
  return args;
}

function invokeNilgate(
  binaryPath: string,
  args: string[],
  workDir: string,
  squawkCacheDir?: string,
): { exitCode: GateExitCode; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...cleanRepoGitEnv(), NO_COLOR: '1' };
  if (squawkCacheDir) {
    env['NILGATE_SUBTOOL_CACHE_DIR'] = squawkCacheDir;
  }
  const result = spawnSync(binaryPath, args, {
    cwd: workDir,
    encoding: 'utf8',
    shell: false,
    env,
  });
  if (result.error) {
    throw new Error(
      `Không thể khởi chạy nhị phân nilgate (${binaryPath}): ${result.error.message}`,
    );
  }
  const code = result.status ?? 2;
  return { exitCode: assertGateExitCode(code), stderr: (result.stderr ?? '').trim() };
}

function buildToolErrorMarkdown(stderrText: string): string {
  const safeDetail = (
    stderrText || 'nilgate db check exited with tool/configuration error (exit 2).'
  ).replaceAll('```', "'''");
  return `### [ERROR] nilgate db check (exit 2)\n\n\`\`\`text\n${safeDetail}\n\`\`\`\n`;
}

// Chạy nhị phân Go nilgate db check sinh đủ 3 tạo phẩm JSON, SARIF 2.1.0 và Markdown vào thư mục thực không symlink.
export async function runNilgateCheck(input: NilgateRunInput): Promise<NilgateRunOutput> {
  const tempRoot = await fs.realpath(input.runnerTemp || os.tmpdir());
  const artifactDir = await fs.mkdtemp(path.join(tempRoot, 'nilgate-artifacts-'));
  const reportJsonPath = path.join(artifactDir, 'nilgate-report.json');
  const reportSarifPath = path.join(artifactDir, 'nilgate-report.sarif');
  const reportMarkdownPath = path.join(artifactDir, 'nilgate-report.md');
  const common = buildCommonArgs(input);

  const mdRun = invokeNilgate(
    input.binaryPath,
    [...common, '--format', 'markdown', '--output', reportMarkdownPath],
    input.workDir,
    input.squawkCacheDir,
  );
  if (mdRun.exitCode === 2) {
    const markdownBody = buildToolErrorMarkdown(mdRun.stderr);
    await fs.writeFile(reportMarkdownPath, markdownBody, { encoding: 'utf8', mode: 0o600 });
    return {
      exitCode: 2,
      markdownBody,
      reportJsonPath,
      reportSarifPath,
      reportMarkdownPath,
    };
  }

  invokeNilgate(
    input.binaryPath,
    [...common, '--format', 'json', '--output', reportJsonPath],
    input.workDir,
    input.squawkCacheDir,
  );
  invokeNilgate(
    input.binaryPath,
    [...common, '--format', 'sarif', '--output', reportSarifPath],
    input.workDir,
    input.squawkCacheDir,
  );
  const markdownBody = await fs.readFile(reportMarkdownPath, 'utf8');
  return {
    exitCode: mdRun.exitCode,
    markdownBody,
    reportJsonPath,
    reportSarifPath,
    reportMarkdownPath,
  };
}
