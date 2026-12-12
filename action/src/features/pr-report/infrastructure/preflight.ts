import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

interface SquawkAsset {
  fileName: string;
  sha256: string;
}

// Bảng SHA-256 ghim cứng khớp 100% scripts/bootstrap_squawk.go (Squawk v2.75.0, BR-026).
const PINNED_SQUAWK_ASSETS: Readonly<Record<string, SquawkAsset>> = {
  'darwin/arm64': {
    fileName: 'squawk-darwin-arm64',
    sha256: '7bf59e81ba20e523cf31bfad4cb2664fec300456bf9014b35cba6d49e5d5c5aa',
  },
  'darwin/amd64': {
    fileName: 'squawk-darwin-x64',
    sha256: 'd688d4940b29f08a138ffe5a133e781593d790c2b5f8f301865ddbcc4c90fc2f',
  },
  'linux/arm64': {
    fileName: 'squawk-linux-arm64',
    sha256: '75deab7c0b2982f6806fdde1ba03d7505d06d5c906e34793d985177351d48b77',
  },
  'linux/amd64': {
    fileName: 'squawk-linux-x64',
    sha256: 'def514307e277cb4cd3a9de2c5c7b8eb1b600d02466afe45266b55737a2d6cc0',
  },
  'windows/amd64': {
    fileName: 'squawk-windows-x64.exe',
    sha256: '5fcc08221ea16a1cca8747c7b2f806898150f07588e680682f829711d85ea249',
  },
};

export interface FetchDepthCheckResult {
  isShallow: boolean;
  baseResolvable: boolean;
  warning?: string;
}

export interface SquawkCacheCheckResult {
  status: 'verified' | 'missing' | 'unsupported';
  binaryPath?: string;
}

export function cleanRepoGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.startsWith('GIT_')) {
      delete env[key];
    }
  }
  return env;
}

function runGitQuiet(workDir: string, args: string[]): { ok: boolean; stdout: string } {
  try {
    const stdout = execFileSync('git', ['-C', workDir, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      env: cleanRepoGitEnv(),
    }).trim();
    return { ok: true, stdout };
  } catch {
    return { ok: false, stdout: '' };
  }
}

function isSafeGitRef(ref: string): boolean {
  const trimmed = ref.trim();
  return trimmed !== '' && !trimmed.startsWith('-') && !trimmed.includes('\0');
}

function canResolveCommitRef(workDir: string, ref: string): boolean {
  if (!isSafeGitRef(ref)) {
    return false;
  }
  return runGitQuiet(workDir, [
    'rev-parse',
    '--verify',
    '--quiet',
    '--end-of-options',
    `${ref.trim()}^{commit}`,
  ]).ok;
}

// Kiểm tra độ sâu lịch sử Git để cảnh báo sớm khi actions/checkout chưa đặt fetch-depth: 0 (10-setup-and-ops-guide).
export function checkGitFetchDepth(workDir: string, baseRef?: string): FetchDepthCheckResult {
  const shallow = runGitQuiet(workDir, ['rev-parse', '--is-shallow-repository']);
  const isShallow = shallow.ok && shallow.stdout === 'true';
  let baseResolvable = true;
  if (baseRef && baseRef.trim() !== '') {
    baseResolvable = canResolveCommitRef(workDir, baseRef);
  }
  if (!isShallow && baseResolvable) {
    return { isShallow: false, baseResolvable: true };
  }
  return {
    isShallow,
    baseResolvable,
    warning:
      'Git checkout is shallow or missing base ref; configure actions/checkout with `fetch-depth: 0` for trusted policy and diff verification.',
  };
}

// Tự phân giải ref gốc từ GITHUB_BASE_REF (ưu tiên origin/<ref>, sau đó <ref>, chặn option injection bắt đầu bằng "-").
export function resolveDefaultDiffBase(
  workDir: string,
  githubBaseRef?: string,
): string | undefined {
  if (!githubBaseRef || !isSafeGitRef(githubBaseRef)) {
    return undefined;
  }
  const trimmed = githubBaseRef.trim();
  for (const candidate of [`origin/${trimmed}`, trimmed]) {
    if (canResolveCommitRef(workDir, candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function currentPlatformKey(): string {
  const osName = process.platform === 'win32' ? 'windows' : process.platform;
  const archName = process.arch === 'x64' ? 'amd64' : process.arch;
  return `${osName}/${archName}`;
}

function isEnoent(err: unknown): boolean {
  return (err as NodeJS.ErrnoException | undefined)?.code === 'ENOENT';
}

// Xác minh SHA-256 của nhị phân Squawk v2.75.0 trong bộ đệm (chặn symlink, xóa tệp hỏng và fail-closed theo BR-026).
export async function verifySquawkCache(
  cacheDir: string,
  platformKey = currentPlatformKey(),
  assets: Readonly<Record<string, SquawkAsset>> = PINNED_SQUAWK_ASSETS,
): Promise<SquawkCacheCheckResult> {
  const asset = assets[platformKey];
  if (!asset) {
    return { status: 'unsupported' };
  }
  const binaryPath = path.join(cacheDir, asset.fileName);
  let stat;
  try {
    stat = await fs.lstat(binaryPath);
  } catch (err: unknown) {
    if (isEnoent(err)) {
      return { status: 'missing' };
    }
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(
      `ERR_SUBTOOL_HASH_MISMATCH: từ chối tệp bộ đệm Squawk là symlink/phi thường: ${binaryPath}`,
    );
  }
  const content = await fs.readFile(binaryPath);
  const digest = createHash('sha256').update(content).digest('hex');
  if (digest.toLowerCase() !== asset.sha256.toLowerCase()) {
    await fs.unlink(binaryPath).catch(() => undefined);
    throw new Error(
      `ERR_SUBTOOL_HASH_MISMATCH: bộ đệm Squawk ${asset.fileName} sai SHA-256 (nhận ${digest}, kỳ vọng ${asset.sha256})`,
    );
  }
  return { status: 'verified', binaryPath };
}
