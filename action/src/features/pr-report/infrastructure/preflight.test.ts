import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  checkGitFetchDepth,
  cleanRepoGitEnv,
  resolveDefaultDiffBase,
  verifySquawkCache,
} from '@src/features/pr-report/infrastructure/preflight.js';

function initGitRepoWithTwoCommits(dir: string): void {
  const gitEnv = {
    ...cleanRepoGitEnv(),
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.invalid',
  };
  execFileSync('git', ['-C', dir, 'init', '-b', 'main'], { env: gitEnv });
  execFileSync('git', ['-C', dir, 'commit', '--allow-empty', '-m', 'c1'], { env: gitEnv });
  execFileSync('git', ['-C', dir, 'commit', '--allow-empty', '-m', 'c2'], { env: gitEnv });
}

describe('preflight: kiểm tra fetch-depth Git (10-setup-and-ops-guide)', () => {
  it('phát hiện kho nông (shallow clone) hoặc baseRef thiếu và hướng dẫn fetch-depth: 0', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-preflight-git-'));
    const originDir = path.join(tmpDir, 'origin');
    const shallowDir = path.join(tmpDir, 'shallow');
    try {
      await fs.mkdir(originDir, { recursive: true });
      initGitRepoWithTwoCommits(originDir);
      execFileSync('git', ['clone', '--depth', '1', `file://${originDir}`, shallowDir], {
        env: cleanRepoGitEnv(),
      });

      const fullRes = checkGitFetchDepth(originDir, 'main');
      expect(fullRes.isShallow).toBe(false);
      expect(fullRes.baseResolvable).toBe(true);
      expect(fullRes.warning).toBeUndefined();

      const shallowRes = checkGitFetchDepth(shallowDir, 'nonexistent-ref');
      expect(shallowRes.isShallow).toBe(true);
      expect(shallowRes.baseResolvable).toBe(false);
      expect(shallowRes.warning).toContain('fetch-depth: 0');

      const flagRes = checkGitFetchDepth(originDir, '--output=/tmp/pwn');
      expect(flagRes.baseResolvable).toBe(false);
      expect(flagRes.warning).toContain('fetch-depth: 0');
      expect(resolveDefaultDiffBase(originDir, 'main')).toBe('main');
      expect(resolveDefaultDiffBase(originDir, '--malicious-flag')).toBeUndefined();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('preflight: xác minh bộ đệm Squawk v2.75.0 theo SHA-256 ghim cứng (BR-026)', () => {
  it('trả missing khi chưa có tệp, verified khi khớp SHA-256 và xóa tệp + lỗi khi lệch SHA-256', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-preflight-sqk-'));
    try {
      const missingRes = await verifySquawkCache(tmpDir, 'linux/amd64');
      expect(missingRes.status).toBe('missing');

      const goodBytes = Buffer.from('synthetic-squawk-binary-v2.75.0', 'utf8');
      const goodSha = createHash('sha256').update(goodBytes).digest('hex');
      const binPath = path.join(tmpDir, 'squawk-linux-x64');
      await fs.writeFile(binPath, goodBytes, { mode: 0o755 });

      const verified = await verifySquawkCache(tmpDir, 'linux/amd64', {
        'linux/amd64': { fileName: 'squawk-linux-x64', sha256: goodSha },
      });
      expect(verified.status).toBe('verified');
      expect(verified.binaryPath).toBe(binPath);

      await fs.writeFile(binPath, Buffer.from('tampered-bytes', 'utf8'));
      await expect(verifySquawkCache(tmpDir, 'linux/amd64')).rejects.toThrow(
        /ERR_SUBTOOL_HASH_MISMATCH/,
      );
      await expect(fs.access(binPath)).rejects.toThrow();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('từ chối tệp bộ đệm Squawk là symlink để chống tráo nhị phân', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-preflight-sym-'));
    try {
      const target = path.join(tmpDir, 'real.bin');
      const link = path.join(tmpDir, 'squawk-linux-x64');
      await fs.writeFile(target, 'x', 'utf8');
      await fs.symlink(target, link);
      await expect(verifySquawkCache(tmpDir, 'linux/amd64')).rejects.toThrow(
        /ERR_SUBTOOL_HASH_MISMATCH/,
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
