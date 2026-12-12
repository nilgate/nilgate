import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const ACTION_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const REPO_ROOT = path.resolve(ACTION_ROOT, '..');
const DIST_ENTRY = path.join(ACTION_ROOT, 'dist/features/pr-report/presentation/index.js');

interface MockPrServer {
  baseUrl: string;
  comments: Array<{ id: number; body: string }>;
  setMode: (mode: 'fork403' | 'writable') => void;
  close: () => Promise<void>;
}

function handleMockPrRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  rawBody: string,
  mode: 'fork403' | 'writable',
  comments: Array<{ id: number; body: string }>,
): void {
  if (mode === 'fork403') {
    res.writeHead(403, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ message: 'Resource not accessible by integration' }));
    return;
  }
  if (req.method === 'GET' && req.url?.includes('/issues/42/comments')) {
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(comments));
    return;
  }
  if (req.method === 'POST' && req.url?.endsWith('/issues/42/comments')) {
    const created = {
      id: 500 + comments.length + 1,
      body: (JSON.parse(rawBody) as { body: string }).body,
    };
    comments.push(created);
    res.writeHead(201, { 'content-type': 'application/json' }).end(JSON.stringify(created));
    return;
  }
  if (req.method === 'PATCH' && req.url?.includes('/issues/comments/')) {
    const id = Number(req.url.split('/').pop());
    const target = comments.find((c) => c.id === id);
    if (target) {
      target.body = (JSON.parse(rawBody) as { body: string }).body;
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ id }));
    return;
  }
  res.writeHead(404).end();
}

function startMockPrServer(): Promise<MockPrServer> {
  let mode: 'fork403' | 'writable' = 'fork403';
  const comments: Array<{ id: number; body: string }> = [];
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () =>
        handleMockPrRequest(req, res, Buffer.concat(chunks).toString('utf8'), mode, comments),
      );
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://127.0.0.1:${String(addr.port)}`,
        comments,
        setMode: (next) => {
          mode = next;
        },
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

function sanitizedBaseEnv(): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
}

async function createSplitHeadFixtureRepo(repoDir: string): Promise<void> {
  const gitEnv = {
    ...sanitizedBaseEnv(),
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.invalid',
  };
  await fs.mkdir(path.join(repoDir, 'drizzle/meta'), { recursive: true });
  await fs.writeFile(path.join(repoDir, 'nilgate.yaml'), 'version: "0"\ndefaultMode: blocking\n');
  await fs.writeFile(path.join(repoDir, 'drizzle/0000_a.sql'), 'CREATE TABLE a (id int4);\n');
  await fs.writeFile(
    path.join(repoDir, 'drizzle/meta/0000_snapshot.json'),
    '{"id":"id-a","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}',
  );
  await fs.writeFile(
    path.join(repoDir, 'drizzle/meta/_journal.json'),
    '{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_a","breakpoints":true}]}',
  );
  execFileSync('git', ['-C', repoDir, 'init', '-b', 'main'], { env: gitEnv });
  execFileSync('git', ['-C', repoDir, 'add', '.'], { env: gitEnv });
  execFileSync('git', ['-C', repoDir, 'commit', '-m', 'baseline'], { env: gitEnv });
  await fs.writeFile(path.join(repoDir, 'drizzle/0001_b.sql'), 'CREATE TABLE b (id int4);\n');
  await fs.writeFile(
    path.join(repoDir, 'drizzle/meta/0001_snapshot.json'),
    '{"id":"id-b","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}',
  );
  await fs.writeFile(
    path.join(repoDir, 'drizzle/meta/_journal.json'),
    '{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_a","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_b","breakpoints":true}]}',
  );
}

function parseOutputs(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split('\n')) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      out[line.slice(0, idx)] = line.slice(idx + 1);
    }
  }
  return out;
}

interface E2EEnvContext {
  tmpRoot: string;
  repoDir: string;
  binaryPath: string;
  eventPath: string;
  apiBaseUrl: string;
}

interface SubprocessResult {
  status: number | null;
  stdout: string;
  stderr: string;
  summaryPath: string;
  outputPath: string;
}

function runActionSubprocess(
  ctx: E2EEnvContext,
  suffix: string,
  token: string,
): Promise<SubprocessResult> {
  const summaryPath = path.join(ctx.tmpRoot, `summary-${suffix}.md`);
  const outputPath = path.join(ctx.tmpRoot, `output-${suffix}.txt`);
  const env = {
    ...sanitizedBaseEnv(),
    RUNNER_TEMP: ctx.tmpRoot,
    GITHUB_EVENT_PATH: ctx.eventPath,
    GITHUB_STEP_SUMMARY: summaryPath,
    GITHUB_OUTPUT: outputPath,
    GITHUB_API_URL: ctx.apiBaseUrl,
    GITHUB_REPOSITORY: 'org/repo',
    INPUT_GITHUB_TOKEN: token,
    INPUT_WORKING_DIRECTORY: ctx.repoDir,
    INPUT_BINARY_PATH: ctx.binaryPath,
    INPUT_POLICY_BASE: 'main',
    INPUT_TARGET: 'db',
  };
  return new Promise((resolve) => {
    execFile(process.execPath, [DIST_ENTRY], { cwd: ctx.repoDir, env }, (err, stdout, stderr) => {
      const code = err ? (typeof err.code === 'number' ? err.code : 2) : 0;
      resolve({ status: code, stdout, stderr, summaryPath, outputPath });
    });
  });
}

async function assertFork403Artifacts(res: SubprocessResult, secretToken: string): Promise<void> {
  const summary = await fs.readFile(res.summaryPath, 'utf8');
  const outputsRaw = await fs.readFile(res.outputPath, 'utf8');
  const outputs = parseOutputs(outputsRaw);
  expect(summary).toContain('<!-- nilgate-report:id=7bdc25d1694ef984 -->');
  expect(summary).toContain('Read-only fork PR: report emitted to Step Summary.');
  expect(summary).toContain('NG-DB-DRZ-001');
  expect(outputs['channel']).toBe('step_summary_fallback');
  expect(outputs['exit-code']).toBe('1');
  const jsonDoc = JSON.parse(await fs.readFile(outputs['report-json-path'] ?? '', 'utf8')) as {
    status: string;
    exitCode: number;
  };
  const sarifDoc = JSON.parse(await fs.readFile(outputs['report-sarif-path'] ?? '', 'utf8')) as {
    version: string;
  };
  expect(jsonDoc).toMatchObject({ status: 'FAIL', exitCode: 1 });
  expect(sarifDoc.version).toBe('2.1.0');
  expect(`${res.stdout}${res.stderr}${summary}${outputsRaw}`).not.toContain(secretToken);
}

describe('TC-013: E2E nilgate/action@v0 với binary Go thật và mock GitHub API', () => {
  let ctx: E2EEnvContext;
  let mockServer: MockPrServer;

  beforeAll(async () => {
    const tmpRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-tc013-')));
    const repoDir = path.join(tmpRoot, 'repo');
    const binaryPath = path.join(tmpRoot, process.platform === 'win32' ? 'nilgate.exe' : 'nilgate');
    const eventPath = path.join(tmpRoot, 'event.json');
    await fs.mkdir(repoDir, { recursive: true });
    await createSplitHeadFixtureRepo(repoDir);
    await fs.writeFile(eventPath, JSON.stringify({ pull_request: { number: 42 } }), 'utf8');
    execFileSync(
      'go',
      ['build', '-trimpath', '-buildvcs=false', '-o', binaryPath, './cmd/nilgate'],
      {
        cwd: REPO_ROOT,
        env: { ...sanitizedBaseEnv(), CGO_ENABLED: '0' },
      },
    );
    mockServer = await startMockPrServer();
    ctx = { tmpRoot, repoDir, binaryPath, eventPath, apiBaseUrl: mockServer.baseUrl };
  }, 60_000);

  afterAll(async () => {
    await mockServer?.close();
    if (ctx?.tmpRoot) {
      await fs.rm(ctx.tmpRoot, { recursive: true, force: true });
    }
  });

  it('TC-013: Fork PR trả 403 vẫn ghi đủ Step Summary + artifact JSON/SARIF, 0 byte rò token và thoát mã 1', async () => {
    mockServer.setMode('fork403');
    const secret = 'ghs_ReadOnlySecret_TC013';
    const res = await runActionSubprocess(ctx, '403', secret);
    expect(res.status, res.stderr).toBe(1);
    await assertFork403Artifacts(res, secret);
  }, 60_000);

  it('PR có quyền ghi 200/201 tạo mới bình luận lần 1 và cập nhật đúng bình luận cũ ở lần 2', async () => {
    mockServer.setMode('writable');
    mockServer.comments.length = 0;
    const run1 = await runActionSubprocess(ctx, 'ok1', 'ghs_WriteToken_TC013');
    const run2 = await runActionSubprocess(ctx, 'ok2', 'ghs_WriteToken_TC013');
    expect(run1.status, run1.stderr).toBe(1);
    expect(run2.status, run2.stderr).toBe(1);
    expect(mockServer.comments).toHaveLength(1);
    expect(mockServer.comments[0]?.body).toContain('NG-DB-DRZ-001');
  }, 60_000);
});
