import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  GitHubApiError,
  GitHubCommentClient,
} from '@src/features/pr-report/infrastructure/githubClient.js';

interface MockState {
  statusOverride: number | null;
  comments: Array<{ id: number; body: string }>;
  lastAuth: string;
}

function startMockGitHubServer(
  state: MockState,
): Promise<{ server: http.Server; baseUrl: string }> {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      state.lastAuth = String(req.headers.authorization ?? '');
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        if (state.statusOverride !== null) {
          res.writeHead(state.statusOverride, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ message: 'Resource not accessible by integration' }));
          return;
        }
        const rawBody = Buffer.concat(chunks).toString('utf8');
        if (req.method === 'GET' && req.url?.includes('/issues/7/comments')) {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify(state.comments));
          return;
        }
        if (req.method === 'POST' && req.url?.endsWith('/issues/7/comments')) {
          const parsed = JSON.parse(rawBody) as { body: string };
          const created = { id: 100 + state.comments.length + 1, body: parsed.body };
          state.comments.push(created);
          res.writeHead(201, { 'content-type': 'application/json' });
          res.end(JSON.stringify(created));
          return;
        }
        if (req.method === 'PATCH' && req.url?.includes('/issues/comments/')) {
          const id = Number(req.url.split('/').pop());
          const parsed = JSON.parse(rawBody) as { body: string };
          const target = state.comments.find((c) => c.id === id);
          if (target) {
            target.body = parsed.body;
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ id, body: parsed.body }));
          return;
        }
        res.writeHead(404).end();
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      resolve({ server, baseUrl: `http://127.0.0.1:${String(addr.port)}` });
    });
  });
}

describe('GitHubCommentClient: kiểm tra ràng buộc bảo mật URL và repository', () => {
  it('từ chối repository sai định dạng, token rỗng hoặc apiBaseUrl HTTP ra ngoài localhost', () => {
    expect(
      () =>
        new GitHubCommentClient({
          repository: '../bad',
          token: 'tok',
          apiBaseUrl: 'https://api.github.com',
        }),
    ).toThrow();
    expect(
      () =>
        new GitHubCommentClient({
          repository: 'org/repo',
          token: '   ',
          apiBaseUrl: 'https://api.github.com',
        }),
    ).toThrow();
    expect(
      () =>
        new GitHubCommentClient({
          repository: 'org/repo',
          token: 'ghs_secret',
          apiBaseUrl: 'http://evil.example.com',
        }),
    ).toThrow();
  });
});

describe('GitHubCommentClient: list/create/update và không rò token khi gặp HTTP 403', () => {
  const state: MockState = { statusOverride: null, comments: [], lastAuth: '' };
  let server: http.Server;
  let baseUrl = '';

  beforeAll(async () => {
    const started = await startMockGitHubServer(state);
    server = started.server;
    baseUrl = started.baseUrl;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('tạo mới, liệt kê và cập nhật bình luận thành công qua HTTP mock cục bộ', async () => {
    state.statusOverride = null;
    state.comments = [];
    const client = new GitHubCommentClient({
      repository: 'org/repo',
      token: 'ghs_ValidToken_Unit',
      apiBaseUrl: baseUrl,
    });
    const created = await client.createComment(7, '### lần 1');
    expect(created.id).toBe(101);
    expect(state.lastAuth).toBe('Bearer ghs_ValidToken_Unit');
    const listed = await client.listComments(7);
    expect(listed).toEqual([{ id: 101, body: '### lần 1' }]);
    const updated = await client.updateComment(101, '### lần 2');
    expect(updated.id).toBe(101);
    expect(state.comments[0]?.body).toBe('### lần 2');
  });

  it('ném GitHubApiError(403) và tuyệt đối không rò Bearer token vào thông điệp lỗi', async () => {
    state.statusOverride = 403;
    const secret = 'ghs_TopSecret_DoNotLeak';
    const client = new GitHubCommentClient({
      repository: 'org/repo',
      token: secret,
      apiBaseUrl: baseUrl,
    });
    let caught: unknown;
    try {
      await client.createComment(7, '### blocked');
    } catch (err: unknown) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(GitHubApiError);
    expect((caught as GitHubApiError).status).toBe(403);
    expect((caught as GitHubApiError).message).not.toContain(secret);
    state.statusOverride = null;
  });
});
