import type {
  ExistingPrComment,
  PrCommentPort,
} from '@src/features/pr-report/application/publishGateReport.js';

const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DEFAULT_API_BASE_URL = 'https://api.github.com';
const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_COMMENT_PAGES = 10;
const PAGE_SIZE = 100;

// Lỗi HTTP chuẩn từ GitHub REST API (không bao giờ chứa Bearer token hay thân phản hồi thô).
export class GitHubApiError extends Error {
  readonly status: number;

  constructor(status: number, operation: string) {
    super(`GitHub API HTTP ${String(status)} during ${operation}`);
    this.name = 'GitHubApiError';
    this.status = status;
  }
}

interface GitHubCommentClientOptions {
  repository: string;
  token: string;
  apiBaseUrl?: string;
  timeoutMs?: number;
}

function validateRepository(repository: string): [string, string] {
  const trimmed = repository.trim();
  if (!REPOSITORY_PATTERN.test(trimmed)) {
    throw new Error(`Tên kho GitHub không hợp lệ: "${repository}"`);
  }
  const [owner, repo] = trimmed.split('/');
  if (!owner || !repo || owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    throw new Error(`Tên kho GitHub không hợp lệ: "${repository}"`);
  }
  return [owner, repo];
}

function validateApiBaseUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  const isLocalHost =
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === 'localhost' ||
    parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalHost)) {
    throw new Error(`Từ chối gọi GitHub API qua giao thức không an toàn: ${parsed.protocol}`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

// Khách hàng GitHub REST API thuần Node 24 native fetch (0 dependency ngoài) cho cổng PrCommentPort.
export class GitHubCommentClient implements PrCommentPort {
  private readonly owner: string;
  private readonly repo: string;
  private readonly token: string;
  private readonly apiBaseUrl: string;
  private readonly timeoutMs: number;

  constructor(options: GitHubCommentClientOptions) {
    const [owner, repo] = validateRepository(options.repository);
    const token = options.token.trim();
    if (!token) {
      throw new Error('Thiếu GITHUB_TOKEN để gọi GitHub PR Comments API');
    }
    this.owner = owner;
    this.repo = repo;
    this.token = token;
    this.apiBaseUrl = validateApiBaseUrl(options.apiBaseUrl ?? DEFAULT_API_BASE_URL);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private repoPath(): string {
    return `${this.apiBaseUrl}/repos/${encodeURIComponent(this.owner)}/${encodeURIComponent(this.repo)}`;
  }

  private async requestJson<T>(
    method: 'GET' | 'POST' | 'PATCH',
    url: string,
    operation: string,
    body?: Record<string, string>,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      Authorization: `Bearer ${this.token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'nilgate-action/0.1.0',
    };
    const init: RequestInit = {
      method,
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    if (!res.ok) {
      throw new GitHubApiError(res.status, operation);
    }
    return (await res.json()) as T;
  }

  async listComments(pullNumber: number): Promise<ReadonlyArray<ExistingPrComment>> {
    const results: ExistingPrComment[] = [];
    for (let page = 1; page <= MAX_COMMENT_PAGES; page += 1) {
      const url = `${this.repoPath()}/issues/${String(pullNumber)}/comments?per_page=${String(PAGE_SIZE)}&page=${String(page)}`;
      const items = await this.requestJson<Array<{ id?: unknown; body?: unknown }>>(
        'GET',
        url,
        'listComments',
      );
      for (const item of items) {
        if (typeof item.id === 'number' && typeof item.body === 'string') {
          results.push({ id: item.id, body: item.body });
        }
      }
      if (items.length < PAGE_SIZE) {
        break;
      }
    }
    return results;
  }

  async createComment(pullNumber: number, body: string): Promise<{ id: number }> {
    const url = `${this.repoPath()}/issues/${String(pullNumber)}/comments`;
    const created = await this.requestJson<{ id: number }>('POST', url, 'createComment', { body });
    return { id: created.id };
  }

  async updateComment(commentId: number, body: string): Promise<{ id: number }> {
    const url = `${this.repoPath()}/issues/comments/${String(commentId)}`;
    const updated = await this.requestJson<{ id: number }>('PATCH', url, 'updateComment', { body });
    return { id: updated.id };
  }
}
