import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

interface EslintMessage {
  ruleId: string | null;
  severity: number;
  message: string;
}

interface EslintFileResult {
  filePath: string;
  messages: EslintMessage[];
}

const ACTION_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function buildLongFile(lines: number): string {
  const rows = ['export const marker = 1;'];
  for (let i = 2; i <= lines; i += 1) {
    rows.push(`// dòng phụ trợ ${i}`);
  }
  return `${rows.join('\n')}\n`;
}

function buildLongFunction(lines: number): string {
  const body: string[] = ['export function oversizedFunction(): number {', '  let total = 0;'];
  for (let i = 0; i < lines - 4; i += 1) {
    body.push('  total += 1;');
  }
  body.push('  return total;', '}');
  return `${body.join('\n')}\n`;
}

async function writeFixture(root: string, rel: string, content: string): Promise<void> {
  const fullPath = path.join(root, rel);
  await fs.mkdir(path.dirname(fullPath), { recursive: true });
  await fs.writeFile(fullPath, content, 'utf8');
}

function runEslintJson(cwd: string): EslintFileResult[] {
  const eslintCliJs = path.join(ACTION_ROOT, 'node_modules', 'eslint', 'bin', 'eslint.js');
  try {
    const out = execFileSync(process.execPath, [eslintCliJs, '--format', 'json', 'src'], {
      cwd,
      encoding: 'utf8',
    });
    return JSON.parse(out) as EslintFileResult[];
  } catch (err: unknown) {
    const execErr = err as { stdout?: string; stderr?: string };
    if (execErr.stdout && execErr.stdout.trim().startsWith('[')) {
      return JSON.parse(execErr.stdout) as EslintFileResult[];
    }
    throw new Error(`ESLint thực thi thất bại: ${execErr.stderr ?? String(err)}`);
  }
}

async function createArchFixtureWorkspace(): Promise<string> {
  const rawTmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nilgate-action-tc055-'));
  const tmpDir = await fs.realpath(rawTmpDir);
  await fs.symlink(
    path.join(ACTION_ROOT, 'node_modules'),
    path.join(tmpDir, 'node_modules'),
    'junction',
  );
  await fs.copyFile(path.join(ACTION_ROOT, 'tsconfig.json'), path.join(tmpDir, 'tsconfig.json'));
  await fs.copyFile(
    path.join(ACTION_ROOT, 'eslint.config.mjs'),
    path.join(tmpDir, 'eslint.config.mjs'),
  );
  await populateArchFixtures(tmpDir);
  return tmpDir;
}

async function populateArchFixtures(tmpDir: string): Promise<void> {
  const fixtures: Record<string, string> = {
    'src/shared/constants/okConst.ts': "export const OK_CONST = 'ok';\n",
    'src/features/other-feat/domain/other.ts': "export const otherToken = (): string => 'other';\n",
    'src/features/pr-report/domain/okDomain.ts':
      "import { OK_CONST } from '@src/shared/constants/okConst.js';\nexport const okDomain = (): string => OK_CONST;\n",
    'src/features/pr-report/application/okApp.ts':
      "import { okDomain } from '@src/features/pr-report/domain/okDomain.js';\nexport const okApp = (): string => okDomain();\n",
    'src/features/pr-report/infrastructure/okInfra.ts':
      "import { okApp } from '@src/features/pr-report/application/okApp.js';\nexport const okInfra = (): string => okApp();\n",
    'src/features/pr-report/presentation/okPres.ts':
      "import { okInfra } from '@src/features/pr-report/infrastructure/okInfra.js';\nexport const okPres = (): string => okInfra();\n",
    'src/features/pr-report/domain/badInfra.ts':
      "import { okInfra } from '@src/features/pr-report/infrastructure/okInfra.js';\nexport const badInfra = (): string => okInfra();\n",
    'src/features/pr-report/domain/badApp.ts':
      "import { okApp } from '@src/features/pr-report/application/okApp.js';\nexport const badApp = (): string => okApp();\n",
    'src/features/pr-report/domain/badCrossFeat.ts':
      "import { otherToken } from '@src/features/other-feat/domain/other.js';\nexport const badCross = (): string => otherToken();\n",
    'src/features/pr-report/domain/badNodeFs.ts':
      "import fs from 'node:fs';\nexport const badFs = (): boolean => fs.existsSync('.');\n",
    'src/features/pr-report/domain/badProcessEnv.ts':
      "export const badEnv = (): string => process.env['GITHUB_TOKEN'] ?? '';\n",
    'src/features/pr-report/domain/badEnum.ts': "export enum BadEnum {\n  A = 'a',\n}\n",
    'src/features/pr-report/application/badInfra.ts':
      "import { okInfra } from '@src/features/pr-report/infrastructure/okInfra.js';\nexport const badAppInfra = (): string => okInfra();\n",
    'src/features/pr-report/infrastructure/badPres.ts':
      "import { okPres } from '@src/features/pr-report/presentation/okPres.js';\nexport const badInfraPres = (): string => okPres();\n",
    'src/shared/constants/badFeature.ts':
      "import { okDomain } from '@src/features/pr-report/domain/okDomain.js';\nexport const badShared = (): string => okDomain();\n",
    'src/features/pr-report/domain/overLines.ts': buildLongFile(251),
    'src/features/pr-report/domain/overFunc.ts': buildLongFunction(61),
  };
  await Promise.all(
    Object.entries(fixtures).map(([rel, content]) => writeFixture(tmpDir, rel, content)),
  );
}

describe('TC-055: Kiểm chứng hàng rào kiến trúc 4 tầng và trần kích thước cho action/', () => {
  let tmpDir = '';
  let results: EslintFileResult[] = [];

  beforeAll(async () => {
    tmpDir = await createArchFixtureWorkspace();
    results = runEslintJson(tmpDir);
  }, 30000);

  afterAll(async () => {
    if (tmpDir) {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  const findErrors = (suffix: string): EslintMessage[] => {
    const entry = results.find((item) => item.filePath.replaceAll('\\', '/').endsWith(suffix));
    expect(entry, `không thấy kết quả lint cho ${suffix}`).toBeDefined();
    return (entry?.messages ?? []).filter((m) => m.severity === 2);
  };

  it('không báo giả lỗi trên các tệp 4 tầng hợp lệ dùng alias @src/*.js', () => {
    for (const okFile of [
      'okConst.ts',
      'other.ts',
      'okDomain.ts',
      'okApp.ts',
      'okInfra.ts',
      'okPres.ts',
    ]) {
      expect(findErrors(okFile)).toEqual([]);
    }
  });

  it('chặn đỏ mọi import sai tầng/chéo feature qua @src/*.js, IO/env trong domain và TS enum', () => {
    const layerCases: Array<[string, string]> = [
      ['domain/badInfra.ts', 'import/no-restricted-paths'],
      ['domain/badApp.ts', 'import/no-restricted-paths'],
      ['domain/badCrossFeat.ts', 'import/no-restricted-paths'],
      ['domain/badNodeFs.ts', 'no-restricted-imports'],
      ['domain/badProcessEnv.ts', 'no-restricted-properties'],
      ['domain/badEnum.ts', 'no-restricted-syntax'],
      ['application/badInfra.ts', 'import/no-restricted-paths'],
      ['infrastructure/badPres.ts', 'import/no-restricted-paths'],
      ['shared/constants/badFeature.ts', 'import/no-restricted-paths'],
    ];
    for (const [fileSuffix, ruleId] of layerCases) {
      const ruleIds = findErrors(fileSuffix).map((m) => m.ruleId);
      expect(ruleIds, `${fileSuffix} phải bị chặn bởi ${ruleId}`).toContain(ruleId);
    }
  });

  it('chặn đỏ tệp vượt 250 dòng (251 dòng) và hàm vượt 60 dòng (61 dòng)', () => {
    expect(findErrors('overLines.ts').map((m) => m.ruleId)).toContain('max-lines');
    expect(findErrors('overFunc.ts').map((m) => m.ruleId)).toContain('max-lines-per-function');
  });
});
