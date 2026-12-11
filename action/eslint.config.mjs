import fs from 'node:fs';
import { URL, fileURLToPath } from 'node:url';
import js from '@eslint/js';
import { createTypeScriptImportResolver } from 'eslint-import-resolver-typescript';
import importX from 'eslint-plugin-import-x';
import tseslint from 'typescript-eslint';

const DOMAIN_BANNED_PATHS = [
  'node:fs',
  'node:fs/promises',
  'fs',
  'fs/promises',
  'node:child_process',
  'child_process',
  'node:http',
  'http',
  'node:https',
  'https',
  'node:net',
  'net',
  'node:os',
  'os',
  'node:path',
  'path',
  'node:process',
  'process',
  'node:url',
  'url',
];

function buildCrossFeatureZones() {
  const featuresDir = fileURLToPath(new URL('./src/features', import.meta.url));
  if (!fs.existsSync(featuresDir)) {
    return [];
  }
  return fs
    .readdirSync(featuresDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
    .map((entry) => ({
      target: `./src/features/${entry.name}/**`,
      from: './src/features/**',
      except: [`./src/features/${entry.name}/**`],
      message: `Cấm import chéo feature từ ngoài "${entry.name}" (05-tech-spec §2.1).`,
    }));
}

const LAYER_ZONES = [
  {
    target: './src/features/*/domain/**',
    from: './src/features/*/application/**',
    message: 'Tầng domain cấm phụ thuộc vào application (05-tech-spec §2.1).',
  },
  {
    target: './src/features/*/domain/**',
    from: './src/features/*/infrastructure/**',
    message: 'Tầng domain cấm phụ thuộc vào infrastructure (05-tech-spec §2.1).',
  },
  {
    target: './src/features/*/domain/**',
    from: './src/features/*/presentation/**',
    message: 'Tầng domain cấm phụ thuộc vào presentation (05-tech-spec §2.1).',
  },
  {
    target: './src/features/*/application/**',
    from: './src/features/*/infrastructure/**',
    message: 'Tầng application cấm phụ thuộc vào infrastructure (05-tech-spec §2.1).',
  },
  {
    target: './src/features/*/application/**',
    from: './src/features/*/presentation/**',
    message: 'Tầng application cấm phụ thuộc vào presentation (05-tech-spec §2.1).',
  },
  {
    target: './src/features/*/infrastructure/**',
    from: './src/features/*/presentation/**',
    message: 'Tầng infrastructure cấm phụ thuộc vào presentation (05-tech-spec §2.1).',
  },
  {
    target: './src/shared/**',
    from: './src/features/**',
    message: 'Gói shared cấm phụ thuộc ngược vào features (05-tech-spec §2.1).',
  },
  ...buildCrossFeatureZones(),
];

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'coverage/**', '.yarn/**', '**/._*'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['**/*.ts'],
    plugins: {
      import: importX,
    },
    settings: {
      'import-x/resolver-next': [
        createTypeScriptImportResolver({
          alwaysTryTypes: true,
          project: './tsconfig.json',
        }),
      ],
    },
    rules: {
      'import/no-restricted-paths': ['error', { zones: LAYER_ZONES }],
      'max-lines': ['error', { max: 250, skipBlankLines: false, skipComments: false }],
      'max-lines-per-function': ['error', { max: 60, skipBlankLines: false, skipComments: false }],
      'no-restricted-syntax': [
        'error',
        {
          selector: 'TSEnumDeclaration',
          message:
            'Cấm dùng TypeScript enum; hãy dùng đối tượng as const và kiểu hợp (05-tech-spec §2.2).',
        },
      ],
    },
  },
  {
    files: ['src/features/*/domain/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: DOMAIN_BANNED_PATHS.map((name) => ({
            name,
            message: 'Tầng domain phải thuần khiết, cấm import IO/mạng/hệ điều hành.',
          })),
          patterns: [
            {
              group: ['@actions/*'],
              message: 'Tầng domain cấm phụ thuộc SDK @actions/*.',
            },
          ],
        },
      ],
      'no-restricted-properties': [
        'error',
        {
          object: 'process',
          property: 'env',
          message: 'Tầng domain cấm đọc biến môi trường process.env.',
        },
        {
          object: 'process',
          property: 'cwd',
          message: 'Tầng domain cấm phụ thuộc thư mục làm việc process.cwd.',
        },
      ],
    },
  },
);
