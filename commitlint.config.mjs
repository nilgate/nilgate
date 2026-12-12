// Cấu hình commitlint chuẩn Conventional Commits Tiếng Việt không dấu (05-tech-spec §2.2, AGENTS.md).
const ASCII_PRINTABLE = /^[\x20-\x7e]+$/;

export default {
  extends: ['@commitlint/config-conventional'],
  plugins: [
    {
      rules: {
        'header-ascii-only': ({ header }) => {
          const ok = typeof header === 'string' && ASCII_PRINTABLE.test(header);
          return [
            ok,
            'tieu de commit phai la Tieng Viet khong dau (chi chua ky tu ASCII 0x20-0x7E)',
          ];
        },
      },
    },
  ],
  rules: {
    'type-enum': [
      2,
      'always',
      [
        'feat',
        'fix',
        'chore',
        'docs',
        'refactor',
        'test',
        'ci',
        'build',
        'perf',
        'style',
        'revert',
      ],
    ],
    'header-max-length': [2, 'always', 100],
    'subject-case': [0],
    'header-ascii-only': [2, 'always'],
  },
};
