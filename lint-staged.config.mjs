// Cấu hình lint-staged fail-closed dùng chuỗi lệnh tĩnh để lint-staged truyền thẳng argv không qua shell,
// an toàn tuyệt đối với đường dẫn có dấu cách, nháy đơn hoặc ký tự đặc biệt.
export default {
  '*.go':
    'sh -c \'out=$(gofmt -s -l -- "$@") || exit $?; if [ -n "$out" ]; then echo "Cac tep Go chua gofmt -s:" >&2; echo "$out" >&2; exit 1; fi\' --',
  'action/**/*.{ts,mjs,json}': 'yarn --cwd action prettier --check --',
  'action/**/*.{ts,mjs}': 'yarn --cwd action eslint --no-warn-ignored --',
};
