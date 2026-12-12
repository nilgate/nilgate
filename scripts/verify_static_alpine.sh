#!/usr/bin/env bash
set -euo pipefail

# Kiểm chứng biên dịch tĩnh CGO_ENABLED=0 cho 5/5 nền tảng (< 4.5 MiB .gz)
# và thực thi cô lập hoàn toàn trong container alpine:latest --network=none (E1-S3-T5 / TC-060).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

MAX_GZIP_BYTES=4718592 # 4.5 MiB
MAX_RSS_KB=524288      # 512 MiB

TMP_DIR="$(mktemp -d)"
VERIFY_IMAGE="nilgate-alpine-static-verify:$$"
cleanup() {
  docker rmi -f "${VERIFY_IMAGE}" >/dev/null 2>&1 || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

if command -v goreleaser >/dev/null 2>&1; then
  echo "==> Kiểm tra cấu hình .goreleaser.yaml bằng goreleaser check"
  goreleaser check -f .goreleaser.yaml
fi

echo "==> Biên dịch tĩnh CGO_ENABLED=0 cho 5/5 nền tảng chuẩn"
printf "%-15s | %12s | %12s | %s\n" "Target" "Raw Bytes" "Gzip Bytes" "SHA-256"
printf "%-15s-+-%12s-+-%12s-+-%s\n" "---------------" "------------" "------------" "----------------------------------------------------------------"

TARGETS=(
  "linux/amd64:nilgate-linux-amd64"
  "linux/arm64:nilgate-linux-arm64"
  "darwin/amd64:nilgate-darwin-amd64"
  "darwin/arm64:nilgate-darwin-arm64"
  "windows/amd64:nilgate-windows-amd64.exe"
)

for entry in "${TARGETS[@]}"; do
  platform="${entry%%:*}"
  out_name="${entry#*:}"
  goos="${platform%/*}"
  goarch="${platform#*/}"
  out_path="${TMP_DIR}/${out_name}"
  gz_path="${out_path}.gz"

  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" \
    go build -trimpath -buildvcs=false -ldflags="-s -w" -o "${out_path}" ./cmd/nilgate

  gzip -9 -n -c "${out_path}" > "${gz_path}"
  raw_bytes="$(wc -c < "${out_path}" | tr -d ' ')"
  gz_bytes="$(wc -c < "${gz_path}" | tr -d ' ')"
  digest="$(sha256_of "${out_path}")"

  printf "%-15s | %12s | %12s | %s\n" "${platform}" "${raw_bytes}" "${gz_bytes}" "${digest}"

  if [ "${gz_bytes}" -ge "${MAX_GZIP_BYTES}" ]; then
    echo "LỖI: ${platform} vượt trần kích thước nén 4.5 MiB (${gz_bytes} >= ${MAX_GZIP_BYTES} bytes)" >&2
    exit 1
  fi

  if [ "${goos}" = "linux" ] && command -v file >/dev/null 2>&1; then
    file_desc="$(file "${out_path}")"
    if echo "${file_desc}" | grep -qiE "dynamically linked|interpreter"; then
      echo "LỖI: ${platform} không phải nhị phân tĩnh thuần: ${file_desc}" >&2
      exit 1
    fi
  fi
done

if [ "${SKIP_ALPINE_DOCKER:-0}" = "1" ]; then
  echo "==> Bỏ qua bước Docker Alpine vì SKIP_ALPINE_DOCKER=1"
  exit 0
fi

echo "==> Chuẩn bị fixture Drizzle split-head có DDL PostgreSQL 17 thật"
FIXTURE_DIR="${TMP_DIR}/fixture"
mkdir -p "${FIXTURE_DIR}/drizzle/meta"

cat > "${FIXTURE_DIR}/nilgate.yaml" <<'YAML'
version: "0"
defaultMode: blocking
YAML

cat > "${FIXTURE_DIR}/drizzle/0000_users.sql" <<'SQL'
-- Synthetic fixture for static Alpine WASM verification (BR-017)
CREATE TABLE "users" (
  "id" bigint PRIMARY KEY,
  "status" text NOT NULL
);
--> statement-breakpoint
CREATE INDEX CONCURRENTLY "idx_users_status" ON "users" ("status");
SQL

cat > "${FIXTURE_DIR}/drizzle/0001_orders.sql" <<'SQL'
CREATE TABLE "orders" (
  "id" bigint PRIMARY KEY,
  "user_id" bigint NOT NULL
);
SQL

cat > "${FIXTURE_DIR}/drizzle/meta/0000_snapshot.json" <<'JSON'
{"id":"id-users-0000","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}
JSON

cat > "${FIXTURE_DIR}/drizzle/meta/0001_snapshot.json" <<'JSON'
{"id":"id-orders-0001","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}
JSON

cat > "${FIXTURE_DIR}/drizzle/meta/_journal.json" <<'JSON'
{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000001,"tag":"0000_users","breakpoints":true},{"idx":1,"version":"7","when":1700000002,"tag":"0001_orders","breakpoints":true}]}
JSON

chmod -R a+rX "${TMP_DIR}"

docker_arch="$(docker info --format '{{.Architecture}}')"
case "${docker_arch}" in
  aarch64|arm64)
    LINUX_BIN_NAME="nilgate-linux-arm64"
    ;;
  x86_64|amd64)
    LINUX_BIN_NAME="nilgate-linux-amd64"
    ;;
  *)
    echo "LỖI: kiến trúc Docker không được hỗ trợ: ${docker_arch}" >&2
    exit 1
    ;;
esac

if ! docker image inspect alpine:latest >/dev/null 2>&1; then
  docker pull alpine:latest
fi

cat > "${TMP_DIR}/Dockerfile" <<DOCKERFILE
FROM alpine:latest
COPY ${LINUX_BIN_NAME} /usr/local/bin/nilgate
COPY fixture /work
DOCKERFILE

docker build --pull=false -q -t "${VERIFY_IMAGE}" "${TMP_DIR}" >/dev/null

echo "==> Kiểm chạy version trên alpine:latest --network=none (${docker_arch})"
docker run --rm --network=none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --memory=512m --memory-swap=512m \
  "${VERIFY_IMAGE}" /usr/local/bin/nilgate version --json

echo "==> Kiểm chạy split-head + WASM PG 17.7 trên alpine:latest --network=none"
set +e
docker run --rm --network=none --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  --memory=512m --memory-swap=512m \
  -w /work \
  "${VERIFY_IMAGE}" sh -c '
    set +e
    /usr/bin/time -v /usr/local/bin/nilgate db check --no-diff --format json >/tmp/report.json 2>/tmp/time.log
    rc=$?
    cat /tmp/report.json
    cat /tmp/time.log >&2
    exit "${rc}"
  ' >"${TMP_DIR}/alpine_report.json" 2>"${TMP_DIR}/alpine_time.log"
alpine_rc=$?
set -e

if [ "${alpine_rc}" -ne 1 ]; then
  echo "LỖI: kỳ vọng exit code=1 (FAIL split-head) trên Alpine, nhận ${alpine_rc}" >&2
  cat "${TMP_DIR}/alpine_report.json" >&2
  cat "${TMP_DIR}/alpine_time.log" >&2
  exit 1
fi

for needle in '"status": "FAIL"' '"ruleId": "NG-DB-DRZ-001"' 'split_head'; do
  if ! grep -q "${needle}" "${TMP_DIR}/alpine_report.json"; then
    echo "LỖI: báo cáo JSON trên Alpine thiếu ${needle}" >&2
    cat "${TMP_DIR}/alpine_report.json" >&2
    exit 1
  fi
done

rss_kb="$(awk -F': *' '/Maximum resident set size/ {print $2; exit}' "${TMP_DIR}/alpine_time.log" | tr -d ' \r\n')"
if [ -z "${rss_kb}" ]; then
  echo "LỖI: không trích xuất được Maximum resident set size từ /usr/bin/time -v" >&2
  cat "${TMP_DIR}/alpine_time.log" >&2
  exit 1
fi
rss_mib="$(awk -v kb="${rss_kb}" 'BEGIN {printf "%.2f", kb / 1024}')"
echo "Peak RSS: ${rss_kb} kB (${rss_mib} MiB) <= 512 MiB"

if [ "${rss_kb}" -gt "${MAX_RSS_KB}" ]; then
  echo "LỖI: đỉnh RAM RSS vượt trần 512 MiB (${rss_kb} > ${MAX_RSS_KB} kB)" >&2
  exit 1
fi

echo "==> PASS: 5/5 binary tĩnh < 4.5 MiB .gz & alpine:latest --network=none bắt đúng NG-DB-DRZ-001 (exit 1, Peak RSS ${rss_mib} MiB)"
