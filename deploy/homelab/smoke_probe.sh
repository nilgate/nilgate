#!/usr/bin/env bash
# Script thẩm định promote thủ công đúng digest từ SIT lên Production (toni) và probe PostgreSQL read-only (10-setup-and-ops §5.3–5.4).
set -euo pipefail
set -E
IFS=$'\n\t'

GHCR_DIGEST=""
SIT_DIGEST=""
IMAGE_REF=""
COMPOSE_FILE=""
DEPLOY_LOG=""
PGPASS_FILE=""

die() {
  printf 'smoke_probe: %s\n' "$1" >&2
  exit 2
}

trap 'printf "smoke_probe: lỗi không mong đợi tại dòng %s\n" "$LINENO" >&2; exit 2' ERR

normalize_path() {
  case "$1" in
    -*) printf './%s' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

get_file_mode() {
  local target="$1"
  local mode=""
  if mode="$(stat -c '%a' -- "$target" 2>/dev/null)" && [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s' "$mode"; return 0
  fi
  if mode="$(stat -f '%Lp' -- "$target" 2>/dev/null)" && [[ "$mode" =~ ^[0-7]{3,4}$ ]]; then
    printf '%s' "$mode"; return 0
  fi
  return 1
}

check_regular_file() {
  local label="$1" path="$2"
  [ ! -L "$path" ] || die "từ chối ${label} là symlink"
  [ -f "$path" ] && [ -r "$path" ] || die "${label} không phải tệp thường đọc được"
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --ghcr-digest) [ "$#" -ge 2 ] || die "thiếu --ghcr-digest"; GHCR_DIGEST="$2"; shift 2 ;;
      --sit-digest) [ "$#" -ge 2 ] || die "thiếu --sit-digest"; SIT_DIGEST="$2"; shift 2 ;;
      --image-ref) [ "$#" -ge 2 ] || die "thiếu --image-ref"; IMAGE_REF="$2"; shift 2 ;;
      --compose-file) [ "$#" -ge 2 ] || die "thiếu --compose-file"; COMPOSE_FILE="$2"; shift 2 ;;
      --deploy-log) [ "$#" -ge 2 ] || die "thiếu --deploy-log"; DEPLOY_LOG="$2"; shift 2 ;;
      --pgpass-file) [ "$#" -ge 2 ] || die "thiếu --pgpass-file"; PGPASS_FILE="$2"; shift 2 ;;
      *) die "tham số không được hỗ trợ" ;;
    esac
  done
}

validate_inputs() {
  local digest_re='^sha256:[0-9a-f]{64}$'
  local ref_re='^[a-z0-9][a-z0-9._/-]*[a-z0-9]@sha256:[0-9a-f]{64}$'
  [[ "$GHCR_DIGEST" =~ $digest_re ]] || die "ghcr-digest không đúng chuẩn sha256:<64-hex>"
  [[ "$SIT_DIGEST" =~ $digest_re ]] || die "sit-digest không đúng chuẩn sha256:<64-hex>"
  [[ "$IMAGE_REF" =~ $ref_re ]] || die "image-ref phải ở dạng <repo>@sha256:<64-hex>"

  [ -n "$COMPOSE_FILE" ] || die "bắt buộc truyền --compose-file"
  COMPOSE_FILE="$(normalize_path "$COMPOSE_FILE")"
  check_regular_file "compose-file" "$COMPOSE_FILE"

  if [ -n "$DEPLOY_LOG" ]; then
    DEPLOY_LOG="$(normalize_path "$DEPLOY_LOG")"
    check_regular_file "deploy-log" "$DEPLOY_LOG"
  fi
  if [ -n "$PGPASS_FILE" ]; then
    PGPASS_FILE="$(normalize_path "$PGPASS_FILE")"
    check_regular_file "pgpass-file" "$PGPASS_FILE"
    local mode=""
    mode="$(get_file_mode "$PGPASS_FILE")" || die "không đọc được quyền tệp pgpass-file"
    [ "$mode" = "600" ] || [ "$mode" = "0600" ] || die "pgpass-file bắt buộc có quyền 0600"
    export PGPASSFILE="$PGPASS_FILE"
  fi
}

verify_digests_and_base_guards() {
  [ "$GHCR_DIGEST" = "$SIT_DIGEST" ] || die "ghcr-digest không khớp sit-digest (cấm promote lệch digest)"
  local ref_digest="${IMAGE_REF#*@}"
  [ "$ref_digest" = "$GHCR_DIGEST" ] || die "digest trong image-ref không khớp ghcr-digest"

  local script_dir=""
  script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  local verifier="${script_dir}/verify_digest.sh"
  [ ! -L "$verifier" ] && [ -f "$verifier" ] && [ -x "$verifier" ] || die "không tìm thấy verify_digest.sh hợp lệ cạnh smoke_probe.sh"

  local -a vargs=(--expected-digest "$GHCR_DIGEST" --image-ref "$IMAGE_REF" --compose-file "$COMPOSE_FILE")
  if [ -n "$DEPLOY_LOG" ]; then
    vargs+=(--deploy-log "$DEPLOY_LOG")
  fi
  if ! "$verifier" "${vargs[@]}"; then
    die "verify_digest.sh từ chối digest, compose hoặc RepoDigests trên host"
  fi
}

verify_prod_isolation() {
  local awk_iso='
function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
function fail(msg) { print "smoke_probe: " msg > "/dev/stderr"; failed = 1; exit 1 }
BEGIN { in_net = 0; net_indent = -1; has_top_net = 0; failed = 0 }
{
  sub(/\r$/, ""); if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*#/) next
  line = $0; sub(/[[:space:]]+#.*$/, "", line)
  if (index(line, "db-sit") > 0 || index(line, "ed25519_sit") > 0 || index(line, "subset-job") > 0 || index(line, "restore-drill") > 0 || line ~ /(^|[^A-Za-z0-9_])storage([^A-Za-z0-9_]|$)/) {
    fail("compose prod vi phạm cô lập cụm (db-sit/storage/ed25519_sit/subset-job/restore-drill)")
  }
  match(line, /[^ ]/); indent = RSTART - 1; t = trim(line)
  if (indent == 0) { in_net = (line ~ /^networks:[[:space:]]*$/); net_indent = -1; next }
  if (!in_net) next
  if (net_indent < 0) net_indent = indent
  if (indent == net_indent) {
    nkey = trim(substr(t, 1, index(t, ":") - 1))
    if (nkey != "db-prod") fail("mạng top-level ngoài db-prod bị cấm trên prod: " nkey)
    has_top_net = 1
  }
}
END { if (failed) exit 1; if (!has_top_net) fail("compose prod thiếu khai báo mạng top-level db-prod") }
'
  if ! awk "$awk_iso" < "$COMPOSE_FILE"; then
    die "kiểm tra cô lập cụm Production thất bại"
  fi
}

verify_prod_service_limits() {
  local awk_svc='
function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
function unquote(s) { s = trim(s); if ((substr(s,1,1)=="\"" && substr(s,length(s),1)=="\"") || (substr(s,1,1)=="\047" && substr(s,length(s),1)=="\047")) s = substr(s,2,length(s)-2); return s }
function parse_mem(v, s) {
  s = tolower(unquote(v))
  if (s ~ /^[0-9]+$/) return s + 0
  if (s ~ /^[0-9]+b$/) { sub(/b$/, "", s); return s + 0 }
  if (s ~ /^[0-9]+(k|kb|kib)$/) { sub(/(k|kb|kib)$/, "", s); return (s + 0) * 1024 }
  if (s ~ /^[0-9]+(m|mb|mib)$/) { sub(/(m|mb|mib)$/, "", s); return (s + 0) * 1048576 }
  if (s ~ /^[0-9]+(g|gb|gib)$/) { sub(/(g|gb|gib)$/, "", s); return (s + 0) * 1073741824 }
  return -1
}
function fail(msg) { print "smoke_probe: " msg > "/dev/stderr"; failed = 1; exit 1 }
BEGIN { in_svc = 0; svc_indent = -1; prop_indent = -1; svc_count = 0; failed = 0 }
{
  sub(/\r$/, ""); if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*#/) next
  line = $0; sub(/[[:space:]]+#.*$/, "", line); match(line, /[^ ]/); indent = RSTART - 1; t = trim(line)
  if (indent == 0) { in_svc = (line ~ /^services:[[:space:]]*$/); svc_indent = -1; prop_indent = -1; in_env = 0; in_net = 0; next }
  if (!in_svc) next
  if (svc_indent < 0) svc_indent = indent
  if (indent == svc_indent) {
    if (t != "dlatch-prod-catalog-job:") fail("prod chỉ cho phép 1 service dlatch-prod-catalog-job")
    svc_count++; if (svc_count > 1) fail("prod cấm khai báo nhiều hơn 1 service")
    prop_indent = -1; in_env = 0; in_net = 0; next
  }
  if (prop_indent < 0) prop_indent = indent
  if (indent == prop_indent) {
    in_env = 0; in_net = 0; net_item_indent = -1; colon = index(t, ":"); if (colon == 0) next
    key = trim(substr(t, 1, colon - 1)); rawv = trim(substr(t, colon + 1)); val = unquote(rawv)
    if (key == "mem_limit") { mb = parse_mem(val); if (mb <= 0 || mb > 268435456) fail("mem_limit vượt trần 256M"); has_mem = 1 }
    else if (key == "cpus") { if (val !~ /^[0-9]+(\.[0-9]+)?$/ || (val + 0) <= 0 || (val + 0) > 0.5) fail("cpus vượt trần 0.5"); has_cpus = 1 }
    else if (key == "environment") { in_env = 1 }
    else if (key == "networks") {
      if (rawv ~ /^\[/) { if (rawv !~ /^\[[[:space:]]*["\047]?db-prod["\047]?[[:space:]]*\]$/) fail("mạng inline ngoài db-prod"); has_net = 1 }
      else { in_net = 1 }
    }
    next
  }
  if (in_env && t ~ /(^|^-[[:space:]]*["\047]?)DLATCH_SIGNING_KEY_PATH[:=]/) {
    if (t ~ /^DLATCH_SIGNING_KEY_PATH:[[:space:]]*["\047]?\/run\/secrets\/dlatch\/ed25519_prod\.key["\047]?$/ || t ~ /^-[[:space:]]*["\047]?DLATCH_SIGNING_KEY_PATH=\/run\/secrets\/dlatch\/ed25519_prod\.key["\047]?$/) has_key = 1
    else fail("DLATCH_SIGNING_KEY_PATH trên prod bắt buộc là /run/secrets/dlatch/ed25519_prod.key")
  }
  if (in_net) {
    if (net_item_indent < 0) net_item_indent = indent
    if (indent == net_item_indent) {
      if (t ~ /^-[[:space:]]+/) item = unquote(substr(t, 2)); else item = unquote(substr(t, 1, index(t, ":") - 1))
      if (item != "db-prod") fail("service prod chỉ được gắn mạng db-prod"); has_net = 1
    }
  }
}
END { if (failed) exit 1; if (svc_count != 1 || !has_mem || !has_cpus || !has_key || !has_net) fail("compose prod thiếu ràng buộc bắt buộc (service/mem_limit/cpus/ed25519_prod.key/db-prod)") }
'
  awk "$awk_svc" < "$COMPOSE_FILE" || die "kiểm tra trần tài nguyên và khóa ký Production thất bại"
}

verify_pg_probe() {
  [ -n "${PGHOST:-}" ] || die "bắt buộc cung cấp PGHOST"
  [ -n "${PGDATABASE:-}" ] || die "bắt buộc cung cấp PGDATABASE"
  [ -n "${PGUSER:-}" ] || die "bắt buộc cung cấp PGUSER"
  [ "$PGUSER" = "dlatch_catalog_ro" ] || die "PGUSER bắt buộc phải là dlatch_catalog_ro"
  command -v psql >/dev/null 2>&1 || die "không tìm thấy lệnh psql trong PATH"

  export PGPORT="${PGPORT:-5432}"
  export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-5}"
  export PGAPPNAME="dlatch-smoke-probe"

  local probe_out=""
  if ! probe_out="$(psql -X -q -t -A -v ON_ERROR_STOP=1 2>/dev/null <<'SQL'
DO $$
DECLARE
  v_class_count bigint;
  v_foreign_count bigint;
  v_stat_blocked boolean := false;
BEGIN
  IF current_user <> 'dlatch_catalog_ro' THEN RAISE EXCEPTION 'invalid_user'; END IF;
  IF current_setting('default_transaction_read_only') <> 'on' THEN RAISE EXCEPTION 'not_read_only'; END IF;
  IF current_setting('statement_timeout') <> '10s' THEN RAISE EXCEPTION 'invalid_timeout'; END IF;
  SELECT count(*) INTO v_class_count FROM pg_catalog.pg_class;
  IF v_class_count <= 0 THEN RAISE EXCEPTION 'empty_pg_class'; END IF;
  SELECT count(*) INTO v_foreign_count FROM pg_catalog.pg_foreign_server;
  IF v_foreign_count <> 0 THEN RAISE EXCEPTION 'foreign_server_detected'; END IF;
  BEGIN
    PERFORM 1 FROM pg_catalog.pg_statistic LIMIT 1;
  EXCEPTION
    WHEN insufficient_privilege THEN v_stat_blocked := true;
  END;
  IF NOT v_stat_blocked THEN RAISE EXCEPTION 'pg_statistic_readable'; END IF;
END
$$;
SELECT 'PROBE_OK';
SQL
  )"; then
    die "probe PostgreSQL dưới dlatch_catalog_ro thất bại (kiểm tra kết nối, quyền role và cô lập cụm)"
  fi
  probe_out="${probe_out%$'\r'}"
  [ "$probe_out" = "PROBE_OK" ] || die "probe PostgreSQL không trả kết quả PROBE_OK hợp lệ"
}

main() {
  parse_args "$@"
  validate_inputs
  verify_digests_and_base_guards
  verify_prod_isolation
  verify_prod_service_limits
  verify_pg_probe
  printf 'OK: promoted digest %s verified on prod\n' "$IMAGE_REF"
}

main "$@"
