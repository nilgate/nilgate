#!/usr/bin/env bash
# Script đối chiếu digest bất biến, rào chắn từng service Compose SIT và log triển khai (10-setup-and-ops §5.2, HL-42).
set -euo pipefail
IFS=$'\n\t'

EXPECTED_DIGEST=""
IMAGE_REF=""
COMPOSE_FILE=""
DEPLOY_LOG=""

die() {
  printf 'verify_digest: %s\n' "$1" >&2
  exit 1
}

normalize_path() {
  case "$1" in
    -*) printf './%s' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --expected-digest)
        [ "$#" -ge 2 ] || die "thiếu giá trị cho --expected-digest"
        EXPECTED_DIGEST="$2"
        shift 2
        ;;
      --image-ref)
        [ "$#" -ge 2 ] || die "thiếu giá trị cho --image-ref"
        IMAGE_REF="$2"
        shift 2
        ;;
      --compose-file)
        [ "$#" -ge 2 ] || die "thiếu giá trị cho --compose-file"
        COMPOSE_FILE="$2"
        shift 2
        ;;
      --deploy-log)
        [ "$#" -ge 2 ] || die "thiếu giá trị cho --deploy-log"
        DEPLOY_LOG="$2"
        shift 2
        ;;
      *)
        die "tham số không được hỗ trợ: $1"
        ;;
    esac
  done
}

validate_inputs() {
  local digest_re='^sha256:[0-9a-f]{64}$'
  local ref_re='^[a-z0-9][a-z0-9._/-]*[a-z0-9]@sha256:[0-9a-f]{64}$'
  [[ "$EXPECTED_DIGEST" =~ $digest_re ]] || die "expected-digest không đúng chuẩn sha256:<64-hex>"
  [[ "$IMAGE_REF" =~ $ref_re ]] || die "image-ref phải ở dạng <repo>@sha256:<64-hex> không có tag động"
  local ref_digest="${IMAGE_REF#*@}"
  [ "$ref_digest" = "$EXPECTED_DIGEST" ] || die "digest trong image-ref không khớp expected-digest"

  [ -n "$COMPOSE_FILE" ] || die "bắt buộc truyền --compose-file"
  COMPOSE_FILE="$(normalize_path "$COMPOSE_FILE")"
  [ ! -L "$COMPOSE_FILE" ] || die "từ chối compose-file là symlink"
  [ -f "$COMPOSE_FILE" ] && [ -r "$COMPOSE_FILE" ] || die "compose-file không phải tệp thường đọc được"

  if [ -n "$DEPLOY_LOG" ]; then
    DEPLOY_LOG="$(normalize_path "$DEPLOY_LOG")"
    [ ! -L "$DEPLOY_LOG" ] || die "từ chối deploy-log là symlink"
    [ -f "$DEPLOY_LOG" ] && [ -r "$DEPLOY_LOG" ] || die "deploy-log không phải tệp thường đọc được"
  fi
}

verify_compose_file() {
  local awk_prog='
function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
function unquote(s) {
  s = trim(s)
  if ((substr(s,1,1)=="\"" && substr(s,length(s),1)=="\"") || (substr(s,1,1)=="\047" && substr(s,length(s),1)=="\047")) s = substr(s,2,length(s)-2)
  return s
}
function fail(msg) { print "verify_digest: " msg > "/dev/stderr"; failed = 1; exit 1 }
function check_svc() {
  if (cur_svc == "") return
  if (!has_img || !has_ro || !has_user || !has_restart || !has_nnp || !has_cap_all) {
    fail("service " cur_svc " thiếu rào chắn bắt buộc (image/read_only/user/restart/security_opt/cap_drop)")
  }
}
BEGIN { expected_ref = ENVIRON["EXPECTED_IMAGE_REF"]; in_services = 0; svc_indent = -1; prop_indent = -1; cur_svc = ""; svc_count = 0; failed = 0 }
{
  sub(/\r$/, ""); if ($0 ~ /^[[:space:]]*$/ || $0 ~ /^[[:space:]]*#/) next
  line = $0; sub(/[[:space:]]+#.*$/, "", line)
  if (index(line, "docker.sock") > 0) fail("compose-file phát hiện mount docker.sock")
  match(line, /[^ ]/); indent = RSTART - 1
  if (indent == 0) {
    check_svc(); cur_svc = ""
    if (line ~ /^services:[[:space:]]*$/) { in_services = 1; svc_indent = -1; prop_indent = -1 } else { in_services = 0 }
    next
  }
  if (!in_services) next
  if (svc_indent < 0) svc_indent = indent
  if (indent == svc_indent) {
    check_svc()
    if (line !~ /^[[:space:]]+[A-Za-z0-9_.-]+:[[:space:]]*$/) fail("khai báo service không hợp lệ: " trim(line))
    cur_svc = trim(line); sub(/:$/, "", cur_svc); svc_count++
    prop_indent = -1; has_img = 0; has_ro = 0; has_user = 0; has_restart = 0; has_nnp = 0; has_cap_all = 0; in_secopt = 0; in_capdrop = 0; next
  }
  if (cur_svc == "") next
  if (prop_indent < 0) prop_indent = indent
  t = trim(line)
  if (t ~ /^-[[:space:]]+/ && (in_secopt || in_capdrop)) {
    item = unquote(substr(t, 2))
    if (in_secopt && item == "no-new-privileges:true") has_nnp = 1
    if (in_capdrop && item == "ALL") has_cap_all = 1
    next
  }
  if (indent == prop_indent) {
    in_secopt = 0; in_capdrop = 0; colon = index(t, ":"); if (colon == 0) next
    key = trim(substr(t, 1, colon - 1)); rawv = trim(substr(t, colon + 1)); val = unquote(rawv)
    if (key == "build" || key == "ports") fail("service " cur_svc " vi phạm HL-42: cấm " key ":")
    if (key == "image") { if (val != expected_ref) fail("service " cur_svc " lệch image-ref"); has_img = 1 }
    else if (key == "read_only") { if (val != "true") fail("service " cur_svc " read_only != true"); has_ro = 1 }
    else if (key == "user") { if (val != "10001:10001") fail("service " cur_svc " user != 10001:10001"); has_user = 1 }
    else if (key == "restart") { if (val != "no") fail("service " cur_svc " restart != no"); has_restart = 1 }
    else if (key == "security_opt") { if (rawv ~ /no-new-privileges:true/) has_nnp = 1; else in_secopt = 1 }
    else if (key == "cap_drop") { if (rawv ~ /\[[[:space:]]*["\047]?ALL["\047]?[[:space:]]*\]/) has_cap_all = 1; else in_capdrop = 1 }
  }
}
END { if (failed) exit 1; check_svc(); if (svc_count < 1) fail("compose-file không có service nào") }
'
  EXPECTED_IMAGE_REF="$IMAGE_REF" awk "$awk_prog" < "$COMPOSE_FILE"
}

verify_deploy_log() {
  if [ -z "$DEPLOY_LOG" ]; then
    return 0
  fi
  local rc=0
  grep -qE -- '(^|[^A-Za-z0-9_])(Building|Built)([^A-Za-z0-9_]|$)' "$DEPLOY_LOG" || rc=$?
  if [ "$rc" -eq 0 ]; then
    die "deploy-log chứa dấu hiệu build trên host (Building/Built) — vi phạm 10-setup-and-ops §5.2"
  elif [ "$rc" -gt 1 ]; then
    die "không đọc được deploy-log để kiểm tra Building/Built"
  fi
}

verify_runtime_digest() {
  local digests=""
  if ! digests="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' -- "$IMAGE_REF")"; then
    die "docker image inspect thất bại cho image-ref"
  fi
  local matched=0
  local line=""
  while IFS= read -r line; do
    line="${line%$'\r'}"
    if [ "$line" = "$IMAGE_REF" ]; then
      matched=1
      break
    fi
  done <<< "$digests"
  [ "$matched" -eq 1 ] || die "RepoDigests trên Docker host không khớp chính xác image-ref"
}

main() {
  parse_args "$@"
  validate_inputs
  verify_compose_file
  verify_deploy_log
  verify_runtime_digest
  printf 'OK: verified immutable digest %s\n' "$IMAGE_REF"
}

main "$@"
