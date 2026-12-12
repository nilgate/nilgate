# Hợp đồng Giao tiếp Core Kernel ↔ Phân hệ `db` (`m1-kernel-db-v0`)

Tài liệu này chốt hợp đồng kỹ thuật **`v0`** giữa Core Kernel (`internal/engine`, `internal/config`, `internal/report`, `internal/redact`, `internal/suppression`, `internal/gitdiff`) và phân hệ kiểm chứng CSDL **`dlatch`** (`nilgate db`, Stage 1 → Stage 4) theo đặc tả kiến trúc `04-sdd.md §2`.

## 1. Giao diện Plugin Nội Tiến Trình (`GroupPlugin`)

Mọi phân hệ kiểm chứng trong M1–M2 tích hợp vào Lõi thông qua cổng `engine.GroupPlugin`:

```go
type GroupPlugin interface {
    Name() string
    Run(ctx context.Context, req RunRequest) GroupResult
}
```

- **`RunRequest` (Core Kernel → Plugin):**
  - `WorkDir string`: thư mục làm việc chuẩn hóa của phiên chạy.
  - `Config config.Config`: `GatePolicy` đã xác thực và khóa cứng từ `baseCommitSha` khi có `--policy-base`.
  - `ChangedFiles map[string]bool`: tập tệp tồn tại trong phạm vi thay đổi PR (`nil` khi `--no-diff` hoặc tắt `diffScope`).
  - `ChangedDetails []gitdiff.FileChange`: danh sách đầy đủ sự kiện `A`/`C`/`M`/`R`/`D`/`T` từ `git diff --relative --name-status -z --find-renames --find-copies` (giữ `OldPath` cho `R`/`C` và giữ cả `D` cho *History Guard*).
  - `Redactor *redact.Redactor`: bộ che lọc D8 dùng chung của phiên.
  - `Now time.Time`: mốc thời gian đánh giá UTC tin cậy (`--eval-time` bị cấm khi có `--policy-base` với `ERR_CLOCK_OVERRIDE_FORBIDDEN`).
  - `Lang string`: ngôn ngữ hiển thị hiệu lực (`en` | `vi`).
- **`GroupResult` (Plugin → Core Kernel):**
  - `Group string`: tên nhóm (`"db"`).
  - `Findings []report.Finding`: danh sách phát hiện thô (Lõi sẽ tự xóa mọi cờ `Suppressed`/`SuppressionState` do plugin tự gắn).
  - `CoverageGaps []report.CoverageGap`: giới hạn phủ mô hình (`outOfModel`, `dynamicQueryRef`, v.v.) tách biệt khỏi trạng thái `INCOMPLETE` cấp phiên.
  - `Incomplete bool`, `IncompleteReason string`: báo hiệu thành phần chưa thể kết luận an toàn (bắt buộc ánh xạ mã `3`, không bao giờ thành `0`).
  - `Err error`: lỗi công cụ/hạ tầng nội bộ (ánh xạ mã `2`).

## 2. Các Bất Biến Bắt Buộc của Core Kernel

1. **Khóa `GatePolicy` & `PolicyDigest` toàn phần (`BR-004`, `BR-009`):**
   - Khi có `--policy-base`, `GatePolicy` được dò và đọc trực tiếp từ cây đối tượng Git của `baseCommitSha` trước working tree (`PolicySource = "git:<baseCommitSha>"`).
   - `PolicyDigest` (`sha256:<64-hex>`) băm JSON chuẩn hóa toàn bộ `version`, `defaultMode`, `diffScope`, `approvers`, `rules` và `groups.db` (loại trừ trường hiển thị `lang`).
2. **Chủ quyền miễn trừ `nilgate-ignore` (`BR-005`, `BR-006`, `BR-007`):**
   - Chỉ đọc từ token chú thích SQL thật (`SQL_COMMENT`, `C_STYLE_COMMENT`); tẩy chỉ thị ngoại lai (`squawk-ignore`, `pgfence-ignore`) đồng độ dài byte.
   - Miễn trừ mới hoặc trên tệp bị sửa trong PR luôn mang trạng thái `pending` (ghi vào `newSuppressions[]` và `Finding.suppressionState = "pending"`, giữ `suppressed = false`, không hạ được `FAIL`).
3. **Kẹp `modeCeiling` & Hợp nhất Mã Thoát (`BR-001`, `BR-002`, `BR-003`):**
   - Mọi quy tắc đều bị kẹp `effectiveMode = min(policy.EffectiveMode(ruleId), modeCeiling)` theo thứ tự `off < advisory < blocking` (`NG-CORE-POL-001` có trần `advisory`).
   - Thứ tự ưu tiên mã thoát bất biến: **`2` (lỗi cấu hình/chính sách/canary/output) > `1` (`FAIL` blocking) > `3` (`INCOMPLETE`) > `0` (`PASS`)**.
4. **Che Lọc Đệ Quy, Mã Hóa Theo Kênh & Chốt `CanaryGate` (`BR-010`, `BR-012`..`BR-015`):**
   - Toàn bộ chuỗi trong `Findings`, `TargetObject`, `CoverageGaps`, `NewSuppressions`, `IncompleteReason` đi qua `Redactor` (`d8.v2`, `NFKC`) và mã hóa đúng kênh (`text`, `markdown`, `json`, `sarif`).
   - Khi `CanaryGate` thất bại (`canaryPassed == false`): xóa trắng `Findings`, `CoverageGaps`, `NewSuppressions`, `IncompleteReason`, không in chi tiết báo cáo và thoát mã `2` (`ERR_REDACTION_CANARY_FAILED`).
   - Đầu ra `--output` đi qua lớp bảo vệ chống symlink ở mọi độ sâu và chống ghi đè tệp nguồn/git-tracked (`ERR_UNSAFE_OUTPUT_PATH`, ghi nguyên tử `0600`).

## 3. Bộ Lược Đồ JSON Schema Draft 2020-12 (`contracts/schemas/`)

Tất cả 5 tạo phẩm chuẩn hóa đều dùng JSON Schema Draft 2020-12 (`additionalProperties: false` trên mọi object cố định) và duy trì tương thích ngược `SchemaVersion = "0.1.0"`:

| Tạo phẩm | Tệp Schema | Giai đoạn |
|---|---|---|
| `GatePolicy` (`nilgate.yaml`) | [`contracts/schemas/gate-policy.schema.json`](schemas/gate-policy.schema.json) | Stage 1–4 |
| `EvidenceReport` (`v0.1.0`) | [`contracts/schemas/evidence-report.schema.json`](schemas/evidence-report.schema.json) | Stage 1–4 |
| `CatalogSnapshot` (`v0.1.0`) | [`contracts/schemas/catalog-snapshot.schema.json`](schemas/catalog-snapshot.schema.json) | Stage 2 |
| `SubsetPolicy` (`v0.1.0`) | [`contracts/schemas/subset-policy.schema.json`](schemas/subset-policy.schema.json) | Stage 3 |
| `BackupManifest` (`v0.1.0`) | [`contracts/schemas/backup-manifest.schema.json`](schemas/backup-manifest.schema.json) | Stage 4 |
