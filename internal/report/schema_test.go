package report_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/config"
)

func TestContractDocAndAllFiveSchemasDraft202012(t *testing.T) {
	t.Run("hợp đồng m1-kernel-db-v0.md và cả 5 JSON Schema Draft 2020-12 tồn tại và hợp lệ", func(t *testing.T) {
		docPath := filepath.Join("..", "..", "contracts", "m1-kernel-db-v0.md")
		docBytes, err := os.ReadFile(docPath)
		if err != nil || len(docBytes) == 0 {
			t.Fatalf("thiếu tài liệu hợp đồng %s: %v", docPath, err)
		}
		for _, marker := range []string{"GroupPlugin", "RunRequest", "GroupResult", "PolicyDigest", "CanaryGate", "modeCeiling"} {
			if !strings.Contains(string(docBytes), marker) {
				t.Fatalf("contracts/m1-kernel-db-v0.md thiếu nội dung %q", marker)
			}
		}

		schemaFiles := []string{
			"gate-policy.schema.json",
			"evidence-report.schema.json",
			"catalog-snapshot.schema.json",
			"subset-policy.schema.json",
			"backup-manifest.schema.json",
		}
		for _, name := range schemaFiles {
			doc := loadContractSchema(t, name)
			if doc.root["$schema"] != draft202012URI {
				t.Fatalf("%s phải khai báo $schema Draft 2020-12, nhận: %v", name, doc.root["$schema"])
			}
			if doc.root["$id"] == nil || doc.root["title"] == nil {
				t.Fatalf("%s thiếu $id hoặc title", name)
			}
		}
	})
}

func TestGatePolicySchemaPositiveAndNegative(t *testing.T) {
	doc := loadContractSchema(t, "gate-policy.schema.json")

	t.Run("mẫu hợp lệ từ config.Default, cấu hình đầy đủ §2.2 và tối giản vượt qua schema", func(t *testing.T) {
		defJSON, err := json.Marshal(config.Default())
		if err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string][]byte{
			"Default": defJSON,
			"Full":    marshalFullGatePolicyJSON(t),
			"Minimal": []byte(`{"version":"0"}`),
		} {
			if err := doc.validateJSON(raw); err != nil {
				t.Fatalf("GatePolicy %s phải hợp lệ: %v\nJSON=%s", name, err, string(raw))
			}
		}
	})

	t.Run("từ chối trường lạ, thiếu version, enum sai và ngưỡng âm trong GatePolicy", func(t *testing.T) {
		badCases := map[string]string{
			"thiếu version":        `{"lang":"en"}`,
			"trường lạ ở root":     `{"version":"0","extra":true}`,
			"trường lạ trong db":   `{"version":"0","groups":{"db":{"unknownKey":1}}}`,
			"ormProfile sai":       `{"version":"0","groups":{"db":{"ormProfile":"sequelize"}}}`,
			"defaultMode sai":      `{"version":"0","defaultMode":"strict"}`,
			"smallTableMaxRows âm": `{"version":"0","groups":{"db":{"snapshot":{"smallTableMaxRows":-1}}}}`,
		}
		for name, raw := range badCases {
			if err := doc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("GatePolicy %s phải bị từ chối bởi schema", name)
			}
		}
	})
}

func TestEvidenceReportSchemaPositiveAndNegative(t *testing.T) {
	doc := loadContractSchema(t, "evidence-report.schema.json")

	t.Run("EvidenceReport thật sinh từ Engine.Execute khớp 100% evidence-report.schema.json", func(t *testing.T) {
		raw := generateRealEvidenceReportJSON(t)
		if err := doc.validateJSON(raw); err != nil {
			t.Fatalf("EvidenceReport thật không khớp schema: %v\nJSON=%s", err, string(raw))
		}
	})

	t.Run("từ chối trường lạ, thiếu policyDigest, exitCode sai và date-time sai trong EvidenceReport", func(t *testing.T) {
		base := string(generateRealEvidenceReportJSON(t))
		badCases := map[string]string{
			"trường lạ ở root":   strings.Replace(base, `"schemaVersion":"0.1.0"`, `"schemaVersion":"0.1.0","extraField":1`, 1),
			"exitCode ngoài 0-3": strings.Replace(base, `"exitCode":0`, `"exitCode":9`, 1),
			"status sai enum":    strings.Replace(base, `"status":"PASS"`, `"status":"UNKNOWN"`, 1),
			"policyDigest sai":   strings.Replace(base, `"policyDigest":"sha256:`, `"policyDigest":"md5:`, 1),
			"generatedAt sai":    strings.Replace(base, `"2026-12-10T14:00:00Z"`, `"not-a-timestamp"`, 1),
			"thiếu trường gốc":   `{"schemaVersion":"0.1.0"}`,
		}
		for name, raw := range badCases {
			if err := doc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("EvidenceReport %s phải bị từ chối bởi schema", name)
			}
		}
	})
}

func TestStage2To4ArtifactSchemasPositiveAndNegative(t *testing.T) {
	t.Run("CatalogSnapshot: mẫu chuẩn pass và các ca lỗi bị từ chối", func(t *testing.T) {
		doc := loadContractSchema(t, "catalog-snapshot.schema.json")
		if err := doc.validateJSON([]byte(validCatalogSnapshotJSON)); err != nil {
			t.Fatalf("CatalogSnapshot chuẩn phải hợp lệ: %v", err)
		}
		bad := []string{
			strings.Replace(validCatalogSnapshotJSON, `"environment": "production"`, `"environment": "production", "extra": 1`, 1),
			strings.Replace(validCatalogSnapshotJSON, `"partitioned_parent"`, `"view"`, 1),
			strings.Replace(validCatalogSnapshotJSON, `"relpages": 12000`, `"relpages": -5`, 1),
			strings.Replace(validCatalogSnapshotJSON, `"sha256:0123`, `"sha1:0123`, 1),
		}
		for i, raw := range bad {
			if err := doc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("CatalogSnapshot ca âm #%d phải bị từ chối", i)
			}
		}
	})

	t.Run("SubsetPolicy: mẫu chuẩn pass và các ca lỗi bị từ chối", func(t *testing.T) {
		doc := loadContractSchema(t, "subset-policy.schema.json")
		if err := doc.validateJSON([]byte(validSubsetPolicyJSON)); err != nil {
			t.Fatalf("SubsetPolicy chuẩn phải hợp lệ: %v", err)
		}
		bad := []string{
			strings.Replace(validSubsetPolicyJSON, `"status": "confirmed"`, `"status": "confirmed", "extra": 1`, 1),
			strings.Replace(validSubsetPolicyJSON, `"example.invalid"`, `"corp.com"`, 1),
			strings.Replace(validSubsetPolicyJSON, `"maxRows": 100000`, `"maxRows": 0`, 1),
			strings.Replace(validSubsetPolicyJSON, `"email_det"`, `"random_fn"`, 1),
		}
		for i, raw := range bad {
			if err := doc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("SubsetPolicy ca âm #%d phải bị từ chối", i)
			}
		}
	})

	t.Run("BackupManifest: mẫu chuẩn pass và các ca lỗi bị từ chối", func(t *testing.T) {
		doc := loadContractSchema(t, "backup-manifest.schema.json")
		if err := doc.validateJSON([]byte(validBackupManifestJSON)); err != nil {
			t.Fatalf("BackupManifest chuẩn phải hợp lệ: %v", err)
		}
		bad := []string{
			strings.Replace(validBackupManifestJSON, `"pgMajor": 16`, `"pgMajor": 16, "extra": 1`, 1),
			strings.Replace(validBackupManifestJSON, `"pgMajor": 16`, `"pgMajor": 12`, 1),
			strings.Replace(validBackupManifestJSON, `"pgMajor": 16`, `"pgMajor": 19`, 1),
			strings.Replace(validBackupManifestJSON, `"pg_dump_custom"`, `"plain_sql"`, 1),
			strings.Replace(validBackupManifestJSON, `"expectedRows": 1200`, `"expectedRows": -1`, 1),
			strings.Replace(validBackupManifestJSON, `"ed25519"`, `"rsa"`, 1),
		}
		for i, raw := range bad {
			if err := doc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("BackupManifest ca âm #%d phải bị từ chối", i)
			}
		}
	})
}

func TestSchemaNestedAndEdgeNegativeCases(t *testing.T) {
	t.Run("từ chối emailDomain giả mạo, float trên integer, vượt uint32, hash sai và trường lạ lồng nhau", func(t *testing.T) {
		subsetDoc := loadContractSchema(t, "subset-policy.schema.json")
		for _, okDomain := range []string{".invalid", "example.invalid", "sub-1.tenant.invalid"} {
			raw := strings.Replace(validSubsetPolicyJSON, `"example.invalid"`, `"`+okDomain+`"`, 1)
			if err := subsetDoc.validateJSON([]byte(raw)); err != nil {
				t.Fatalf("emailDomain hợp lệ %q bị từ chối: %v", okDomain, err)
			}
		}
		subsetBad := map[string]string{
			"emailDomain_chua_duong_dan": strings.Replace(validSubsetPolicyJSON, `"example.invalid"`, `"attacker@evil.com/.invalid"`, 1),
			"emailDomain_hai_dau_cham":   strings.Replace(validSubsetPolicyJSON, `"example.invalid"`, `"..invalid"`, 1),
			"truong_la_long_nhau_column": strings.Replace(validSubsetPolicyJSON, `"transformer": "email_det"`, `"transformer": "email_det", "extra": true`, 1),
		}
		for name, raw := range subsetBad {
			if err := subsetDoc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("SubsetPolicy %s phải bị từ chối", name)
			}
		}

		catDoc := loadContractSchema(t, "catalog-snapshot.schema.json")
		catBad := map[string]string{
			"relpages_so_thuc": strings.Replace(validCatalogSnapshotJSON, `"relpages": 12000`, `"relpages": 12.5`, 1),
			"oid_vuot_uint32":  strings.Replace(validCatalogSnapshotJSON, `"oid": 16384`, `"oid": 4294967296`, 1),
		}
		for name, raw := range catBad {
			if err := catDoc.validateJSON([]byte(raw)); err == nil {
				t.Fatalf("CatalogSnapshot %s phải bị từ chối", name)
			}
		}

		policyDoc := loadContractSchema(t, "gate-policy.schema.json")
		policyBad := []struct {
			name, raw, wantErr string
		}{
			{"expectedDatabaseHash_md5", `{"version":"0","groups":{"db":{"snapshot":{"expectedDatabaseHash":"md5:1234"}}}}`, "expectedDatabaseHash"},
			{"truong_la_long_nhau_rules", `{"version":"0","rules":{"NG-DB-DRZ-003":{"mode":"blocking","extra":1}}}`, "extra"},
		}
		for _, tc := range policyBad {
			err := policyDoc.validateJSON([]byte(tc.raw))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("GatePolicy %s kỳ vọng lỗi chứa %q, nhận: %v", tc.name, tc.wantErr, err)
			}
		}

		// Kiểm chứng validator fail-closed khi gặp format lạ chưa được hỗ trợ.
		unknownFmt, err := parseSchemaDoc([]byte(`{"type":"string","format":"uri"}`))
		if err != nil {
			t.Fatalf("parse schema thử nghiệm: %v", err)
		}
		if err := unknownFmt.validateJSON([]byte(`"https://example.invalid"`)); err == nil {
			t.Fatalf("validator phải fail-closed khi gặp format lạ")
		}
	})
}
