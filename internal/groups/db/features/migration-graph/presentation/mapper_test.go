package presentation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestMapVerifyOutput_GraphAndHistoryViolations(t *testing.T) {
	t.Run("TC-015 & TC-016: ánh xạ NG-DB-DRZ-001 và NG-DB-DRZ-004 song ngữ en/vi với 0% literal SQL", func(t *testing.T) {
		out := application.VerifyGraphOutput{
			MigrationDirExists: true,
			ResolvedProfile:    domain.ProfileDrizzleJournalV0,
			GraphResult: domain.GraphVerifyResult{
				Valid: false,
				Violations: []domain.GraphViolation{
					{Kind: domain.ViolationSplitHead, ArtifactFile: "drizzle/meta/0001_snapshot.json", ArtifactID: "id-0", RelatedIDs: []string{"id-1a", "id-1b"}},
					{Kind: domain.ViolationMissingSQL, ArtifactFile: "drizzle/0002_missing.sql", Tag: "0002_missing"},
					{Kind: domain.ViolationCycle, ArtifactFile: "drizzle/meta/0003_snapshot.json", RelatedIDs: []string{"a", "b"}},
				},
			},
			HistoryViolations: []domain.HistoryViolation{
				{Kind: domain.HistoryViolationDeleted, ArtifactFile: "drizzle/0000_init.sql", Tag: "0000_init"},
				{Kind: domain.HistoryViolationRenamed, ArtifactFile: "drizzle/0001_old.sql", NewPath: "drizzle/0001_new.sql", Tag: "0001_old"},
				{Kind: domain.HistoryViolationModified, ArtifactFile: "drizzle/0002_mod.sql", Tag: "0002_mod"},
				{Kind: domain.HistoryViolationTypeChanged, ArtifactFile: "drizzle/0003_sym.sql", Tag: "0003_sym"},
				{Kind: domain.HistoryViolationMetadataTampered, ArtifactFile: "drizzle/meta/_journal.json", Tag: "0000_init"},
			},
		}

		for _, lang := range []string{"en", "vi"} {
			mapped := MapVerifyOutput(context.Background(), t.TempDir(), lang, out)
			if mapped.Incomplete {
				t.Fatalf("(%s) không được đánh dấu Incomplete khi chỉ có lỗi đồ thị/lịch sử: %+v", lang, mapped)
			}
			if len(mapped.Findings) != 8 {
				t.Fatalf("(%s) kỳ vọng 8 findings (3 DRZ-001 + 5 DRZ-004), nhận %d: %+v", lang, len(mapped.Findings), mapped.Findings)
			}
			assertMappedRuleCount(t, mapped.Findings, RuleIDGraphIntegrity, 3)
			assertMappedRuleCount(t, mapped.Findings, RuleIDHistoryImmutable, 5)
			for _, f := range mapped.Findings {
				if f.Severity != report.SeverityError || f.Message == "" || f.SafeFixHint == "" || f.DocsURL == "" || f.TargetObject == nil {
					t.Fatalf("(%s) Finding thiếu siêu dữ liệu bắt buộc: %+v", lang, f)
				}
			}
		}
	})
}

func TestMapVerifyOutput_TC018MetadataAndSQLParsePII(t *testing.T) {
	t.Run("TC-018 & BR-012: version 99 và lỗi ParseSQL chứa bẫy PII sinh NG-DB-PARSE-001 + Incomplete với 0 byte rò rỉ", func(t *testing.T) {
		workDir := t.TempDir()
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		sqlRel := "drizzle/0001_bad.sql"
		badSQL := "-- dòng 1\n  CREAT TABLE secret_tbl (v text DEFAULT '" + bundle.CCCD + "' '" + bundle.Email + "' '" + bundle.DSN + "');\n"
		writeTestFile(t, workDir, sqlRel, badSQL)

		out := application.VerifyGraphOutput{
			MigrationDirExists: true,
			Incomplete:         true,
			IncompleteDiagnostics: []application.MetadataDiagnostic{
				{Kind: application.ReasonUnsupportedSnapshotVersion, File: "drizzle/meta/0000_snapshot.json", Version: "99"},
				{Kind: application.ReasonUnsupportedSnapshotVersion, File: "drizzle/meta/tamper_ver.json", Version: "99; " + bundle.DSN},
				{Kind: application.MetadataReasonKind("raw_secret_" + bundle.APIKey), File: "drizzle/meta/tamper.json", Version: "99; " + bundle.DSN},
			},
			DDLScanTargets: []string{sqlRel},
		}

		for _, lang := range []string{"en", "vi"} {
			mapped := MapVerifyOutput(context.Background(), workDir, lang, out)
			if !mapped.Incomplete || mapped.IncompleteReason == "" {
				t.Fatalf("(%s) phải trả Incomplete=true kèm lý do: %+v", lang, mapped)
			}
			assertMappedRuleCount(t, mapped.Findings, pgparse.RuleIDParseError, 4)
			for _, f := range mapped.Findings {
				op := ""
				if f.TargetObject != nil {
					op = f.TargetObject.Operation
				}
				for _, secret := range []string{bundle.CCCD, bundle.Email, bundle.DSN, bundle.APIKey, "raw_secret", "CREAT"} {
					if strings.Contains(f.Message, secret) || strings.Contains(f.SafeFixHint, secret) || strings.Contains(op, secret) || strings.Contains(mapped.IncompleteReason, secret) {
						t.Fatalf("(%s) rò rỉ dữ liệu bẫy %q trong output presentation", lang, secret)
					}
				}
			}
		}
	})
}

func TestMapVerifyOutput_SymlinkDDLTargetFailClosed(t *testing.T) {
	t.Run("chặn fail-closed khi DDLScanTargets chứa tệp symlink", func(t *testing.T) {
		workDir := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.sql")
		if err := os.WriteFile(outside, []byte("SELECT 1;"), 0o600); err != nil {
			t.Fatalf("ghi tệp ngoài: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(workDir, "drizzle"), 0o755); err != nil {
			t.Fatalf("tạo drizzle/: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(workDir, "drizzle", "0001_sym.sql")); err != nil {
			t.Fatalf("tạo symlink: %v", err)
		}

		mapped := MapVerifyOutput(context.Background(), workDir, "en", application.VerifyGraphOutput{
			MigrationDirExists: true,
			DDLScanTargets:     []string{"drizzle/0001_sym.sql"},
		})
		if !mapped.Incomplete {
			t.Fatalf("symlink trong DDLScanTargets phải fail-closed Incomplete: %+v", mapped)
		}
	})
}

func assertMappedRuleCount(t *testing.T, findings []report.Finding, ruleID string, want int) {
	t.Helper()
	got := 0
	for _, f := range findings {
		if f.RuleID == ruleID {
			got++
		}
	}
	if got != want {
		t.Fatalf("số lượng finding %s sai: nhận %d, kỳ vọng %d", ruleID, got, want)
	}
}

func writeTestFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", full, err)
	}
}
