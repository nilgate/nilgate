package db

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	lockinfra "github.com/nilgate/nilgate/internal/groups/db/features/lock-linter/infrastructure"
)

func TestPlugin_Squawk_TC026DrizzleAndPrismaLayouts(t *testing.T) {
	t.Run("TC-026: 2 bộ mẫu kho Drizzle và Prisma/SQL thuần chuẩn hóa đúng NG-DB-SQK-R*/L*, kho Prisma ghi CoverageGap nonDrizzleLayout và 0 rò PII", func(t *testing.T) {
		if _, err := findRepoSquawkBinary(t); err != nil {
			t.Skip("chưa cài binary Squawk v2.75.0 trên máy kiểm thử")
		}
		pii := "SECRET_CCCD_079099123456"

		// Kho 1: Drizzle có ALTER TABLE gây khóa + chỉ thị lách cổng squawk-ignore + bẫy PII trong SQL
		drzRepo := t.TempDir()
		writeDriftFile(t, drzRepo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    migrationsDir: drizzle\n")
		writeDriftFile(t, drzRepo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_lock","breakpoints":true}]}`)
		writeDriftFile(t, drzRepo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, drzRepo, "drizzle/0000_lock.sql", "-- squawk-ignore adding-required-field\nALTER TABLE \"users\" ADD COLUMN \"note\" text NOT NULL;\n-- "+pii+"\n")

		repDrz := runDriftEngine(t, drzRepo, "vi")
		if repDrz.ExitCode != exitcode.Fail || !hasFindingRule(repDrz.Findings, "NG-DB-SQK-R03") || !hasFindingRule(repDrz.Findings, "NG-DB-SQK-L01") {
			t.Fatalf("TC-026 Drizzle phải bắt NG-DB-SQK-R03 & NG-DB-SQK-L01: exit=%d findings=%+v", repDrz.ExitCode, repDrz.Findings)
		}
		if strings.Contains(fmt.Sprintf("%+v", repDrz.Findings), pii) {
			t.Fatalf("vi phạm BR-012: rò PII vào Findings của Squawk")
		}

		// Kho 2: Prisma/SQL thuần (prisma/migrations/<step>/migration.sql)
		prismaRepo := t.TempDir()
		writeDriftFile(t, prismaRepo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    migrationsDir: prisma/migrations\n    ormProfile: auto\n")
		writeDriftFile(t, prismaRepo, "prisma/migrations/migration_lock.toml", "provider = \"postgresql\"\n")
		writeDriftFile(t, prismaRepo, "prisma/migrations/20260101_add_fk/migration.sql", "SET lock_timeout = '2s';\nALTER TABLE \"orders\" ADD CONSTRAINT \"fk_orders_user\" FOREIGN KEY (\"user_id\") REFERENCES \"users\"(\"id\");\n")

		repPrisma := runDriftEngine(t, prismaRepo, "en")
		if repPrisma.ExitCode != exitcode.Fail || !hasFindingRule(repPrisma.Findings, "NG-DB-SQK-R02") || hasFindingRule(repPrisma.Findings, "NG-DB-DRZ-001") {
			t.Fatalf("TC-026 Prisma phải bắt NG-DB-SQK-R02 và KHÔNG báo giả DRZ-001: exit=%d findings=%+v", repPrisma.ExitCode, repPrisma.Findings)
		}
		hasNonDrzGap := false
		for _, g := range repPrisma.CoverageGaps {
			if g.Category == "nonDrizzleLayout" {
				hasNonDrzGap = true
			}
		}
		if !hasNonDrzGap {
			t.Fatalf("TC-026 Prisma phải ghi CoverageGap nonDrizzleLayout: %+v", repPrisma.CoverageGaps)
		}

		// Kho 3: Flyway mặc định không cấu hình migrationsDir (tự tìm sql/V1__*.sql)
		flywayRepo := t.TempDir()
		writeDriftFile(t, flywayRepo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
		writeDriftFile(t, flywayRepo, "sql/V1__add_required_col.sql", "SET lock_timeout = '2s';\nALTER TABLE \"accounts\" ADD COLUMN \"code\" text NOT NULL;\n")

		repFlyway := runDriftEngine(t, flywayRepo, "en")
		if repFlyway.ExitCode != exitcode.Fail || !hasFindingRule(repFlyway.Findings, "NG-DB-SQK-R03") || hasFindingRule(repFlyway.Findings, "NG-DB-DRZ-001") {
			t.Fatalf("TC-026 Flyway phải bắt NG-DB-SQK-R03 và không báo giả DRZ-001: exit=%d findings=%+v", repFlyway.ExitCode, repFlyway.Findings)
		}
	})
}

func TestPlugin_Squawk_TC027TamperedAndTC028Missing(t *testing.T) {
	t.Run("TC-028: NILGATE_SUBTOOL_CACHE_DIR rỗng trả INCOMPLETE mã 3", func(t *testing.T) {
		t.Setenv("NILGATE_SUBTOOL_CACHE_DIR", t.TempDir())
		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/0000_init.sql", "SET lock_timeout = '2s';\nCREATE TABLE t1 (id bigint PRIMARY KEY);\n")

		rep := runDriftEngine(t, repo, "en")
		if rep.ExitCode != exitcode.Incomplete {
			t.Fatalf("TC-028 thiếu binary Squawk phải thoát INCOMPLETE mã 3, nhận exit=%d status=%s reason=%s", rep.ExitCode, rep.Status, rep.IncompleteReason)
		}
	})

	t.Run("TC-027: bản sao binary Squawk bị sửa 1 byte trả ERR_SUBTOOL_HASH_MISMATCH (lỗi hệ thống mã 2)", func(t *testing.T) {
		binName := expectedPlatformSquawkName()
		if binName == "" {
			t.Skip("nền tảng không nằm trong bảng ghim")
		}
		tamperedCache := t.TempDir()
		if err := os.WriteFile(filepath.Join(tamperedCache, binName), []byte("corrupted-squawk-binary-1bit"), 0o700); err != nil {
			t.Fatalf("ghi binary giả mạo lỗi: %v", err)
		}
		t.Setenv("NILGATE_SUBTOOL_CACHE_DIR", tamperedCache)

		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/0000_init.sql", "SET lock_timeout = '2s';\nCREATE TABLE t1 (id bigint PRIMARY KEY);\n")

		eng := engine.New()
		eng.Register(New())
		rep, err := eng.Execute(context.Background(), engine.Options{
			WorkDir: repo, ConfigPath: "nilgate.yaml", DisableDiff: true,
			Groups: []string{"db"}, RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
		})
		if err != nil || rep.ExitCode != exitcode.ToolError || !strings.Contains(rep.IncompleteReason, lockinfra.ErrCodeSubtoolHashMismatch) {
			t.Fatalf("TC-027 phải trả exitCode ToolError (2) kèm %s, nhận err=%v exit=%d reason=%q", lockinfra.ErrCodeSubtoolHashMismatch, err, rep.ExitCode, rep.IncompleteReason)
		}
	})
}

func findRepoSquawkBinary(t *testing.T) (string, error) {
	t.Helper()
	name := expectedPlatformSquawkName()
	if name == "" {
		return "", os.ErrNotExist
	}
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, filepath.FromSlash(lockinfra.DefaultSquawkCacheRelDir), name)
	_, err = os.Stat(p)
	return p, err
}

func expectedPlatformSquawkName() string {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "darwin/arm64":
		return "squawk-darwin-arm64"
	case "darwin/amd64":
		return "squawk-darwin-x64"
	case "linux/arm64":
		return "squawk-linux-arm64"
	case "linux/amd64":
		return "squawk-linux-x64"
	case "windows/amd64":
		return "squawk-windows-x64.exe"
	default:
		return ""
	}
}
