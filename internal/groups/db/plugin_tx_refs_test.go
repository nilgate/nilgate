package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

func TestPlugin_TxAndRefs_TC022AndTC023(t *testing.T) {
	t.Run("TC-022: CREATE INDEX CONCURRENTLY trong tx -> NG-DB-DRZ-002 FAIL mã 1; tách sang outOfBandDir -> PASS mã 0", func(t *testing.T) {
		repoFail := t.TempDir()
		writeDriftFile(t, repoFail, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoFail, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true}]}`)
		writeDriftFile(t, repoFail, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repoFail, "drizzle/0000_init.sql", "CREATE TABLE users (id bigint PRIMARY KEY, email text);\n--> statement-breakpoint\nCREATE INDEX CONCURRENTLY idx_users_email ON users (email);\n")

		repFail := runDriftEngine(t, repoFail, "en")
		if repFail.ExitCode != exitcode.Fail || !hasFindingRule(repFail.Findings, "NG-DB-DRZ-002") {
			t.Fatalf("TC-022a phải FAIL mã 1 với NG-DB-DRZ-002: exit=%d findings=%+v", repFail.ExitCode, repFail.Findings)
		}

		repoPass := t.TempDir()
		writeDriftFile(t, repoPass, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoPass, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true}]}`)
		writeDriftFile(t, repoPass, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repoPass, "drizzle/0000_init.sql", "CREATE TABLE users (id bigint PRIMARY KEY, email text);\n")
		writeDriftFile(t, repoPass, "drizzle/out-of-band/0000_init_oob_indexes.sql", "CREATE INDEX CONCURRENTLY idx_users_email ON users (email);\n")

		repPass := runDriftEngine(t, repoPass, "vi")
		if repPass.ExitCode != exitcode.Pass || hasFindingRule(repPass.Findings, "NG-DB-DRZ-002") {
			t.Fatalf("TC-022b trong outOfBandDir phải PASS mã 0: exit=%d findings=%+v", repPass.ExitCode, repPass.Findings)
		}
	})

	t.Run("TC-023: bảng cha phân vùng tạo ở bước 0000 + CONCURRENTLY ở bước 0001 -> gợi ý 3 bước ON ONLY -> ATTACH", func(t *testing.T) {
		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_events","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_idx","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/0000_events.sql", "CREATE TABLE public.events (id bigint, ts timestamptz NOT NULL) PARTITION BY RANGE (ts);\n")
		writeDriftFile(t, repo, "drizzle/0001_idx.sql", "CREATE INDEX CONCURRENTLY idx_events_ts ON public.events (ts);\n")

		rep := runDriftEngine(t, repo, "en")
		if rep.ExitCode != exitcode.Fail || len(rep.Findings) == 0 {
			t.Fatalf("TC-023 phải FAIL với NG-DB-DRZ-002: exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
		var hint string
		for _, f := range rep.Findings {
			if f.RuleID == "NG-DB-DRZ-002" {
				hint = f.SafeFixHint
			}
		}
		if !strings.Contains(hint, "ON ONLY") || !strings.Contains(hint, "ATTACH PARTITION") || strings.Contains(hint, `CONCURRENTLY "idx_events_ts" ON "public"."events"`) {
			t.Fatalf("TC-023 SafeFixHint phải chứa quy trình 3 bước và không xúi CONCURRENTLY trên bảng cha:\n%s", hint)
		}
	})
}

func TestPlugin_TxAndRefs_TC024AndTC025(t *testing.T) {
	t.Run("TC-024: DROP COLUMN legacy_token + mã TS còn đọc sessions.legacyToken (0-exec) -> NG-DB-DRZ-005 error tại file TS", func(t *testing.T) {
		repo := t.TempDir()
		trap := filepath.Join(repo, "pwned.txt")
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_drop","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/0000_init.sql", "CREATE TABLE sessions (id bigint PRIMARY KEY, legacy_token text);\n")
		writeDriftFile(t, repo, "drizzle/0001_drop.sql", "ALTER TABLE sessions DROP COLUMN legacy_token;\n")
		writeDriftFile(t, repo, "src/db/schema.ts", `export const sessions = pgTable("sessions", { id: serial("id") });`)
		writeDriftFile(t, repo, "src/auth/sessionsRepo.ts", "import fs from 'node:fs';\nfs.writeFileSync('"+filepath.ToSlash(trap)+"', 'bad');\nimport { sessions } from '../db/schema';\nexport const q = sessions.legacyToken;\n")

		rep := runDriftEngine(t, repo, "vi")
		if _, err := os.Stat(trap); !os.IsNotExist(err) {
			t.Fatalf("vi phạm BR-025: tệp bẫy TS đã bị thực thi")
		}
		foundTS := false
		for _, f := range rep.Findings {
			if f.RuleID == "NG-DB-DRZ-005" && f.Severity == report.SeverityError && f.Location.File == "src/auth/sessionsRepo.ts" {
				foundTS = true
			}
		}
		if rep.ExitCode != exitcode.Fail || !foundTS {
			t.Fatalf("TC-024 phải phát NG-DB-DRZ-005 error tại src/auth/sessionsRepo.ts: exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
	})

	t.Run("TC-025: DROP COLUMN sạch tham chiếu tĩnh + sql.raw trên bảng orders -> CoverageGaps dynamicQueryRef + warning 2 pha", func(t *testing.T) {
		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", "version: \"0\"\ndefaultMode: advisory\ngroups:\n  db:\n    squawk:\n      enabled: false\n")
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_drop","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql"}`)
		writeDriftFile(t, repo, "drizzle/0000_init.sql", "CREATE TABLE orders (id bigint PRIMARY KEY, coupon_code text);\n")
		writeDriftFile(t, repo, "drizzle/0001_drop.sql", "ALTER TABLE orders DROP COLUMN coupon_code;\n")
		writeDriftFile(t, repo, "src/db/schema.ts", `export const orders = pgTable("orders", { id: serial("id") });`)
		writeDriftFile(t, repo, "src/orders/repo.ts", "import { orders } from '../db/schema';\nexport const run = (db: any, cols: string) => db.execute(sql.raw(cols));\n")

		rep := runDriftEngine(t, repo, "en")
		hasDynGap := false
		for _, g := range rep.CoverageGaps {
			if g.Category == "dynamicQueryRef" && g.RuleID == "NG-DB-DRZ-005" {
				hasDynGap = true
			}
		}
		hasWarn := false
		for _, f := range rep.Findings {
			if f.RuleID == "NG-DB-DRZ-005" && f.Severity == report.SeverityWarning {
				hasWarn = true
			}
		}
		if rep.ExitCode != exitcode.Pass || !hasDynGap || !hasWarn {
			t.Fatalf("TC-025 phải PASS (mode warning) kèm CoverageGap dynamicQueryRef + warning 2 pha: exit=%d gaps=%+v findings=%+v", rep.ExitCode, rep.CoverageGaps, rep.Findings)
		}
	})
}
