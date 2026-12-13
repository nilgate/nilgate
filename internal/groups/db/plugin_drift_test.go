package db

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

const driftBlockingConfig = `version: "0"
defaultMode: blocking
groups:
  db:
    migrationsDir: drizzle
    outOfBandDir: drizzle/out-of-band
    squawk:
      enabled: false
`

const tc019V0Snapshot = `{
  "id": "u-0001", "prevId": "00000000-0000-0000-0000-000000000000", "version": "7", "dialect": "postgresql",
  "tables": {
    "public.users": {
      "name": "users", "schema": "public",
      "columns": {
        "id": {"name": "id", "type": "bigint", "primaryKey": true, "notNull": true},
        "phone": {"name": "phone", "type": "varchar(20)", "notNull": true}
      },
      "indexes": {
        "idx_users_phone": {"name": "idx_users_phone", "isUnique": false, "method": "btree", "columns": [{"expression": "phone", "isExpression": false, "asc": true, "nulls": "last"}]}
      }
    }
  }
}`

func writeDriftFile(t *testing.T, root, rel, content string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", rel, err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", rel, err)
	}
}

func runDriftEngine(t *testing.T, repoDir, lang string) *report.EvidenceReport {
	t.Helper()
	eng := engine.New()
	eng.Register(New())
	rep, err := eng.Execute(context.Background(), engine.Options{
		WorkDir:         repoDir,
		ConfigPath:      "nilgate.yaml",
		DisableDiff:     true,
		Groups:          []string{"db"},
		RegisteredRules: RegisteredRules(),
		CommentScanner:  CommentScanner(),
		Lang:            lang,
	})
	if err != nil {
		t.Fatalf("engine.Execute lỗi bất ngờ: %v", err)
	}
	return rep
}

func TestPluginNetStateDrift_TC019V0BlockingFail(t *testing.T) {
	t.Run("TC-019 v0: SQL sửa tay bỏ NOT NULL và thiếu index báo NG-DB-DRZ-003 exit 1 (en & vi)", func(t *testing.T) {
		repoDir := t.TempDir()
		writeDriftFile(t, repoDir, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoDir, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000000,"tag":"0000_users","breakpoints":true}]}`)
		writeDriftFile(t, repoDir, "drizzle/meta/0000_snapshot.json", tc019V0Snapshot)
		writeDriftFile(t, repoDir, "drizzle/0000_users.sql", `CREATE TABLE "users" ("id" bigint PRIMARY KEY NOT NULL, "phone" varchar(20));`)

		rep := runDriftEngine(t, repoDir, "vi")
		if rep.Status != report.StatusFail || rep.ExitCode != exitcode.Fail {
			t.Fatalf("TC-019 blocking phải FAIL mã 1: status=%s exit=%d findings=%+v", rep.Status, rep.ExitCode, rep.Findings)
		}
		driftCount := 0
		for _, f := range rep.Findings {
			if f.RuleID == "NG-DB-DRZ-003" {
				driftCount++
			}
		}
		if driftCount != 2 {
			t.Fatalf("TC-019 phải có đúng 2 Finding NG-DB-DRZ-003 (NOT NULL + index), nhận %d: %+v", driftCount, rep.Findings)
		}
	})
}

func TestPluginNetStateDrift_TC019V1BlockingFail(t *testing.T) {
	t.Run("TC-019 v1: drizzle-dag-v1 phát hiện lệch cột giữa migration.sql và snapshot.json v8", func(t *testing.T) {
		repoDir := t.TempDir()
		writeDriftFile(t, repoDir, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoDir, "drizzle/20260401_init/migration.sql", `CREATE TABLE "users" ("id" bigint PRIMARY KEY NOT NULL, "phone" text);`)
		writeDriftFile(t, repoDir, "drizzle/20260401_init/snapshot.json", `{
			"id": "v1-0", "prevIds": [], "version": "8", "dialect": "postgresql",
			"ddl": [
				{"entityType":"tables","schema":"public","name":"users"},
				{"entityType":"columns","schema":"public","table":"users","name":"id","type":"bigint","notNull":true},
				{"entityType":"columns","schema":"public","table":"users","name":"phone","type":"varchar(20)","notNull":true},
				{"entityType":"pks","schema":"public","table":"users","name":"users_pkey","columns":["id"]}
			]
		}`)

		rep := runDriftEngine(t, repoDir, "en")
		if rep.Status != report.StatusFail || rep.ExitCode != exitcode.Fail || len(rep.Findings) < 2 {
			t.Fatalf("TC-019 v1 phải FAIL mã 1 với >= 2 NG-DB-DRZ-003: %+v", rep)
		}
	})
}

func TestPluginNetStateDrift_TC020OutOfBandPass(t *testing.T) {
	t.Run("TC-020: tách CREATE INDEX CONCURRENTLY sang outOfBandDir + Trigger/UPDATE -> PASS mã 0 + CoverageGaps chuẩn schema", func(t *testing.T) {
		repoDir := t.TempDir()
		writeDriftFile(t, repoDir, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoDir, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000000,"tag":"0000_users","breakpoints":true}]}`)
		writeDriftFile(t, repoDir, "drizzle/meta/0000_snapshot.json", tc019V0Snapshot)
		writeDriftFile(t, repoDir, "drizzle/0000_users.sql", `CREATE TABLE "users" ("id" bigint PRIMARY KEY NOT NULL, "phone" varchar(20) NOT NULL);
CREATE TRIGGER trg_u AFTER INSERT ON "users" FOR EACH ROW EXECUTE FUNCTION fn_noop();
UPDATE "users" SET "phone" = '000' WHERE "phone" = '';`)
		writeDriftFile(t, repoDir, "drizzle/out-of-band/0000_idx_users_phone.sql", `CREATE INDEX CONCURRENTLY "idx_users_phone" ON "users" USING btree ("phone");`)

		rep := runDriftEngine(t, repoDir, "en")
		if rep.Status != report.StatusPass || rep.ExitCode != exitcode.Pass || len(rep.Findings) != 0 {
			t.Fatalf("TC-020 phải PASS mã 0 với 0 findings: status=%s exit=%d findings=%+v", rep.Status, rep.ExitCode, rep.Findings)
		}
		if len(rep.CoverageGaps) != 2 || rep.CoverageGaps[0].Category != "outOfModel" || rep.CoverageGaps[0].RuleID != "NG-DB-DRZ-003" {
			t.Fatalf("TC-020 phải có đúng 2 CoverageGaps outOfModel NG-DB-DRZ-003: %+v", rep.CoverageGaps)
		}
		rawRep, _ := json.Marshal(rep)
		var decoded map[string]any
		if err := json.Unmarshal(rawRep, &decoded); err != nil {
			t.Fatalf("giải mã JSON EvidenceReport thất bại: %v", err)
		}
		gapsRaw, _ := decoded["coverageGaps"].([]any)
		for _, item := range gapsRaw {
			gMap, _ := item.(map[string]any)
			for _, reqKey := range []string{"category", "ruleId", "location", "detail"} {
				if _, ok := gMap[reqKey]; !ok {
					t.Fatalf("coverageGap thiếu trường bắt buộc %q theo evidence-report.schema.json: %+v", reqKey, gMap)
				}
			}
		}
	})
}

func TestPluginNetStateDrift_TC021DynamicIncomplete(t *testing.T) {
	t.Run("TC-021: DO $$ BEGIN EXECUTE ... END $$ trả INCOMPLETE mã 3 với 0 byte rò payload SQL", func(t *testing.T) {
		repoDir := t.TempDir()
		secret := "SECRET_PAYLOAD_0909123456"
		writeDriftFile(t, repoDir, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repoDir, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000000,"tag":"0000_dyn","breakpoints":true}]}`)
		writeDriftFile(t, repoDir, "drizzle/meta/0000_snapshot.json", tc019V0Snapshot)
		writeDriftFile(t, repoDir, "drizzle/0000_dyn.sql", `DO $$ BEGIN EXECUTE 'ALTER TABLE users ADD COLUMN note text DEFAULT ''' || '`+secret+`' || ''''; END $$;`)

		rep := runDriftEngine(t, repoDir, "en")
		if rep.Status != report.StatusIncomplete || rep.ExitCode != exitcode.Incomplete {
			t.Fatalf("TC-021 bắt buộc trả INCOMPLETE mã 3 (cấm PASS mã 0): status=%s exit=%d", rep.Status, rep.ExitCode)
		}
		rawRep, _ := json.Marshal(rep)
		if strings.Contains(string(rawRep), secret) {
			t.Fatalf("rò rỉ payload SQL trong báo cáo TC-021: %s", string(rawRep))
		}
	})
}
