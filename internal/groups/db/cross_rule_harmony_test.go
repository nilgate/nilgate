package db

import (
	"context"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

func runHarmonyDiffEngine(t *testing.T, repoDir string) *report.EvidenceReport {
	t.Helper()
	eng := engine.New()
	eng.Register(New())
	rep, err := eng.Execute(context.Background(), engine.Options{
		WorkDir: repoDir, ConfigPath: "nilgate.yaml", TrustedBaseRef: "main", DiffBaseRef: "main",
		Groups: []string{"db"}, RegisteredRules: RegisteredRules(), CommentScanner: CommentScanner(),
	})
	if err != nil {
		t.Fatalf("engine.Execute thất bại: %v", err)
	}
	return rep
}

func TestCrossRuleHarmony_RegularIndexV0AndV1Loop(t *testing.T) {
	t.Run("Vòng lặp 1 (v0): DRZ-003 thiếu index -> DRZ-002 CONCURRENTLY trong tx -> tách outOfBandDir theo gợi ý -> PASS mã 0", func(t *testing.T) {
		repo := initDBTestRepo(t)
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql","tables":{"public.users":{"name":"users","schema":"public","columns":{"id":{"name":"id","type":"bigint","primaryKey":true,"notNull":true},"email":{"name":"email","type":"text","notNull":true}}}}}`)
		writeDriftFile(t, repo, "drizzle/0000_init.sql", `CREATE TABLE "users" ("id" bigint PRIMARY KEY NOT NULL, "email" text NOT NULL);`)
		runDBGit(t, repo, "add", ".")
		runDBGit(t, repo, "commit", "-q", "-m", "base v0")
		runDBGit(t, repo, "checkout", "-q", "-b", "feat/idx-v0")

		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_email_idx","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql","tables":{"public.users":{"name":"users","schema":"public","columns":{"id":{"name":"id","type":"bigint","primaryKey":true,"notNull":true},"email":{"name":"email","type":"text","notNull":true}},"indexes":{"idx_users_email":{"name":"idx_users_email","isUnique":false,"method":"btree","columns":[{"expression":"email","isExpression":false,"asc":true,"nulls":"last"}]}}}}}`)
		writeDriftFile(t, repo, "drizzle/0001_email_idx.sql", "-- quên tạo index\n")
		if rep := runHarmonyDiffEngine(t, repo); rep.ExitCode != exitcode.Fail || !hasFindingRule(rep.Findings, "NG-DB-DRZ-003") {
			t.Fatalf("bước 1 phải báo NG-DB-DRZ-003: exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
		writeDriftFile(t, repo, "drizzle/0001_email_idx.sql", `CREATE INDEX CONCURRENTLY "idx_users_email" ON "users" USING btree ("email");`)
		rep2 := runHarmonyDiffEngine(t, repo)
		if rep2.ExitCode != exitcode.Fail || !hasFindingRule(rep2.Findings, "NG-DB-DRZ-002") || hasFindingRule(rep2.Findings, "NG-DB-DRZ-003") {
			t.Fatalf("bước 2 phải hết DRZ-003 và báo DRZ-002: exit=%d findings=%+v", rep2.ExitCode, rep2.Findings)
		}
		writeDriftFile(t, repo, "drizzle/0001_email_idx.sql", "-- index được tách sang outOfBandDir\n")
		writeDriftFile(t, repo, "drizzle/out-of-band/0001_email_idx_oob_indexes.sql", `CREATE INDEX CONCURRENTLY "idx_users_email" ON "users" USING btree ("email");`)
		if rep3 := runHarmonyDiffEngine(t, repo); rep3.ExitCode != exitcode.Pass || len(rep3.Findings) != 0 {
			t.Fatalf("bước 3 làm theo gợi ý outOfBandDir phải PASS 0 findings: exit=%d findings=%+v", rep3.ExitCode, rep3.Findings)
		}
	})

	t.Run("Vòng lặp 1 (v1 DAG): tách CONCURRENTLY sang outOfBandDir theo gợi ý đạt PASS 0 findings", func(t *testing.T) {
		repo := initDBTestRepo(t)
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repo, "drizzle/20260101_init/snapshot.json", `{"version":"8","dialect":"postgresql","id":"n0","prevIds":["00000000-0000-0000-0000-000000000000"],"ddl":[{"entityType":"tables","schema":"public","name":"users"},{"entityType":"columns","schema":"public","table":"users","name":"id","type":"bigint","notNull":true},{"entityType":"columns","schema":"public","table":"users","name":"email","type":"text","notNull":true},{"entityType":"pks","schema":"public","table":"users","name":"users_pkey","columns":["id"]}]}`)
		writeDriftFile(t, repo, "drizzle/20260101_init/migration.sql", `CREATE TABLE "users" ("id" bigint PRIMARY KEY NOT NULL, "email" text NOT NULL);`)
		runDBGit(t, repo, "add", ".")
		runDBGit(t, repo, "commit", "-q", "-m", "base v1")
		runDBGit(t, repo, "checkout", "-q", "-b", "feat/idx-v1")

		writeDriftFile(t, repo, "drizzle/20260102_idx/snapshot.json", `{"version":"8","dialect":"postgresql","id":"n1","prevIds":["n0"],"ddl":[{"entityType":"tables","schema":"public","name":"users"},{"entityType":"columns","schema":"public","table":"users","name":"id","type":"bigint","notNull":true},{"entityType":"columns","schema":"public","table":"users","name":"email","type":"text","notNull":true},{"entityType":"pks","schema":"public","table":"users","name":"users_pkey","columns":["id"]},{"entityType":"indexes","schema":"public","table":"users","name":"idx_users_email","isUnique":false,"method":"btree","columns":[{"value":"email","isExpression":false,"asc":true,"nullsFirst":false}]}]}`)
		writeDriftFile(t, repo, "drizzle/20260102_idx/migration.sql", "-- tách sang outOfBandDir\n")
		writeDriftFile(t, repo, "drizzle/out-of-band/20260102_idx_oob_indexes.sql", `CREATE INDEX CONCURRENTLY "idx_users_email" ON "users" USING btree ("email");`)
		if rep := runHarmonyDiffEngine(t, repo); rep.ExitCode != exitcode.Pass || len(rep.Findings) != 0 {
			t.Fatalf("v1 DAG tách outOfBandDir phải PASS 0 findings: exit=%d findings=%+v", rep.ExitCode, rep.Findings)
		}
	})
}

func TestCrossRuleHarmony_PartitionedParentThreeStepLoop(t *testing.T) {
	t.Run("Vòng lặp 2 (TC-023): áp đủ 3 bước ON ONLY -> child CONCURRENTLY -> ATTACH PARTITION (phân vùng con từ lịch sử & cùng bước) -> PASS mã 0", func(t *testing.T) {
		repo := initDBTestRepo(t)
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		baseSnap := `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql","tables":{"public.events":{"name":"events","schema":"public","columns":{"id":{"name":"id","type":"bigint","notNull":true},"ts":{"name":"ts","type":"timestamp with time zone","notNull":true}}}}}`
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_events","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", baseSnap)
		writeDriftFile(t, repo, "drizzle/0000_events.sql", "CREATE TABLE \"public\".\"events\" (\"id\" bigint NOT NULL, \"ts\" timestamptz NOT NULL) PARTITION BY RANGE (\"ts\");\nCREATE TABLE \"public\".\"events_2025\" PARTITION OF \"public\".\"events\" FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');\n")
		runDBGit(t, repo, "add", ".")
		runDBGit(t, repo, "commit", "-q", "-m", "base partitioned")
		runDBGit(t, repo, "checkout", "-q", "-b", "feat/part-idx")

		targetSnap := `{"id":"s1","prevId":"s0","version":"7","dialect":"postgresql","tables":{"public.events":{"name":"events","schema":"public","columns":{"id":{"name":"id","type":"bigint","notNull":true},"ts":{"name":"ts","type":"timestamp with time zone","notNull":true}},"indexes":{"idx_events_ts":{"name":"idx_events_ts","isUnique":false,"method":"btree","columns":[{"expression":"ts","isExpression":false,"asc":true,"nulls":"last"}]}}}}}`
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_events","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_events_idx","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", targetSnap)
		writeDriftFile(t, repo, "drizzle/0001_events_idx.sql", `CREATE INDEX CONCURRENTLY "idx_events_ts" ON "public"."events" ("ts");`)

		rep1 := runHarmonyDiffEngine(t, repo)
		if rep1.ExitCode != exitcode.Fail || !hasFindingRule(rep1.Findings, "NG-DB-DRZ-002") || !strings.Contains(rep1.Findings[0].SafeFixHint, "ON ONLY") {
			t.Fatalf("vòng 1 phải báo NG-DB-DRZ-002 kèm gợi ý 3 bước ON ONLY: exit=%d findings=%+v", rep1.ExitCode, rep1.Findings)
		}

		// Áp đúng 3 bước: phân vùng con events_2025 (từ lịch sử) + events_2026 (tạo mới cùng bước)
		writeDriftFile(t, repo, "drizzle/0001_events_idx.sql", "CREATE INDEX \"idx_events_ts\" ON ONLY \"public\".\"events\" (\"ts\");\nCREATE TABLE \"public\".\"events_2026\" PARTITION OF \"public\".\"events\" FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');\n")
		writeDriftFile(t, repo, "drizzle/out-of-band/0001_events_idx_oob_indexes.sql",
			"CREATE INDEX CONCURRENTLY \"idx_events_ts_2025\" ON \"public\".\"events_2025\" (\"ts\");\n--> statement-breakpoint\n"+
				"CREATE INDEX CONCURRENTLY \"idx_events_ts_2026\" ON \"public\".\"events_2026\" (\"ts\");\n--> statement-breakpoint\n"+
				"ALTER INDEX \"public\".\"idx_events_ts\" ATTACH PARTITION \"public\".\"idx_events_ts_2025\";\n--> statement-breakpoint\n"+
				"ALTER INDEX \"public\".\"idx_events_ts\" ATTACH PARTITION \"public\".\"idx_events_ts_2026\";\n")

		rep2 := runHarmonyDiffEngine(t, repo)
		if rep2.ExitCode != exitcode.Pass || len(rep2.Findings) != 0 {
			t.Fatalf("vòng 2 áp đúng 3 bước phân vùng phải PASS mã 0 (0 findings, 0 INCOMPLETE): exit=%d status=%s reason=%s findings=%+v",
				rep2.ExitCode, rep2.Status, rep2.IncompleteReason, rep2.Findings)
		}
	})
}

func TestCrossRuleHarmony_FKNotValidAndEnumTwoStep(t *testing.T) {
	t.Run("Vòng lặp 3: FK NOT VALID + VALIDATE CONSTRAINT hài hòa NG-DB-SQK-R02 & NG-DB-DRZ-003 -> PASS mã 0 (0 CoverageGap)", func(t *testing.T) {
		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_fk","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql","tables":{"public.orgs":{"name":"orgs","schema":"public","columns":{"id":{"name":"id","type":"bigint","primaryKey":true,"notNull":true}}},"public.users":{"name":"users","schema":"public","columns":{"id":{"name":"id","type":"bigint","primaryKey":true,"notNull":true},"org_id":{"name":"org_id","type":"bigint","notNull":true}},"foreignKeys":{"fk_users_org":{"name":"fk_users_org","tableFrom":"users","tableTo":"orgs","schemaTo":"public","columnsFrom":["org_id"],"columnsTo":["id"],"onDelete":"no action","onUpdate":"no action"}}}}}`)
		writeDriftFile(t, repo, "drizzle/0000_fk.sql",
			"CREATE TABLE \"orgs\" (\"id\" bigint PRIMARY KEY NOT NULL);\nCREATE TABLE \"users\" (\"id\" bigint PRIMARY KEY NOT NULL, \"org_id\" bigint NOT NULL);\n"+
				"ALTER TABLE \"users\" ADD CONSTRAINT \"fk_users_org\" FOREIGN KEY (\"org_id\") REFERENCES \"public\".\"orgs\"(\"id\") NOT VALID;\n"+
				"ALTER TABLE \"users\" VALIDATE CONSTRAINT \"fk_users_org\";\n")

		rep := runDriftEngine(t, repo, "en")
		if rep.ExitCode != exitcode.Pass || len(rep.Findings) != 0 || len(rep.CoverageGaps) != 0 {
			t.Fatalf("FK NOT VALID + VALIDATE CONSTRAINT phải PASS 0 findings & 0 gaps: exit=%d findings=%+v gaps=%+v", rep.ExitCode, rep.Findings, rep.CoverageGaps)
		}
	})

	t.Run("Vòng lặp 4: ALTER TYPE ADD VALUE dùng cùng tx -> DRZ-002 FAIL; tách 2 bước migration -> PASS mã 0", func(t *testing.T) {
		repo := t.TempDir()
		writeDriftFile(t, repo, "nilgate.yaml", driftBlockingConfig)
		snap0 := `{"id":"s0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql","enums":{"public.job_status":{"name":"job_status","schema":"public","values":["pending"]}},"tables":{"public.jobs":{"name":"jobs","schema":"public","columns":{"id":{"name":"id","type":"bigint","primaryKey":true,"notNull":true},"status":{"name":"status","type":"job_status","typeSchema":"public","notNull":true,"default":"'pending'"}}}}}`
		snap1 := strings.Replace(snap0, `"s0"`, `"s1"`, 1)
		snap1 = strings.Replace(snap1, `"00000000-0000-0000-0000-000000000000"`, `"s0"`, 1)
		snap1 = strings.Replace(snap1, `["pending"]`, `["pending","urgent"]`, 1)
		snap2 := strings.Replace(snap1, `"s1"`, `"s2"`, 1)
		snap2 = strings.Replace(snap2, `"s0"`, `"s1"`, 1)
		snap2 = strings.Replace(snap2, `"'pending'"`, `"'urgent'"`, 1)

		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_enum","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0000_snapshot.json", snap0)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", strings.Replace(snap1, `"'pending'"`, `"'urgent'"`, 1))
		writeDriftFile(t, repo, "drizzle/0000_init.sql", "CREATE TYPE \"job_status\" AS ENUM('pending');\nCREATE TABLE \"jobs\" (\"id\" bigint PRIMARY KEY NOT NULL, \"status\" \"job_status\" DEFAULT 'pending' NOT NULL);\n")
		writeDriftFile(t, repo, "drizzle/0001_enum.sql", "ALTER TYPE \"job_status\" ADD VALUE 'urgent';\nALTER TABLE \"jobs\" ALTER COLUMN \"status\" SET DEFAULT 'urgent';\n")
		if rep1 := runDriftEngine(t, repo, "vi"); rep1.ExitCode != exitcode.Fail || !hasFindingRule(rep1.Findings, "NG-DB-DRZ-002") {
			t.Fatalf("dùng ngay giá trị enum mới cùng tx phải FAIL NG-DB-DRZ-002: exit=%d findings=%+v", rep1.ExitCode, rep1.Findings)
		}

		writeDriftFile(t, repo, "drizzle/meta/_journal.json", `{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1,"tag":"0000_init","breakpoints":true},{"idx":1,"version":"7","when":2,"tag":"0001_enum","breakpoints":true},{"idx":2,"version":"7","when":3,"tag":"0002_use_enum","breakpoints":true}]}`)
		writeDriftFile(t, repo, "drizzle/meta/0001_snapshot.json", snap1)
		writeDriftFile(t, repo, "drizzle/meta/0002_snapshot.json", snap2)
		writeDriftFile(t, repo, "drizzle/0001_enum.sql", "ALTER TYPE \"job_status\" ADD VALUE 'urgent';\n")
		writeDriftFile(t, repo, "drizzle/0002_use_enum.sql", "ALTER TABLE \"jobs\" ALTER COLUMN \"status\" SET DEFAULT 'urgent';\n")
		if rep2 := runDriftEngine(t, repo, "vi"); rep2.ExitCode != exitcode.Pass || len(rep2.Findings) != 0 {
			t.Fatalf("tách ADD VALUE sang 2 bước migration phải PASS 0 findings: exit=%d findings=%+v", rep2.ExitCode, rep2.Findings)
		}
	})
}
