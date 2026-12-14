package benchharness_test

import (
	"fmt"
	"path"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/testutil/benchharness"
)

func buildOfflineCorpusRepo(t *testing.T, e benchharness.CorpusEntry) string {
	t.Helper()
	repo := t.TempDir()
	migDir := e.MigrationsDir
	rlsMode := e.RLSProfile
	if rlsMode == "" {
		rlsMode = "off"
	}
	cfg := fmt.Sprintf("version: \"0\"\ndefaultMode: blocking\ngroups:\n  db:\n    ormProfile: %s\n    migrationsDir: %s\n    rls:\n      mode: %s\n", e.ORMProfile, migDir, rlsMode)
	writeBenchFile(t, repo, ".nilgate-bench.yaml", cfg)

	if e.GroundTruth.ExpectedOutcome == "PASS" {
		writeOfflineCleanRepo(t, repo, migDir, e.ORMProfile)
		return repo
	}
	writeOfflineViolationRepo(t, repo, migDir, e)
	return repo
}

func writeOfflineCleanRepo(t *testing.T, repo, migDir, profile string) {
	t.Helper()
	cleanSQL := "SET lock_timeout = '2s';\nCREATE TABLE IF NOT EXISTS public.items (id uuid PRIMARY KEY NOT NULL);\n"
	if profile == benchharness.ProfileDrizzleV1 {
		writeBenchFile(t, repo, path.Join(migDir, "20260409100000_init", "migration.sql"), cleanSQL)
		writeBenchFile(t, repo, path.Join(migDir, "20260409100000_init", "snapshot.json"), makeV1SnapJSON("10000000-0000-4000-8000-000000000001", zeroUUID, false))
		return
	}
	writeV0StepInDir(t, repo, migDir, []string{"0000_init"}, map[string]string{"0000_init": cleanSQL})
}

func writeOfflineViolationRepo(t *testing.T, repo, migDir string, e benchharness.CorpusEntry) {
	t.Helper()
	rulesByFile := make(map[string][]string)
	var fileOrder []string
	needStaleTS := false
	needBrokenGraph := false
	for _, er := range e.GroundTruth.ExpectedRules {
		if er.RuleID == "NG-DB-DRZ-001" {
			needBrokenGraph = true
			continue
		}
		if er.RuleID == "NG-DB-DRZ-005" {
			needStaleTS = true
		}
		if _, ok := rulesByFile[er.File]; !ok {
			fileOrder = append(fileOrder, er.File)
		}
		rulesByFile[er.File] = append(rulesByFile[er.File], er.RuleID)
	}
	if needStaleTS {
		writeBenchFile(t, repo, "src/schema.ts", "import { pgTable, text } from 'drizzle-orm/pg-core';\nexport const demo = pgTable('demo', { legacy_col: text('legacy_col') });\n")
	}
	sqlByFile := make(map[string]string, len(fileOrder))
	for _, f := range fileOrder {
		sqlByFile[f] = buildSyntheticFileSQL(rulesByFile[f])
	}
	if e.ORMProfile == benchharness.ProfileDrizzleV1 {
		writeOfflineV1Files(t, repo, migDir, fileOrder, sqlByFile, needBrokenGraph)
		return
	}
	writeOfflineV0Files(t, repo, migDir, fileOrder, sqlByFile, needBrokenGraph)
}

func buildSyntheticFileSQL(ruleIDs []string) string {
	expectsLockTimeout := false
	for _, r := range ruleIDs {
		if r == "NG-DB-SQK-L01" {
			expectsLockTimeout = true
		}
	}
	var stmts []string
	if !expectsLockTimeout {
		stmts = append(stmts, "SET lock_timeout = '2s';")
	}
	for _, r := range ruleIDs {
		stmts = append(stmts, syntheticSQLForRule(r))
	}
	return strings.Join(stmts, "\n") + "\n"
}

func writeOfflineV0Files(t *testing.T, repo, migDir string, files []string, sqlByFile map[string]string, broken bool) {
	t.Helper()
	if broken {
		writeV0StepInDir(t, repo, migDir, []string{"0000_init"}, map[string]string{"0000_init": "SET lock_timeout = '2s';\nCREATE TABLE public.t (id uuid PRIMARY KEY);\n"})
		writeBenchFile(t, repo, path.Join(migDir, "0001_orphan.sql"), "SELECT 1;\n")
		return
	}
	tags := make([]string, 0, len(files))
	sqlMap := make(map[string]string, len(files))
	for _, f := range files {
		tag := strings.TrimSuffix(path.Base(f), ".sql")
		tags = append(tags, tag)
		sqlMap[tag] = sqlByFile[f]
	}
	writeV0StepInDir(t, repo, migDir, tags, sqlMap)
}

func writeOfflineV1Files(t *testing.T, repo, migDir string, files []string, sqlByFile map[string]string, broken bool) {
	t.Helper()
	prev := zeroUUID
	for i, f := range files {
		id := fmt.Sprintf("20000000-0000-4000-8000-%012d", i+1)
		stepDir := path.Dir(f)
		if stepDir == "." || stepDir == "" {
			stepDir = fmt.Sprintf("2026040910%02d00_step", i)
		}
		writeBenchFile(t, repo, path.Join(migDir, stepDir, "migration.sql"), sqlByFile[f])
		writeBenchFile(t, repo, path.Join(migDir, stepDir, "snapshot.json"), makeV1SnapJSON(id, prev, false))
		prev = id
	}
	if broken {
		writeBenchFile(t, repo, path.Join(migDir, "20260906171122_third_patch", "migration.sql"), "SELECT 1;\n")
	}
}

func syntheticSQLForRule(ruleID string) string {
	switch ruleID {
	case "NG-DB-SQK-R01":
		return "CREATE INDEX idx_demo_a ON public.demo (a);"
	case "NG-DB-SQK-R02":
		return "ALTER TABLE public.demo ADD CONSTRAINT fk_demo_ref FOREIGN KEY (ref_id) REFERENCES public.other (id);"
	case "NG-DB-SQK-R03":
		return "ALTER TABLE public.demo ADD COLUMN req_col text NOT NULL;"
	case "NG-DB-SQK-R04":
		return "ALTER TABLE public.demo ALTER COLUMN num_col TYPE bigint;"
	case "NG-DB-SQK-R05":
		return "DROP INDEX public.idx_demo_old;"
	case "NG-DB-SQK-R06":
		return "ALTER TABLE public.demo ADD CONSTRAINT uq_demo_code UNIQUE (code);"
	case "NG-DB-SQK-L01":
		return "ALTER TABLE public.demo ADD COLUMN note text;"
	case "NG-DB-DRZ-005":
		return "ALTER TABLE public.demo DROP COLUMN legacy_col;"
	case "NG-DB-RLS-001":
		return "CREATE TABLE public.exposed_no_rls (id uuid PRIMARY KEY);"
	default:
		return "SELECT 1;"
	}
}
