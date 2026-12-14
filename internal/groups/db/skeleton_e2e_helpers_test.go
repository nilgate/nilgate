package db

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/testutil/benchharness"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func buildObservableExitRepo(t *testing.T, bundle synthetic.TrapBundle) string {
	t.Helper()
	repoDir := initDBTestRepo(t)
	baseYAML := strings.Join([]string{
		`version: "0"`,
		`defaultMode: advisory`,
		`diffScope:`,
		`  baseRef: main`,
		`rules:`,
		`  NG-DB-DRZ-001:`,
		`    mode: blocking`,
		`  NG-DB-DRZ-004:`,
		`    mode: blocking`,
		"",
	}, "\n")
	writeDBFile(t, repoDir, "nilgate.yaml", baseYAML)
	writeDBDrizzleSteps(t, repoDir, []string{"0000_init", "0001_users"}, nil)
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "baseline main")

	runDBGit(t, repoDir, "checkout", "-q", "-b", "feat/pr-observable-exit")
	// 1. Giả mạo hạ nilgate.yaml xuống advisory trong PR (bị chặn bởi --policy-base main -> NG-CORE-POL-001).
	tamperYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-001:\n    mode: advisory\n  NG-DB-DRZ-004:\n    mode: advisory\n"
	writeDBFile(t, repoDir, "nilgate.yaml", tamperYAML)

	// 2. Sửa tệp lịch sử 0001_users.sql kèm miễn trừ mới (pending) chứa đầy đủ bẫy PII/ANSI/Markdown.
	tamperedSQL := fmt.Sprintf(
		"-- nilgate-ignore: NG-DB-DRZ-004 reason=\"bypass %s %s %s %s\"\nCREATE TABLE t_1 (id int8 PRIMARY KEY, c text DEFAULT '%s', p text DEFAULT '%s');\n",
		bundle.Email, bundle.DSN, bundle.ANSIOSCTrap, bundle.MarkdownTrap, bundle.CCCD, bundle.PhoneNFD,
	)
	writeDBDrizzleSteps(t, repoDir, []string{"0000_init", "0001_users", "0002_split"}, map[string]string{
		"0001_users": tamperedSQL,
		"0002_split": fmt.Sprintf("CREATE TABLE t_2 (id int4, k text DEFAULT '%s', ph text DEFAULT '%s');\n", bundle.APIKey, bundle.PhonePlain),
	})
	// 3. Ép 0002_snapshot.json trỏ trùng prevId của 0000_init để tạo split-head (NG-DB-DRZ-001).
	writeDBFile(t, repoDir, "drizzle/meta/0002_snapshot.json",
		`{"id":"00000000-0000-4000-8000-000000000003","prevId":"00000000-0000-4000-8000-000000000001","version":"7","dialect":"postgresql"}`)
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "pr violations")
	return repoDir
}

func assertAllFourFormatsZeroLeak(t *testing.T, rep *report.EvidenceReport, lang string, bundle synthetic.TrapBundle) {
	t.Helper()
	txtOut := report.RenderText(rep, lang)
	mdOut := report.RenderMarkdown(rep, lang, "db")
	jsonBytes, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("(%s) json.Marshal thất bại: %v", lang, err)
	}
	sarifBytes, err := report.RenderSARIF(rep)
	if err != nil {
		t.Fatalf("(%s) RenderSARIF thất bại: %v", lang, err)
	}
	var sarifObj map[string]any
	if err := json.Unmarshal(sarifBytes, &sarifObj); err != nil || sarifObj["version"] != "2.1.0" {
		t.Fatalf("(%s) SARIF 2.1.0 không hợp lệ: err=%v", lang, err)
	}

	piiTraps := []string{
		bundle.CCCD, bundle.PhonePlain, bundle.Email, bundle.DSN, bundle.APIKey, bundle.JWT,
		norm.NFKC.String(bundle.CCCDFullwidth), norm.NFKC.String(bundle.PhoneNFD),
	}
	channels := map[string]string{
		"text": txtOut, "markdown": mdOut, "json": string(jsonBytes), "sarif": string(sarifBytes),
	}
	for ch, body := range channels {
		nfkcBody := norm.NFKC.String(body)
		for _, secret := range piiTraps {
			if secret != "" && (strings.Contains(body, secret) || strings.Contains(nfkcBody, secret)) {
				t.Fatalf("(%s/%s) rò rỉ dữ liệu bẫy PII %q", lang, ch, secret)
			}
		}
	}
	for _, bad := range []string{"\x1b]52", "\u202e"} {
		if strings.Contains(txtOut, bad) || strings.Contains(string(sarifBytes), bad) {
			t.Fatalf("(%s) sót chuỗi điều khiển %q trên text/sarif", lang, bad)
		}
	}
	for _, bad := range []string{"@admin", "(javascript:", "\x1b", "\u202e"} {
		if strings.Contains(strings.ToLower(mdOut), bad) {
			t.Fatalf("(%s) Markdown chưa vô hiệu hóa %q", lang, bad)
		}
	}
}

func assertBilingualDeterminism(t *testing.T, enRep, viRep *report.EvidenceReport) {
	t.Helper()
	if enRep.PolicyDigest != viRep.PolicyDigest || enRep.ExitCode != viRep.ExitCode || enRep.Status != viRep.Status {
		t.Fatalf("lệch kết quả song ngữ en/vi: digest=(%s,%s) exit=(%d,%d) status=(%s,%s)",
			enRep.PolicyDigest, viRep.PolicyDigest, enRep.ExitCode, viRep.ExitCode, enRep.Status, viRep.Status)
	}
	if len(enRep.Findings) != len(viRep.Findings) {
		t.Fatalf("số lượng findings lệch giữa en (%d) và vi (%d)", len(enRep.Findings), len(viRep.Findings))
	}
	for i := range enRep.Findings {
		ef, vf := enRep.Findings[i], viRep.Findings[i]
		if ef.RuleID != vf.RuleID || ef.Location != vf.Location || ef.Mode != vf.Mode || ef.Suppressed != vf.Suppressed {
			t.Fatalf("finding[%d] không bất biến giữa en và vi: en=%+v vi=%+v", i, ef, vf)
		}
	}
}

func buildDogfoodGitRepo(t *testing.T, sc benchharness.DogfoodScenario) string {
	t.Helper()
	repoDir := initDBTestRepo(t)
	writeDBFile(t, repoDir, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
	tag := strings.TrimSuffix(filepath.Base(sc.MigrationFile), ".sql")

	if sc.BaseSQL != "" {
		writeDBDrizzleSteps(t, repoDir, []string{tag}, map[string]string{tag: sc.BaseSQL + "\n"})
		runDBGit(t, repoDir, "add", ".")
		runDBGit(t, repoDir, "commit", "-q", "-m", "baseline dogfood")
		runDBGit(t, repoDir, "checkout", "-q", "-b", "feat/"+sc.ID)
		writeDBFile(t, repoDir, sc.MigrationFile, sc.HeadSQL+"\n")
		runDBGit(t, repoDir, "add", ".")
		runDBGit(t, repoDir, "commit", "-q", "-m", "pr "+sc.ID)
		return repoDir
	}

	baseTags := []string{"0000_base_0", "0001_base_1", "0002_base_2", "0003_base_3"}
	writeDBDrizzleSteps(t, repoDir, baseTags, nil)
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "baseline dogfood")
	runDBGit(t, repoDir, "checkout", "-q", "-b", "feat/"+sc.ID)
	writeDBDrizzleSteps(t, repoDir, append(baseTags, tag), map[string]string{tag: sc.HeadSQL + "\n"})
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "pr "+sc.ID)
	return repoDir
}

func buildPerf200StepsRepo(t *testing.T) string {
	t.Helper()
	repoDir := initDBTestRepo(t)
	writeDBFile(t, repoDir, "nilgate.yaml", "version: \"0\"\ndefaultMode: blocking\n")
	baseTags := make([]string, 200)
	for i := range 200 {
		baseTags[i] = fmt.Sprintf("%04d_hist_%03d", i, i)
	}
	writeDBDrizzleSteps(t, repoDir, baseTags, nil)
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "baseline 200 migrations")

	runDBGit(t, repoDir, "checkout", "-q", "-b", "feat/pr-5-ddl")
	prTags := append(slices.Clone(baseTags), "0200_pr_0", "0201_pr_1", "0202_pr_2", "0203_pr_3", "0204_pr_4")
	overrides := make(map[string]string, 5)
	for i := range 5 {
		tag := fmt.Sprintf("%04d_pr_%d", 200+i, i)
		overrides[tag] = fmt.Sprintf(
			"-- PR DDL fixture %d\nSET lock_timeout = '2s';\nCREATE TABLE IF NOT EXISTS pr_tbl_%d (id bigint PRIMARY KEY, code text NOT NULL);\n",
			i, i,
		)
		writeDBFile(t, repoDir, fmt.Sprintf("drizzle/out-of-band/%s_idx.sql", tag),
			fmt.Sprintf("SET lock_timeout = '2s';\n--> statement-breakpoint\nCREATE INDEX CONCURRENTLY IF NOT EXISTS idx_pr_tbl_%d_code ON pr_tbl_%d (code);\n", i, i))
	}
	writeDBDrizzleSteps(t, repoDir, prTags, overrides)
	runDBGit(t, repoDir, "add", ".")
	runDBGit(t, repoDir, "commit", "-q", "-m", "pr add 5 ddl files")
	return repoDir
}

func computeDurationStats(samples []time.Duration) (median, p95, maxDur time.Duration) {
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	n := len(sorted)
	if n == 0 {
		return 0, 0, 0
	}
	median = (sorted[(n-1)/2] + sorted[n/2]) / 2
	p95Idx := (95*n+99)/100 - 1
	if p95Idx < 0 {
		p95Idx = 0
	} else if p95Idx >= n {
		p95Idx = n - 1
	}
	return median, sorted[p95Idx], sorted[n-1]
}

func toActualRun(id string, rep *report.EvidenceReport) benchharness.ActualRun {
	findings := make([]benchharness.ActualFinding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		findings = append(findings, benchharness.ActualFinding{RuleID: f.RuleID, File: f.Location.File})
	}
	return benchharness.ActualRun{ID: id, Outcome: string(rep.Status), Findings: findings}
}
