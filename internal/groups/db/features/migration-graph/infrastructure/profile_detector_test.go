package infrastructure

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func fileSetOf(files []string) map[string]bool {
	set := make(map[string]bool, len(files))
	for _, f := range files {
		set[f] = true
	}
	return set
}

func runDetect(t *testing.T, files map[string][]byte, hint domain.ORMProfile) application.SnapshotLoadResult {
	t.Helper()
	reader := &memTreeReader{files: files}
	_, list, _ := reader.ListDirFiles(context.Background(), "drizzle")
	res, err := detectAndLoadProfile(context.Background(), reader, "drizzle", list, fileSetOf(list), hint)
	if err != nil {
		t.Fatalf("detectAndLoadProfile lỗi bất ngờ: %v", err)
	}
	return res
}

func TestProfileDetector_AutoV0AndV1AndMixedLayout(t *testing.T) {
	t.Run("ormProfile auto nhận diện v0 có _journal.json và v1 có thư mục con đầy đủ Artifacts + TrackedFiles", func(t *testing.T) {
		v0Res := runDetect(t, map[string][]byte{
			"drizzle/meta/_journal.json":      []byte(`{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000000,"tag":"0000_init"}]}`),
			"drizzle/meta/0000_snapshot.json": []byte(`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"postgresql"}`),
			"drizzle/0000_init.sql":           []byte(`CREATE TABLE t0 (id int);`),
		}, domain.ProfileAuto)
		if !v0Res.Exists || v0Res.DetectedProfile != domain.ProfileDrizzleJournalV0 || v0Res.UnsupportedMetadata != nil || len(v0Res.Graph.Artifacts) != 1 {
			t.Fatalf("auto phải nhận diện v0 hợp lệ: %+v", v0Res)
		}

		v1Res := runDetect(t, map[string][]byte{
			"drizzle/20260101_init/snapshot.json": []byte(`{"id":"v1-0","prevIds":[],"version":"8","dialect":"postgresql"}`),
			"drizzle/20260101_init/migration.sql": []byte(`CREATE TABLE t1 (id int);`),
		}, domain.ProfileAuto)
		if !v1Res.Exists || v1Res.DetectedProfile != domain.ProfileDrizzleDAGV1 || v1Res.UnsupportedMetadata != nil || len(v1Res.Graph.Artifacts) != 1 {
			t.Fatalf("auto phải nhận diện v1 đầy đủ tạo phẩm: %+v", v1Res)
		}
		wantTracked := []string{"drizzle/20260101_init/migration.sql", "drizzle/20260101_init/snapshot.json"}
		if !slices.Equal(v1Res.TrackedFiles, wantTracked) {
			t.Fatalf("TrackedFiles v1 không khớp: nhận %v, kỳ vọng %v", v1Res.TrackedFiles, wantTracked)
		}
	})

	t.Run("kho trộn lẫn meta/_journal.json và thư mục con v1 phải fail-closed mixed-v0-v1", func(t *testing.T) {
		mixed := runDetect(t, map[string][]byte{
			"drizzle/meta/_journal.json":          []byte(`{"version":"7","dialect":"postgresql","entries":[]}`),
			"drizzle/20260101_init/snapshot.json": []byte(`{"id":"v1-0","prevIds":[],"version":"8","dialect":"postgresql"}`),
		}, domain.ProfileAuto)
		if mixed.UnsupportedMetadata == nil ||
			mixed.UnsupportedMetadata.Kind != application.ReasonUnsupportedORMProfile ||
			mixed.UnsupportedMetadata.Version != "mixed-v0-v1" {
			t.Fatalf("bố cục lai tạp phải trả ReasonUnsupportedORMProfile mixed-v0-v1: %+v", mixed)
		}
	})
}

func TestProfileDetector_ExplicitProfileConflictsAndUnknown(t *testing.T) {
	t.Run("chặn xung đột cấu hình tường minh v0/v1 và ormProfile lạ qua VerifyMigrationGraph", func(t *testing.T) {
		v1Dir := initGitRepo(t)
		writeRepoFile(t, v1Dir, "drizzle/20260101_init/snapshot.json", `{"id":"v1-0","prevIds":[],"version":"8","dialect":"postgresql"}`)
		writeRepoFile(t, v1Dir, "drizzle/20260101_init/migration.sql", "CREATE TABLE u (id int);\n")
		ucV1 := application.NewVerifyMigrationGraph(NewFSRepoLoader(v1Dir, ""))

		outForceV0 := ucV1.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle", ORMProfile: domain.ProfileDrizzleJournalV0})
		if !outForceV0.Incomplete || len(outForceV0.IncompleteDiagnostics) == 0 ||
			outForceV0.IncompleteDiagnostics[0].Kind != application.ReasonUnsupportedORMProfile {
			t.Fatalf("ép v0 trên kho v1 phải trả INCOMPLETE ReasonUnsupportedORMProfile: %+v", outForceV0)
		}

		outUnknown := ucV1.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle", ORMProfile: domain.ORMProfile("prisma-v9")})
		if !outUnknown.Incomplete || len(outUnknown.IncompleteDiagnostics) == 0 ||
			outUnknown.IncompleteDiagnostics[0].Kind != application.ReasonUnsupportedORMProfile ||
			outUnknown.IncompleteDiagnostics[0].Version != "prisma-v9" {
			t.Fatalf("ormProfile lạ prisma-v9 phải trả INCOMPLETE ReasonUnsupportedORMProfile: %+v", outUnknown)
		}

		v0Dir := initGitRepo(t)
		writeDrizzleFixture(t, v0Dir, []string{"0000_init"})
		ucV0 := application.NewVerifyMigrationGraph(NewFSRepoLoader(v0Dir, ""))
		outForceV1 := ucV0.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle", ORMProfile: domain.ProfileDrizzleDAGV1})
		if !outForceV1.Incomplete || len(outForceV1.IncompleteDiagnostics) == 0 ||
			outForceV1.IncompleteDiagnostics[0].Kind != application.ReasonUnsupportedORMProfile {
			t.Fatalf("ép v1 trên kho v0 phải trả INCOMPLETE ReasonUnsupportedORMProfile: %+v", outForceV1)
		}
	})
}

func TestProfileDetector_TC018UnsupportedVersionsAndDialects(t *testing.T) {
	t.Run("TC-018: chặn version và dialect chưa hỗ trợ trên cả hồ sơ v0 và v1", func(t *testing.T) {
		v0Cases := []string{
			`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"99","dialect":"postgresql"}`,
			`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"4","dialect":"postgresql"}`,
			`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"","dialect":"postgresql"}`,
			`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"8","dialect":"postgresql"}`,
			`{"id":"u0","prevId":"00000000-0000-0000-0000-000000000000","version":"7","dialect":"mysql"}`,
		}
		for _, snap := range v0Cases {
			res := runDetect(t, map[string][]byte{
				"drizzle/meta/_journal.json":      []byte(`{"version":"7","dialect":"postgresql","entries":[{"idx":0,"version":"7","when":1700000000,"tag":"0000_init"}]}`),
				"drizzle/meta/0000_snapshot.json": []byte(snap),
				"drizzle/0000_init.sql":           []byte(`SELECT 1;`),
			}, domain.ProfileAuto)
			if res.UnsupportedMetadata == nil || res.UnsupportedMetadata.Kind != application.ReasonUnsupportedSnapshotVersion {
				t.Fatalf("v0 snapshot không hợp lệ %s phải bị chặn: %+v", snap, res)
			}
		}

		v1Cases := []string{
			`{"id":"v1","prevIds":[],"version":"99","dialect":"postgresql"}`,
			`{"id":"v1","prevIds":[],"version":"7","dialect":"postgresql"}`,
			`{"id":"v1","prevIds":[],"version":"","dialect":"postgresql"}`,
			`{"id":"v1","prevIds":[],"version":"8","dialect":"sqlite"}`,
			`{"id":"v1","prevIds":[],"version":"8","dialect":""}`,
		}
		for _, snap := range v1Cases {
			res := runDetect(t, map[string][]byte{
				"drizzle/20260101_init/snapshot.json": []byte(snap),
				"drizzle/20260101_init/migration.sql": []byte(`SELECT 1;`),
			}, domain.ProfileAuto)
			if res.UnsupportedMetadata == nil || res.UnsupportedMetadata.Kind != application.ReasonUnsupportedSnapshotVersion {
				t.Fatalf("v1 snapshot không hợp lệ %s phải bị chặn: %+v", snap, res)
			}
		}

		v1ValidOSS := []string{
			`{"id":"v1","prevIds":[],"version":"8","dialect":"postgres"}`,
			`{"id":"v1","prevIds":[],"version":"9","dialect":"postgres"}`,
			`{"id":"v1","prevIds":[],"version":"10","dialect":"postgres"}`,
		}
		for _, snap := range v1ValidOSS {
			res := runDetect(t, map[string][]byte{
				"drizzle/20260101_init/snapshot.json": []byte(snap),
				"drizzle/20260101_init/migration.sql": []byte(`SELECT 1;`),
			}, domain.ProfileAuto)
			if res.UnsupportedMetadata != nil || res.DetectedProfile != domain.ProfileDrizzleDAGV1 {
				t.Fatalf("v1 snapshot OSS hợp lệ %s phải được chấp nhận: %+v", snap, res)
			}
		}
	})
}

func TestProfileDetector_TC018InvalidPrevIDsAndPIIRedaction(t *testing.T) {
	t.Run("TC-018: chặn prevIds sai kiểu và JSON lỗi chứa bẫy PII với 0 byte rò rỉ", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		repoDir := initGitRepo(t)
		writeRepoFile(t, repoDir, "drizzle/20260101_init/migration.sql", "SELECT 1;\n")
		writeRepoFile(t, repoDir, "drizzle/20260101_init/snapshot.json", `{"id":"v1","prevIds":"`+bundle.DSN+`","version":"8","dialect":"postgresql"}`)

		uc := application.NewVerifyMigrationGraph(NewFSRepoLoader(repoDir, ""))
		out := uc.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle"})
		if !out.Incomplete || len(out.IncompleteDiagnostics) == 0 || out.IncompleteDiagnostics[0].Kind != application.ReasonInvalidJSON {
			t.Fatalf("prevIds sai kiểu phải trả INCOMPLETE ReasonInvalidJSON: %+v", out)
		}
		for _, d := range out.IncompleteDiagnostics {
			if strings.Contains(d.File+d.Version, bundle.DSN) || strings.Contains(d.File+d.Version, bundle.CCCD) {
				t.Fatalf("rò rỉ PII/DSN trong MetadataDiagnostic: %+v", d)
			}
		}

		writeRepoFile(t, repoDir, "drizzle/20260101_init/snapshot.json", `{"broken": "`+bundle.CCCD)
		outBad := uc.Execute(context.Background(), application.VerifyGraphInput{MigrationsDir: "drizzle"})
		if !outBad.Incomplete || len(outBad.IncompleteDiagnostics) == 0 || outBad.IncompleteDiagnostics[0].Kind != application.ReasonInvalidJSON {
			t.Fatalf("JSON v1 hỏng phải trả INCOMPLETE ReasonInvalidJSON: %+v", outBad)
		}
		for _, d := range outBad.IncompleteDiagnostics {
			if strings.Contains(d.File+d.Version, bundle.CCCD) {
				t.Fatalf("rò rỉ CCCD trong MetadataDiagnostic: %+v", d)
			}
		}
	})
}
