package infrastructure

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
)

type memTreeReader struct {
	files map[string][]byte
}

func (m *memTreeReader) ListDirFiles(_ context.Context, _ string) (bool, []string, error) {
	keys := make([]string, 0, len(m.files))
	for k := range m.files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return len(keys) > 0, keys, nil
}

func (m *memTreeReader) ReadFile(_ context.Context, relPath string) ([]byte, error) {
	data, ok := m.files[relPath]
	if !ok {
		return nil, os.ErrNotExist
	}
	return data, nil
}

func (m *memTreeReader) Close() error { return nil }

func makeV1Art(id string, prevIDs []string, tag string) domain.MigrationArtifact {
	return domain.MigrationArtifact{
		ID: id, PrevIDs: prevIDs, Tag: tag,
		SQLPath: "drizzle/" + tag + "/migration.sql", HasSQL: true,
		SnapshotPath: "drizzle/" + tag + "/snapshot.json", SnapshotVersion: "8", HasSnapshot: true,
	}
}

func TestSnapshotV1_LinearBaseAndDeltaRebuild(t *testing.T) {
	t.Run("tái dựng đúng chuỗi gốc ddl -> delta thêm cột/bảng -> delta rename & remove", func(t *testing.T) {
		graph := domain.MigrationGraph{
			Profile: domain.ProfileDrizzleDAGV1,
			Artifacts: []domain.MigrationArtifact{
				makeV1Art("n0", []string{domain.ZeroPrevID}, "00_init"),
				makeV1Art("n1", []string{"n0"}, "01_add_orders"),
				makeV1Art("n2", []string{"n1"}, "02_rename_drop"),
			},
		}
		raw := map[string][]byte{
			"n0": []byte(`{"id":"n0","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","dialect":"postgresql","ddl":[{"entityType":"tables","name":"users"},{"entityType":"columns","table":"users","name":"email","type":"text"}]}`),
			"n1": []byte(`{"id":"n1","prevIds":["n0"],"version":"8","dialect":"postgresql","delta":{"upserts":[{"entityType":"tables","name":"orders"},{"entityType":"columns","table":"orders","name":"total","type":"integer"}]}}`),
			"n2": []byte(`{"id":"n2","prevIds":["n1"],"version":"8","dialect":"postgresql","delta":{"renames":[{"from":"columns:public:users:email","to":"columns:public:users:contact_email"}],"removes":["columns:public:orders:total"]}}`),
		}
		res := RebuildV1States(graph, raw)
		if !res.GraphResult.Valid || res.Unsupported != nil || !res.HasSingleHead {
			t.Fatalf("tái dựng chuỗi đơn tuyến phải thành công: %+v", res)
		}
		wantKeys := []string{"columns:public:users:contact_email", "tables:public::orders", "tables:public::users"}
		if !slices.Equal(res.HeadState.OrderedKeys, wantKeys) {
			t.Fatalf("HeadState.OrderedKeys sai: nhận %v, kỳ vọng %v", res.HeadState.OrderedKeys, wantKeys)
		}
		renamed := res.HeadState.Entities["columns:public:users:contact_email"]
		if renamed.Name != "contact_email" || !strings.Contains(string(renamed.Raw), `"name":"contact_email"`) {
			t.Fatalf("siêu dữ liệu cột sau rename chưa đồng bộ Name/Raw: %+v (%s)", renamed, string(renamed.Raw))
		}
		if len(res.StatesByNode["n0"].OrderedKeys) != 2 || len(res.StatesByNode["n1"].OrderedKeys) != 4 {
			t.Fatalf("trạng thái trung gian n0/n1 sai: n0=%v n1=%v", res.StatesByNode["n0"].OrderedKeys, res.StatesByNode["n1"].OrderedKeys)
		}
	})
}

func TestSnapshotV1_MergeNoConflictAndDeterminismNFR8(t *testing.T) {
	t.Run("hợp nhất 2 nhánh thêm payments và invoices giữ đủ 3 bảng tại HeadState", func(t *testing.T) {
		graph := domain.MigrationGraph{
			Profile: domain.ProfileDrizzleDAGV1,
			Artifacts: []domain.MigrationArtifact{
				makeV1Art("m", []string{"b", "a"}, "03_merge"),
				makeV1Art("b", []string{"root"}, "02_invoices"),
				makeV1Art("root", []string{}, "00_root"),
				makeV1Art("a", []string{"root"}, "01_payments"),
			},
		}
		raw := map[string][]byte{
			"root": []byte(`{"id":"root","prevIds":[],"version":"8","ddl":[{"entityType":"tables","name":"users"}]}`),
			"a":    []byte(`{"id":"a","prevIds":["root"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"payments"}]}}`),
			"b":    []byte(`{"id":"b","prevIds":["root"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"invoices"}]}}`),
			"m":    []byte(`{"id":"m","prevIds":["b","a"],"version":"8"}`),
		}
		res := RebuildV1States(graph, raw)
		if !res.GraphResult.Valid || res.Unsupported != nil || !res.HasSingleHead {
			t.Fatalf("hợp nhất 2 nhánh hợp lệ thất bại: %+v", res)
		}
		want := []string{"tables:public::invoices", "tables:public::payments", "tables:public::users"}
		if !slices.Equal(res.HeadState.OrderedKeys, want) {
			t.Fatalf("HeadState sau merge sai: nhận %v, kỳ vọng %v", res.HeadState.OrderedKeys, want)
		}
	})

	t.Run("NFR-8: hợp nhất 3 nhánh diamond DAG cho kết quả tất định khi xáo trộn thứ tự", func(t *testing.T) {
		arts := []domain.MigrationArtifact{
			makeV1Art("r", []string{domain.ZeroPrevID}, "00_r"),
			makeV1Art("a", []string{"r"}, "01_a"),
			makeV1Art("b", []string{"r"}, "02_b"),
			makeV1Art("c", []string{"r"}, "03_c"),
			makeV1Art("m", []string{"a", "b", "c"}, "04_m"),
		}
		raw := map[string][]byte{
			"r": []byte(`{"id":"r","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","ddl":[{"entityType":"tables","name":"base"}]}`),
			"a": []byte(`{"id":"a","prevIds":["r"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"ta"}]}}`),
			"b": []byte(`{"id":"b","prevIds":["r"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"tb"}]}}`),
			"c": []byte(`{"id":"c","prevIds":["r"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"tc"}]}}`),
			"m": []byte(`{"id":"m","prevIds":["a","b","c"],"version":"8","delta":{"upserts":[{"entityType":"tables","name":"tm"}]}}`),
		}
		base := RebuildV1States(domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: arts}, raw)
		shuffled := []domain.MigrationArtifact{arts[4], arts[2], arts[0], arts[3], arts[1]}
		shuffled[0].PrevIDs = []string{"c", "a", "b"}
		got := RebuildV1States(domain.MigrationGraph{Profile: domain.ProfileDrizzleDAGV1, Artifacts: shuffled}, raw)
		if !base.HasSingleHead || !got.HasSingleHead || !slices.Equal(base.HeadState.OrderedKeys, got.HeadState.OrderedKeys) {
			t.Fatalf("kết quả merge 3 nhánh không tất định: base=%v got=%v", base.HeadState.OrderedKeys, got.HeadState.OrderedKeys)
		}
	})
}

func TestSnapshotV1_MergeConflictsAndResolution(t *testing.T) {
	conflictGraph := domain.MigrationGraph{
		Profile: domain.ProfileDrizzleDAGV1,
		Artifacts: []domain.MigrationArtifact{
			makeV1Art("r", []string{domain.ZeroPrevID}, "00_r"),
			makeV1Art("a", []string{"r"}, "01_a"),
			makeV1Art("b", []string{"r"}, "02_b"),
			makeV1Art("m", []string{"a", "b"}, "03_m"),
		},
	}
	baseRaw := func(mergeJSON string) map[string][]byte {
		return map[string][]byte{
			"r": []byte(`{"id":"r","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","ddl":[{"entityType":"columns","table":"users","name":"status","type":"text"}]}`),
			"a": []byte(`{"id":"a","prevIds":["r"],"version":"8","delta":{"upserts":[{"entityType":"columns","table":"users","name":"status","type":"varchar(32)"}]}}`),
			"b": []byte(`{"id":"b","prevIds":["r"],"version":"8","delta":{"upserts":[{"entityType":"columns","table":"users","name":"status","type":"integer"}]}}`),
			"m": []byte(mergeJSON),
		}
	}

	t.Run("xung đột 2 nhánh cùng sửa cột không có override -> fail-closed Unsupported", func(t *testing.T) {
		res := RebuildV1States(conflictGraph, baseRaw(`{"id":"m","prevIds":["a","b"],"version":"8"}`))
		if res.Unsupported == nil || res.Unsupported.Kind != application.ReasonInvalidJSON {
			t.Fatalf("xung đột chưa phân giải phải trả Unsupported ReasonInvalidJSON: %+v", res)
		}
	})

	t.Run("nút merge ghi đè tường minh bằng delta.upserts hoặc full ddl -> tái dựng thành công", func(t *testing.T) {
		viaDelta := RebuildV1States(conflictGraph, baseRaw(`{"id":"m","prevIds":["a","b"],"version":"8","delta":{"upserts":[{"entityType":"columns","table":"users","name":"status","type":"varchar(64)"}]}}`))
		if viaDelta.Unsupported != nil || !viaDelta.HasSingleHead || !strings.Contains(string(viaDelta.HeadState.Entities["columns:public:users:status"].Raw), "varchar(64)") {
			t.Fatalf("merge có delta override phải thành công: %+v", viaDelta)
		}
		viaFull := RebuildV1States(conflictGraph, baseRaw(`{"id":"m","prevIds":["a","b"],"version":"8","ddl":[{"entityType":"columns","table":"users","name":"status","type":"smallint"}]}`))
		if viaFull.Unsupported != nil || !viaFull.HasSingleHead || !strings.Contains(string(viaFull.HeadState.Entities["columns:public:users:status"].Raw), "smallint") {
			t.Fatalf("merge mang full ddl phải thành công: %+v", viaFull)
		}
	})
}

func TestSnapshotV1_LoadDAGV1ArtifactsAndFailClosedPII(t *testing.T) {
	t.Run("nạp cặp subdir hợp lệ, bắt thiếu SQL, thiếu Snapshot và ghi nhận OrphanFiles", func(t *testing.T) {
		reader := &memTreeReader{files: map[string][]byte{
			"drizzle/20260101_init/snapshot.json":   []byte(`{"id":"n0","prevIds":[],"version":"8","dialect":"postgresql"}`),
			"drizzle/20260101_init/migration.sql":   []byte(`CREATE TABLE users (id int);`),
			"drizzle/20260102_nosql/snapshot.json":  []byte(`{"id":"n1","prevIds":["n0"],"version":"8","dialect":"postgresql"}`),
			"drizzle/20260103_nosnap/migration.sql": []byte(`ALTER TABLE users ADD COLUMN age int;`),
			"drizzle/20260101_init/extra_notes.txt": []byte(`stray`),
			"drizzle/stray_root.sql":                []byte(`SELECT 1;`),
		}}
		_, files, _ := reader.ListDirFiles(context.Background(), "drizzle")
		graph, rawMap, diag, err := LoadDAGV1Artifacts(context.Background(), reader, "drizzle", files)
		if err != nil || diag != nil {
			t.Fatalf("nạp tạo phẩm v1 hợp lệ lỗi bất ngờ: diag=%+v err=%v", diag, err)
		}
		if len(graph.Artifacts) != 3 || len(rawMap) != 2 || len(graph.OrphanFiles) != 2 {
			t.Fatalf("số tạo phẩm/orphan không khớp: arts=%d raw=%d orphans=%v", len(graph.Artifacts), len(rawMap), graph.OrphanFiles)
		}
		ver := domain.VerifyDrizzleDAGV1(graph)
		if ver.Valid {
			t.Fatalf("đồ thị thiếu SQL/Snapshot và có orphan phải không hợp lệ")
		}
		if graph.Artifacts[0].PrevIDs == nil || len(graph.Artifacts[0].PrevIDs) != 0 {
			t.Fatalf("gốc prevIds:[] phải được giữ nguyên non-nil empty slice: %#v", graph.Artifacts[0].PrevIDs)
		}
	})

	t.Run("chặn version 99 và JSON hỏng kèm bẫy PII không rò rỉ nội dung gốc", func(t *testing.T) {
		piiSecret := "SECRET_EMAIL_nguyen@example.com"
		badVer := &memTreeReader{files: map[string][]byte{
			"drizzle/00_bad/snapshot.json": []byte(`{"id":"n0","prevIds":[],"version":"99","dialect":"postgresql","note":"` + piiSecret + `"}`),
		}}
		_, files1, _ := badVer.ListDirFiles(context.Background(), "drizzle")
		_, _, diag1, err1 := LoadDAGV1Artifacts(context.Background(), badVer, "drizzle", files1)
		if err1 != nil || diag1 == nil || diag1.Kind != application.ReasonUnsupportedSnapshotVersion {
			t.Fatalf("version 99 phải trả ReasonUnsupportedSnapshotVersion: diag=%+v err=%v", diag1, err1)
		}
		if strings.Contains(diag1.File+diag1.Version, piiSecret) {
			t.Fatalf("rò rỉ PII trong MetadataDiagnostic: %+v", diag1)
		}

		badJSON := &memTreeReader{files: map[string][]byte{
			"drizzle/00_bad/snapshot.json": []byte(`{"id":"broken", "` + piiSecret + `"`),
		}}
		_, files2, _ := badJSON.ListDirFiles(context.Background(), "drizzle")
		_, _, diag2, err2 := LoadDAGV1Artifacts(context.Background(), badJSON, "drizzle", files2)
		if err2 != nil || diag2 == nil || diag2.Kind != application.ReasonInvalidJSON {
			t.Fatalf("JSON hỏng phải trả ReasonInvalidJSON: diag=%+v err=%v", diag2, err2)
		}
		if strings.Contains(diag2.File+diag2.Version, piiSecret) {
			t.Fatalf("rò rỉ PII trong MetadataDiagnostic: %+v", diag2)
		}
	})
}

func TestSnapshotV1_EdgeCasesPKCycleAndMultiLeaf(t *testing.T) {
	t.Run("PK không tên chuẩn hóa khóa từ columns đã sort và dừng khi DAG có chu trình", func(t *testing.T) {
		graph := domain.MigrationGraph{
			Profile: domain.ProfileDrizzleDAGV1,
			Artifacts: []domain.MigrationArtifact{
				makeV1Art("r", []string{domain.ZeroPrevID}, "00_r"),
				makeV1Art("a", []string{"r"}, "01_a"),
				makeV1Art("b", []string{"r"}, "02_b"),
			},
		}
		raw := map[string][]byte{"r": []byte(`{"id":"r","prevIds":["00000000-0000-0000-0000-000000000000"],"version":"8","ddl":[{"columns":["tenant_id","id"],"table":"users","entityType":"pks"}]}`)}
		res := RebuildV1States(graph, raw)
		if !res.GraphResult.Valid || res.HasSingleHead {
			t.Fatalf("2 lá rời phải có Valid=true và HasSingleHead=false: %+v", res)
		}
		if _, ok := res.StatesByNode["r"].Entities["pks:public:users:id,tenant_id"]; !ok {
			t.Fatalf("khóa PK không tên không khớp: %v", res.StatesByNode["r"].OrderedKeys)
		}
		cyc := RebuildV1States(domain.MigrationGraph{
			Profile:   domain.ProfileDrizzleDAGV1,
			Artifacts: []domain.MigrationArtifact{makeV1Art("x", []string{"y"}, "00_x"), makeV1Art("y", []string{"x"}, "01_y")},
		}, nil)
		if cyc.GraphResult.Valid || len(cyc.StatesByNode) != 0 {
			t.Fatalf("đồ thị có chu trình không được tái dựng trạng thái: %+v", cyc)
		}
	})
}
