package application

import (
	"context"
	"errors"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

type mockDriftSource struct {
	inputsByFile map[string][]domain.ClassifiedStatementInput
	parseFail    *SQLParseFailure
	sqlErr       error
	schemas      StepSchemas
	snapFail     *SnapshotLoadFailure
	schemaErr    error
}

func (m *mockDriftSource) LoadStepSQLInputs(_ context.Context, mainSQLFile string, _ []string) ([]domain.ClassifiedStatementInput, *SQLParseFailure, error) {
	if m.sqlErr != nil {
		return nil, nil, m.sqlErr
	}
	if m.parseFail != nil {
		return nil, m.parseFail, nil
	}
	return m.inputsByFile[mainSQLFile], nil, nil
}

func (m *mockDriftSource) LoadStepSchemas(_ context.Context, _ DriftStepSpec) (StepSchemas, *SnapshotLoadFailure, error) {
	if m.schemaErr != nil {
		return StepSchemas{}, nil, m.schemaErr
	}
	if m.snapFail != nil {
		return StepSchemas{}, m.snapFail, nil
	}
	return m.schemas, nil, nil
}

func TestVerifyNetStateDrift_TC019(t *testing.T) {
	t.Run("TC-019: phát hiện lệch NOT NULL và thiếu index giữa .sql và snapshot", func(t *testing.T) {
		target, _ := domain.ApplyStatements(domain.NewSchemaModel(), []domain.DDLStatement{
			domain.CreateTableStmt{Line: 1, Name: "users", Columns: []domain.ColumnSpec{
				{Name: "id", RawType: "bigint", PrimaryKey: true},
				{Name: "phone", RawType: "varchar(20)", NotNull: true},
			}},
			domain.CreateIndexStmt{Line: 2, Name: "idx_users_phone", Table: "users", Keys: []domain.IndexKey{{Column: "phone"}}},
		})
		src := &mockDriftSource{
			inputsByFile: map[string][]domain.ClassifiedStatementInput{
				"drizzle/0001.sql": {{
					File: "drizzle/0001.sql", Line: 1,
					Stmt: domain.CreateTableStmt{Line: 1, Name: "users", Columns: []domain.ColumnSpec{
						{Name: "id", RawType: "bigint", PrimaryKey: true},
						{Name: "phone", RawType: "varchar(20)", NotNull: false},
					}},
				}},
			},
			schemas: StepSchemas{Prev: domain.NewSchemaModel(), Target: target, HasSchemaPayload: true},
		}
		out := NewVerifyNetStateDrift(src).Execute(context.Background(), VerifyDriftInput{
			Steps: []DriftStepSpec{{StepTag: "0001_init", MainSQLFile: "drizzle/0001.sql", TargetSnapshotPath: "drizzle/meta/0001_snapshot.json"}},
		})
		if out.Incomplete || len(out.Findings) != 2 {
			t.Fatalf("TC-019 phải trả 2 DriftFinding (NOT NULL + index) và Incomplete=false: %+v", out)
		}
	})
}

func TestVerifyNetStateDrift_TC020AndTC021(t *testing.T) {
	t.Run("TC-020: khớp 100% kèm Lớp O CoverageGaps và TC-021: Lớp U DoStmt trả Incomplete=true", func(t *testing.T) {
		target, _ := domain.ApplyStatements(domain.NewSchemaModel(), []domain.DDLStatement{
			domain.CreateTableStmt{Line: 1, Name: "users", Columns: []domain.ColumnSpec{{Name: "id", RawType: "bigint", PrimaryKey: true}}},
		})
		srcO := &mockDriftSource{
			inputsByFile: map[string][]domain.ClassifiedStatementInput{
				"drizzle/0001.sql": {
					{File: "drizzle/0001.sql", Line: 1, Stmt: domain.CreateTableStmt{Line: 1, Name: "users", Columns: []domain.ColumnSpec{{Name: "id", RawType: "bigint", PrimaryKey: true}}}},
					{File: "drizzle/0001.sql", Line: 5, RawTag: "CreateTrigStmt"},
					{File: "drizzle/0001.sql", Line: 8, RawTag: "UpdateStmt"},
				},
			},
			schemas: StepSchemas{Prev: domain.NewSchemaModel(), Target: target, HasSchemaPayload: true},
		}
		outO := NewVerifyNetStateDrift(srcO).Execute(context.Background(), VerifyDriftInput{
			Steps: []DriftStepSpec{{StepTag: "0001", MainSQLFile: "drizzle/0001.sql"}},
		})
		if outO.Incomplete || len(outO.Findings) != 0 || len(outO.CoverageGaps) != 2 {
			t.Fatalf("TC-020 phải PASS 0 findings và 2 CoverageGaps: %+v", outO)
		}

		srcU := &mockDriftSource{
			inputsByFile: map[string][]domain.ClassifiedStatementInput{
				"drizzle/0002.sql": {{File: "drizzle/0002.sql", Line: 3, RawTag: "DoStmt"}},
			},
			schemas: StepSchemas{HasSchemaPayload: false},
		}
		outU := NewVerifyNetStateDrift(srcU).Execute(context.Background(), VerifyDriftInput{
			Steps: []DriftStepSpec{{StepTag: "0002", MainSQLFile: "drizzle/0002.sql"}},
		})
		if !outU.Incomplete || len(outU.DynamicIssues) != 1 || outU.DynamicIssues[0].Construct != "do_block" {
			t.Fatalf("TC-021 kể cả khi HasSchemaPayload=false vẫn phải bắt DoStmt -> Incomplete=true: %+v", outU)
		}
	})
}

func TestVerifyNetStateDrift_ErrorAndGuardBoundaries(t *testing.T) {
	t.Run("xử lý fail-closed khi ctx hủy, port nil, lỗi parse, lỗi snapshot, lỗi Apply và HasSchemaPayload=false", func(t *testing.T) {
		ctxCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		if out := NewVerifyNetStateDrift(&mockDriftSource{}).Execute(ctxCanceled, VerifyDriftInput{}); !out.Incomplete {
			t.Fatalf("ctx hủy phải trả Incomplete=true: %+v", out)
		}
		if out := NewVerifyNetStateDrift(nil).Execute(context.Background(), VerifyDriftInput{Steps: []DriftStepSpec{{MainSQLFile: "a.sql"}}}); !out.Incomplete {
			t.Fatalf("port nil khi có step phải trả Incomplete=true: %+v", out)
		}
		if out := NewVerifyNetStateDrift(&mockDriftSource{}).Execute(context.Background(), VerifyDriftInput{}); out.Incomplete || len(out.Findings) != 0 {
			t.Fatalf("danh sách step rỗng phải no-op sạch: %+v", out)
		}

		stepIn := VerifyDriftInput{Steps: []DriftStepSpec{{StepTag: "0001", MainSQLFile: "drizzle/0001.sql"}}}
		outParse := NewVerifyNetStateDrift(&mockDriftSource{parseFail: &SQLParseFailure{File: "drizzle/0001.sql", Line: 2, Category: "syntax_error"}}).Execute(context.Background(), stepIn)
		if !outParse.Incomplete || len(outParse.ParseFailures) != 1 {
			t.Fatalf("ParseFailure phải trả Incomplete=true: %+v", outParse)
		}
		outSnap := NewVerifyNetStateDrift(&mockDriftSource{snapFail: &SnapshotLoadFailure{Kind: "snapshot_invalid_json", File: "snap.json"}}).Execute(context.Background(), stepIn)
		if !outSnap.Incomplete || len(outSnap.SnapshotFailures) != 1 {
			t.Fatalf("SnapshotLoadFailure phải trả Incomplete=true: %+v", outSnap)
		}
		outIO := NewVerifyNetStateDrift(&mockDriftSource{sqlErr: errors.New("io fail")}).Execute(context.Background(), stepIn)
		if !outIO.Incomplete {
			t.Fatalf("lỗi IO port phải trả Incomplete=true: %+v", outIO)
		}

		// Lỗi ApplyError (ALTER TABLE trên bảng không tồn tại) -> fail-closed Incomplete=true.
		srcApplyErr := &mockDriftSource{
			inputsByFile: map[string][]domain.ClassifiedStatementInput{
				"drizzle/0001.sql": {{File: "drizzle/0001.sql", Line: 4, Stmt: domain.DropTableStmt{Line: 4, Targets: []domain.TableTarget{{Name: "ghost"}}}}},
			},
			schemas: StepSchemas{Prev: domain.NewSchemaModel(), Target: domain.NewSchemaModel(), HasSchemaPayload: true},
		}
		outApply := NewVerifyNetStateDrift(srcApplyErr).Execute(context.Background(), stepIn)
		if !outApply.Incomplete || len(outApply.ApplyFailures) != 1 || outApply.ApplyFailures[0].Kind != domain.ErrTableNotFound {
			t.Fatalf("ApplyError phải trả Incomplete=true kèm ApplyFailures: %+v", outApply)
		}
	})
}
