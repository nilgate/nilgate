package infrastructure

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

func buildReferenceDDLSchema(t *testing.T) *domain.SchemaModel {
	t.Helper()
	s, err := domain.ApplyStatements(domain.NewSchemaModel(), []domain.DDLStatement{
		domain.CreateEnumStmt{Line: 1, Name: "order_status", Values: []string{"draft", "paid"}},
		domain.CreateTableStmt{Line: 2, Name: "orgs", Columns: []domain.ColumnSpec{
			{Name: "id", RawType: "bigint", PrimaryKey: true},
		}},
		domain.CreateTableStmt{Line: 3, Name: "users", Columns: []domain.ColumnSpec{
			{Name: "id", RawType: "serial", PrimaryKey: true},
			{Name: "org_id", RawType: "bigint", NotNull: true},
			{Name: "email", RawType: "varchar(100)", NotNull: true, HasDefault: true, RawDefault: "'guest'::varchar"},
			{Name: "active", RawType: "boolean", NotNull: true, HasDefault: true, RawDefault: "false"},
			{Name: "retries", RawType: "integer", NotNull: true, HasDefault: true, RawDefault: "0"},
			{Name: "created_at", RawType: "timestamptz", NotNull: true, HasDefault: true, RawDefault: "now()"},
		}, Constraints: []domain.TableConstraintSpec{
			{Kind: domain.ConstraintUnique, Name: "users_email_unique", Columns: []string{"email"}},
			{Kind: domain.ConstraintForeignKey, Name: "users_org_fk", Columns: []string{"org_id"}, RefTable: "orgs", RefColumns: []string{"id"}, OnDelete: "cascade"},
		}},
		domain.CreateIndexStmt{Line: 4, Name: "idx_users_org", Table: "users", Keys: []domain.IndexKey{{Column: "org_id"}}, WherePredicate: "active = true"},
		domain.CreateIndexStmt{Line: 5, Name: "idx_users_lower_email", Table: "users", Keys: []domain.IndexKey{{Expression: "lower(email)"}}},
	})
	if err != nil {
		t.Fatalf("dựng lược đồ mẫu từ DDL thất bại: %v", err)
	}
	return s
}

func TestDrizzleSnapshotMapper_V0MatchesDDLProjection(t *testing.T) {
	t.Run("v0 (version 7): ProjectAndDiff(fromDDL, fromSnapshotV0) khớp 100% với 0 drift", func(t *testing.T) {
		fromDDL := buildReferenceDDLSchema(t)
		rawV0 := []byte(`{
			"version": "7", "dialect": "postgresql",
			"enums": {"public.order_status": {"name": "order_status", "schema": "public", "values": ["draft", "paid"]}},
			"tables": {
				"public.orgs": {
					"name": "orgs", "schema": "",
					"columns": {"id": {"name": "id", "type": "bigint", "primaryKey": true, "notNull": true}}
				},
				"public.users": {
					"name": "users", "schema": "public",
					"columns": {
						"id": {"name": "id", "type": "serial", "primaryKey": true, "notNull": true},
						"org_id": {"name": "org_id", "type": "bigint", "primaryKey": false, "notNull": true},
						"email": {"name": "email", "type": "varchar(100)", "primaryKey": false, "notNull": true, "default": "'guest'::varchar"},
						"active": {"name": "active", "type": "boolean", "primaryKey": false, "notNull": true, "default": false},
						"retries": {"name": "retries", "type": "integer", "primaryKey": false, "notNull": true, "default": 0},
						"created_at": {"name": "created_at", "type": "timestamp with time zone", "primaryKey": false, "notNull": true, "default": "now()"}
					},
					"uniqueConstraints": {"users_email_unique": {"name": "users_email_unique", "nullsNotDistinct": false, "columns": ["email"]}},
					"foreignKeys": {"users_org_fk": {"name": "users_org_fk", "tableFrom": "users", "tableTo": "orgs", "schemaTo": "public", "columnsFrom": ["org_id"], "columnsTo": ["id"], "onDelete": "cascade", "onUpdate": "no action"}},
					"indexes": {
						"idx_users_org": {"name": "idx_users_org", "isUnique": false, "method": "btree", "where": "active = true", "columns": [{"expression": "org_id", "isExpression": false, "asc": true, "nulls": "last", "opclass": ""}]},
						"idx_users_lower_email": {"name": "idx_users_lower_email", "isUnique": false, "method": "btree", "columns": [{"expression": "lower(email)", "isExpression": true, "asc": true, "nulls": "last"}]}
					}
				}
			}
		}`)
		fromSnap, err := MapDrizzleSnapshotToSchema(rawV0, "drizzle/meta/0000_snapshot.json")
		if err != nil {
			t.Fatalf("MapDrizzleSnapshotToSchema v0 thất bại: %v", err)
		}
		if diff := domain.ProjectAndDiff(fromDDL, fromSnap); !diff.Match || len(diff.Items) != 0 {
			t.Fatalf("v0 phải khớp 100%% với DDL, phát hiện lệch: %+v", diff.Items)
		}
	})
}

func TestDrizzleSnapshotMapper_V1MatchesDDLProjection(t *testing.T) {
	t.Run("v1 (version 8): cả MapDrizzleSnapshotToSchema và MapDrizzleV1EntitiesToSchema khớp 100% với DDL", func(t *testing.T) {
		fromDDL := buildReferenceDDLSchema(t)
		entities := []json.RawMessage{
			json.RawMessage(`{"entityType":"enums","schema":"public","name":"order_status","values":["draft","paid"]}`),
			json.RawMessage(`{"entityType":"tables","schema":"public","name":"orgs"}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"orgs","name":"id","type":"bigint","primaryKey":true,"notNull":true}`),
			json.RawMessage(`{"entityType":"tables","schema":"public","name":"users"}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"id","type":"serial","notNull":true}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"org_id","type":"bigint","notNull":true}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"email","type":"varchar(100)","notNull":true,"default":"'guest'::varchar"}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"active","type":"boolean","notNull":true,"default":false}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"retries","type":"integer","notNull":true,"default":0}`),
			json.RawMessage(`{"entityType":"columns","schema":"public","table":"users","name":"created_at","type":"timestamptz","notNull":true,"default":"now()"}`),
			json.RawMessage(`{"entityType":"pks","schema":"public","table":"users","name":"users_pk","columns":["id"]}`),
			json.RawMessage(`{"entityType":"uniques","schema":"public","table":"users","name":"users_email_uq","columns":["email"],"nullsNotDistinct":false}`),
			json.RawMessage(`{"entityType":"fks","schema":"public","table":"users","name":"users_org_fk","columns":["org_id"],"schemaTo":"public","tableTo":"orgs","columnsTo":["id"],"onDelete":"cascade"}`),
			json.RawMessage(`{"entityType":"indexes","schema":"public","table":"users","name":"idx_users_org","isUnique":false,"method":"btree","where":"active = true","columns":[{"value":"org_id","isExpression":false,"asc":true,"nullsFirst":false}]}`),
			json.RawMessage(`{"entityType":"indexes","schema":"public","table":"users","name":"idx_users_lower_email","isUnique":false,"method":"btree","columns":[{"value":"lower(email)","isExpression":true,"asc":true,"nullsFirst":false}]}`),
		}
		fromEntities, err := MapDrizzleV1EntitiesToSchema(entities, "drizzle/20260401/snapshot.json")
		if err != nil {
			t.Fatalf("MapDrizzleV1EntitiesToSchema thất bại: %v", err)
		}
		if diff := domain.ProjectAndDiff(fromDDL, fromEntities); !diff.Match || len(diff.Items) != 0 {
			t.Fatalf("v1 entities phải khớp 100%% với DDL, phát hiện lệch: %+v", diff.Items)
		}
		wrapped, _ := json.Marshal(map[string]any{"id": "v1-1", "prevIds": []string{}, "version": "8", "dialect": "postgresql", "ddl": entities})
		fromFull, err := MapDrizzleSnapshotToSchema(wrapped, "drizzle/20260401/snapshot.json")
		if err != nil {
			t.Fatalf("MapDrizzleSnapshotToSchema v1 thất bại: %v", err)
		}
		if diff := domain.ProjectAndDiff(fromDDL, fromFull); !diff.Match || len(diff.Items) != 0 {
			t.Fatalf("v1 snapshot đầy đủ phải khớp 100%% với DDL: %+v", diff.Items)
		}
	})
}

func TestDrizzleSnapshotMapper_V5CompatAndFailClosedBR012(t *testing.T) {
	t.Run("tương thích ngược Drizzle v5: enums object giữ thứ tự, indexes.columns []string, compositePK và typeSchema", func(t *testing.T) {
		rawV5 := []byte(`{
			"version": "5", "dialect": "postgresql",
			"enums": {"billing.plan": {"name": "plan", "schema": "billing", "values": {"z": "starter", "a": "growth", "m": "enterprise"}}},
			"tables": {
				"billing.subs": {
					"name": "subs", "schema": "billing",
					"columns": {
						"tenant_id": {"name": "tenant_id", "type": "bigint", "notNull": true},
						"sub_id": {"name": "sub_id", "type": "bigint", "notNull": true},
						"plan": {"name": "plan", "type": "plan", "typeSchema": "billing", "notNull": true}
					},
					"compositePrimaryKeys": {"subs_pk": {"name": "subs_pk", "columns": ["tenant_id", "sub_id"]}},
					"indexes": {"idx_subs_plan": {"name": "idx_subs_plan", "isUnique": false, "columns": ["plan"]}}
				}
			}
		}`)
		got, err := MapDrizzleSnapshotToSchema(rawV5, "drizzle/meta/0000_snapshot.json")
		if err != nil {
			t.Fatalf("nạp v5 thất bại: %v", err)
		}
		if !slices.Equal(got.Enums["billing.plan"].Values, []string{"starter", "growth", "enterprise"}) {
			t.Fatalf("thứ tự enum values v5 phải giữ nguyên thứ tự khai báo JSON: %v", got.Enums["billing.plan"].Values)
		}
		tbl := got.Tables["billing.subs"]
		if tbl == nil || tbl.Columns["plan"].CanonicalType != "billing.plan" || !slices.Equal(tbl.PrimaryKey.Columns, []string{"tenant_id", "sub_id"}) {
			t.Fatalf("bảng v5 ánh xạ sai: %+v", tbl)
		}
		if idx := tbl.Indexes["idx_subs_plan"]; idx == nil || len(idx.Keys) != 1 || idx.Keys[0].Column != "plan" {
			t.Fatalf("index v5 dạng []string ánh xạ sai: %+v", idx)
		}
	})

	t.Run("BR-012 & BR-020: chặn version 99, dialect mysql và JSON hỏng chứa bẫy PII với 0 byte rò rỉ", func(t *testing.T) {
		pii := "SECRET_PII_079099123456"
		assertErrKind := func(err error, want SnapshotMapperErrorKind) {
			t.Helper()
			var se *SnapshotMapperError
			if !errors.As(err, &se) || se.Kind != want {
				t.Fatalf("kỳ vọng SnapshotMapperError[%s], nhận %v", want, err)
			}
			if strings.Contains(err.Error(), pii) {
				t.Fatalf("rò rỉ PII trong thông điệp lỗi: %s", err.Error())
			}
		}
		_, errVer := MapDrizzleSnapshotToSchema([]byte(`{"version":"99","dialect":"postgresql","note":"`+pii+`"}`), "snap.json")
		assertErrKind(errVer, ErrUnsupportedSnapshotVersion)
		_, errDial := MapDrizzleSnapshotToSchema([]byte(`{"version":"7","dialect":"mysql","note":"`+pii+`"}`), "snap.json")
		assertErrKind(errDial, ErrUnsupportedSnapshotDialect)
		_, errJSON := MapDrizzleSnapshotToSchema([]byte(`{"version":"7", "`+pii), "snap.json")
		assertErrKind(errJSON, ErrSnapshotInvalidJSON)
	})
}
