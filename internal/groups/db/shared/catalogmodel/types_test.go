package catalogmodel

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRelationKindAndTableRef(t *testing.T) {
	t.Run("kiểm tra tập RelationKind hợp lệ và từ chối giá trị lạ", func(t *testing.T) {
		validKinds := []RelationKind{
			RelationRegular,
			RelationPartitionedParent,
			RelationPartitionChild,
			RelationInherited,
		}
		for _, k := range validKinds {
			if !k.Valid() {
				t.Fatalf("RelationKind %q phải hợp lệ", k)
			}
		}
		if RelationKind("materialized_view").Valid() {
			t.Fatalf("RelationKind lạ phải trả false")
		}
	})

	t.Run("TableRef.CanonicalKey chuẩn hóa schema.name và trường hợp không có schema", func(t *testing.T) {
		if got := (TableRef{Schema: " public ", Name: " orders "}).CanonicalKey(); got != "public.orders" {
			t.Fatalf("CanonicalKey sai: got=%q want=public.orders", got)
		}
		if got := (TableRef{Name: "users"}).CanonicalKey(); got != "users" {
			t.Fatalf("CanonicalKey không schema sai: got=%q want=users", got)
		}
	})
}

func sampleCatalogSnapshot(parentOID uint32) CatalogSnapshot {
	return CatalogSnapshot{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2026-04-12T10:00:00Z",
		MaxAgeSeconds: 86400,
		Environment:   "production",
		DatabaseHash:  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Relations: []CatalogRelation{
			{
				OID:        parentOID,
				Schema:     "public",
				Name:       "orders",
				Kind:       RelationPartitionedParent,
				Reltuples:  -1,
				Relpages:   0,
				TotalBytes: 0,
			},
			{
				OID:           16385,
				Schema:        "public",
				Name:          "orders_2026_04",
				Kind:          RelationPartitionChild,
				ParentOID:     &parentOID,
				Reltuples:     250000,
				Relpages:      12000,
				TotalBytes:    98304000,
				LastAnalyzeAt: "2026-04-12T09:00:00Z",
			},
		},
		Signature: Ed25519Signature{
			KeyID:     "prod-snapshot-2026",
			Algorithm: "ed25519",
			Value:     "c2lnbmF0dXJlLXRlc3Q=",
		},
	}
}

func TestCatalogSnapshotJSONAndHelpers(t *testing.T) {
	t.Run("tuần tự hóa JSON khớp khóa hợp đồng CatalogSnapshot và tra cứu OID, unknown reltuples", func(t *testing.T) {
		parentOID := uint32(16384)
		raw, err := json.Marshal(sampleCatalogSnapshot(parentOID))
		if err != nil {
			t.Fatalf("marshal CatalogSnapshot thất bại: %v", err)
		}
		text := string(raw)
		for _, wantKey := range []string{`"schemaVersion":"0.1.0"`, `"parentOid":16384`, `"reltuples":-1`, `"totalBytes":98304000`, `"databaseHash":"sha256:`} {
			if !strings.Contains(text, wantKey) {
				t.Fatalf("thiếu khóa JSON %s trong %s", wantKey, text)
			}
		}

		var decoded CatalogSnapshot
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("unmarshal CatalogSnapshot thất bại: %v", err)
		}
		rel, ok := decoded.FindByOID(parentOID)
		if !ok || !rel.IsUnknownRowCount() || rel.TableRef().CanonicalKey() != "public.orders" {
			t.Fatalf("FindByOID/IsUnknownRowCount sai cho parent relation: ok=%v rel=%+v", ok, rel)
		}
		child, ok := decoded.FindByOID(16385)
		if !ok || child.IsUnknownRowCount() || child.ParentOID == nil || *child.ParentOID != parentOID {
			t.Fatalf("FindByOID sai cho child relation: ok=%v rel=%+v", ok, child)
		}
		if _, exists := decoded.FindByOID(99999); exists {
			t.Fatalf("OID không tồn tại phải trả false")
		}
	})
}
