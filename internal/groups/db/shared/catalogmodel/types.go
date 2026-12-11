// Package catalogmodel định nghĩa các kiểu dữ liệu thuần dùng chung giữa
// các feature E3 (catalog-sizing), E4 (schema-drift) và E5 (safe-subset)
// trong nhóm kiểm chứng db (dlatch), khớp 1-1 contracts/schemas/catalog-snapshot.schema.json.
package catalogmodel

import "strings"

// SchemaVersion là phiên bản hợp đồng JSON cố định cho CatalogSnapshot v0.1.0.
const SchemaVersion = "0.1.0"

// RelationKind phân loại quan hệ bảng PostgreSQL trong cây phân vùng và kế thừa.
type RelationKind string

const (
	RelationRegular           RelationKind = "regular"
	RelationPartitionedParent RelationKind = "partitioned_parent"
	RelationPartitionChild    RelationKind = "partition_child"
	RelationInherited         RelationKind = "inherited"
)

// Valid kiểm tra RelationKind có nằm trong tập giá trị hợp lệ theo hợp đồng hay không.
func (k RelationKind) Valid() bool {
	switch k {
	case RelationRegular, RelationPartitionedParent, RelationPartitionChild, RelationInherited:
		return true
	default:
		return false
	}
}

// TableRef biểu diễn định danh chuẩn hóa (schema, name) của một bảng PostgreSQL.
type TableRef struct {
	Schema string `json:"schema"`
	Name   string `json:"name"`
}

// CanonicalKey trả về khóa chuẩn "<schema>.<name>" (hoặc "<name>" nếu schema rỗng).
func (r TableRef) CanonicalKey() string {
	schema := strings.TrimSpace(r.Schema)
	name := strings.TrimSpace(r.Name)
	if schema == "" {
		return name
	}
	return schema + "." + name
}

// CatalogRelation lưu siêu dữ liệu cấu trúc và quy mô bảng đọc từ pg_catalog (không chứa dữ liệu hàng).
type CatalogRelation struct {
	OID           uint32       `json:"oid"`
	Schema        string       `json:"schema"`
	Name          string       `json:"name"`
	Kind          RelationKind `json:"kind"`
	ParentOID     *uint32      `json:"parentOid,omitempty"`
	Reltuples     float64      `json:"reltuples"`
	Relpages      int64        `json:"relpages"`
	TotalBytes    int64        `json:"totalBytes"`
	LastAnalyzeAt string       `json:"lastAnalyzeAt,omitempty"`
}

// TableRef trích xuất định danh TableRef chuẩn của quan hệ.
func (r CatalogRelation) TableRef() TableRef {
	return TableRef{Schema: r.Schema, Name: r.Name}
}

// IsUnknownRowCount trả về true khi PostgreSQL chưa có thống kê dòng tin cậy (reltuples < 0 theo BR-034).
func (r CatalogRelation) IsUnknownRowCount() bool {
	return r.Reltuples < 0
}

// Ed25519Signature chứa chữ ký ngoại tuyến Ed25519 xác thực toàn vẹn tạo phẩm.
type Ed25519Signature struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// CatalogSnapshot là ảnh chụp siêu dữ liệu pg_catalog đã ký Ed25519 dùng ở Stage 2–3.
type CatalogSnapshot struct {
	SchemaVersion string            `json:"schemaVersion"`
	GeneratedAt   string            `json:"generatedAt"`
	MaxAgeSeconds int               `json:"maxAgeSeconds"`
	Environment   string            `json:"environment"`
	DatabaseHash  string            `json:"databaseHash"`
	Relations     []CatalogRelation `json:"relations"`
	Signature     Ed25519Signature  `json:"signature"`
}

// FindByOID tra cứu nhanh một quan hệ trong ảnh chụp theo OID PostgreSQL.
func (s CatalogSnapshot) FindByOID(oid uint32) (CatalogRelation, bool) {
	for _, rel := range s.Relations {
		if rel.OID == oid {
			return rel, true
		}
	}
	return CatalogRelation{}, false
}
