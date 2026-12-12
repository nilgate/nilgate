package config

import (
	"fmt"
	"strings"
)

// GroupsConfig gom cấu hình chính sách có kiểu chặt theo từng nhóm kiểm chứng.
type GroupsConfig struct {
	DB DBPolicy `yaml:"db,omitempty" json:"db"`
}

// DBPolicy cấu hình miền kiểm chứng PostgreSQL & Drizzle (groups.db).
type DBPolicy struct {
	ORMProfile      string         `yaml:"ormProfile,omitempty" json:"ormProfile"`
	MigrationsDir   string         `yaml:"migrationsDir,omitempty" json:"migrationsDir"`
	OutOfBandDir    string         `yaml:"outOfBandDir,omitempty" json:"outOfBandDir"`
	RunnerWrapsInTx bool           `yaml:"runnerWrapsInTx" json:"runnerWrapsInTx"`
	Squawk          SquawkPolicy   `yaml:"squawk,omitempty" json:"squawk"`
	RLS             RLSPolicy      `yaml:"rls,omitempty" json:"rls"`
	Snapshot        SnapshotPolicy `yaml:"snapshot,omitempty" json:"snapshot"`
}

// SquawkPolicy cấu hình bật/tắt bộ kiểm tra khóa bảng phụ trợ Squawk.
type SquawkPolicy struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
}

// RLSPolicy cấu hình hồ sơ kiểm tra phân quyền cấp dòng (RLS).
type RLSPolicy struct {
	Mode             string   `yaml:"mode,omitempty" json:"mode"`
	ExposedSchemas   []string `yaml:"exposedSchemas,omitempty" json:"exposedSchemas"`
	PublicReadTables []string `yaml:"publicReadTables,omitempty" json:"publicReadTables"`
}

// SnapshotPolicy cấu hình xác thực và ngưỡng định cỡ cho CatalogSnapshot.
type SnapshotPolicy struct {
	Required                bool   `yaml:"required" json:"required"`
	PublicKey               string `yaml:"publicKey,omitempty" json:"publicKey,omitempty"`
	ExpectedEnvironment     string `yaml:"expectedEnvironment,omitempty" json:"expectedEnvironment,omitempty"`
	ExpectedDatabaseHash    string `yaml:"expectedDatabaseHash,omitempty" json:"expectedDatabaseHash,omitempty"`
	MaxAgeCeilingSeconds    int64  `yaml:"maxAgeCeilingSeconds" json:"maxAgeCeilingSeconds"`
	MaxClockSkewSeconds     int64  `yaml:"maxClockSkewSeconds" json:"maxClockSkewSeconds"`
	StatsMaxAgeSeconds      int64  `yaml:"statsMaxAgeSeconds" json:"statsMaxAgeSeconds"`
	SmallTableMaxRows       int64  `yaml:"smallTableMaxRows" json:"smallTableMaxRows"`
	SmallTableMaxBytes      int64  `yaml:"smallTableMaxBytes" json:"smallTableMaxBytes"`
	LargeTableMinRows       int64  `yaml:"largeTableMinRows" json:"largeTableMinRows"`
	LargeTableMinBytes      int64  `yaml:"largeTableMinBytes" json:"largeTableMinBytes"`
	EscalateLargeToBlocking bool   `yaml:"escalateLargeToBlocking" json:"escalateLargeToBlocking"`
}

// DefaultDBPolicy trả về cấu hình mặc định chuẩn theo đặc tả SDD §2.2 cho nhóm db.
func DefaultDBPolicy() DBPolicy {
	return DBPolicy{
		ORMProfile:      "auto",
		MigrationsDir:   "drizzle",
		OutOfBandDir:    "drizzle/out-of-band",
		RunnerWrapsInTx: true,
		Squawk:          SquawkPolicy{Enabled: true},
		RLS: RLSPolicy{
			Mode:             "auto",
			ExposedSchemas:   []string{"public"},
			PublicReadTables: []string{},
		},
		Snapshot: SnapshotPolicy{
			Required:                false,
			MaxAgeCeilingSeconds:    604800,
			MaxClockSkewSeconds:     300,
			StatsMaxAgeSeconds:      604800,
			SmallTableMaxRows:       10000,
			SmallTableMaxBytes:      10485760,
			LargeTableMinRows:       1000000,
			LargeTableMinBytes:      1073741824,
			EscalateLargeToBlocking: false,
		},
	}
}

// Validate kiểm tra hợp lệ toàn bộ các nhóm cấu hình.
func (g *GroupsConfig) Validate() error {
	return g.DB.Validate()
}

// Validate kiểm tra chuẩn hóa và miền giá trị của groups.db.
func (d *DBPolicy) Validate() error {
	if d.ORMProfile == "" {
		d.ORMProfile = "auto"
	}
	if !isSupportedORMProfile(d.ORMProfile) {
		return fmt.Errorf("%s: unsupported groups.db.ormProfile %q", ErrConfigSchemaInvalid, d.ORMProfile)
	}
	if d.MigrationsDir == "" {
		d.MigrationsDir = "drizzle"
	}
	cleanMig, err := sanitizeRepoRelativePath(d.MigrationsDir)
	if err != nil {
		return fmt.Errorf("%s: invalid groups.db.migrationsDir", ErrConfigSchemaInvalid)
	}
	d.MigrationsDir = cleanMig

	if d.OutOfBandDir == "" {
		d.OutOfBandDir = "drizzle/out-of-band"
	}
	cleanOOB, err := sanitizeRepoRelativePath(d.OutOfBandDir)
	if err != nil {
		return fmt.Errorf("%s: invalid groups.db.outOfBandDir", ErrConfigSchemaInvalid)
	}
	d.OutOfBandDir = cleanOOB

	if err := d.RLS.Validate(); err != nil {
		return err
	}
	return d.Snapshot.Validate()
}

// Validate kiểm tra chế độ và danh sách lược đồ/bảng của groups.db.rls.
func (r *RLSPolicy) Validate() error {
	if r.Mode == "" {
		r.Mode = "auto"
	}
	if r.Mode != "auto" && r.Mode != "on" && r.Mode != "off" {
		return fmt.Errorf("%s: unsupported groups.db.rls.mode %q", ErrConfigSchemaInvalid, r.Mode)
	}
	if r.ExposedSchemas == nil {
		r.ExposedSchemas = []string{"public"}
	}
	if r.PublicReadTables == nil {
		r.PublicReadTables = []string{}
	}
	if err := validateNonEmptyItems("groups.db.rls.exposedSchemas", r.ExposedSchemas); err != nil {
		return err
	}
	return validateNonEmptyItems("groups.db.rls.publicReadTables", r.PublicReadTables)
}

// Validate kiểm tra không âm và thứ tự ngưỡng của groups.db.snapshot.
func (s *SnapshotPolicy) Validate() error {
	checks := []struct {
		name string
		val  int64
	}{
		{"maxAgeCeilingSeconds", s.MaxAgeCeilingSeconds},
		{"maxClockSkewSeconds", s.MaxClockSkewSeconds},
		{"statsMaxAgeSeconds", s.StatsMaxAgeSeconds},
		{"smallTableMaxRows", s.SmallTableMaxRows},
		{"smallTableMaxBytes", s.SmallTableMaxBytes},
		{"largeTableMinRows", s.LargeTableMinRows},
		{"largeTableMinBytes", s.LargeTableMinBytes},
	}
	for _, c := range checks {
		if c.val < 0 {
			return fmt.Errorf("%s: groups.db.snapshot.%s cannot be negative", ErrConfigSchemaInvalid, c.name)
		}
	}
	if s.SmallTableMaxRows > s.LargeTableMinRows {
		return fmt.Errorf("%s: groups.db.snapshot.smallTableMaxRows cannot exceed largeTableMinRows", ErrConfigSchemaInvalid)
	}
	if s.SmallTableMaxBytes > s.LargeTableMinBytes {
		return fmt.Errorf("%s: groups.db.snapshot.smallTableMaxBytes cannot exceed largeTableMinBytes", ErrConfigSchemaInvalid)
	}
	return nil
}

func isSupportedORMProfile(profile string) bool {
	switch profile {
	case "auto", "drizzle-journal-v0", "drizzle-dag-v1", "raw-sql", "prisma", "flyway":
		return true
	default:
		return false
	}
}

func validateNonEmptyItems(field string, items []string) error {
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("%s: %s cannot contain empty entries", ErrConfigSchemaInvalid, field)
		}
	}
	return nil
}
