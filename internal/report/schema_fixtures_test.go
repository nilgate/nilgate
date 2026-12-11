package report_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/report"
)

type schemaTestPlugin struct {
	name   string
	result engine.GroupResult
}

func (p schemaTestPlugin) Name() string { return p.name }
func (p schemaTestPlugin) Run(_ context.Context, _ engine.RunRequest) engine.GroupResult {
	return p.result
}

func loadContractSchema(t *testing.T, name string) *schemaDoc {
	t.Helper()
	path := filepath.Join("..", "..", "contracts", "schemas", name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("không đọc được tệp schema %s: %v", path, err)
	}
	doc, err := parseSchemaDoc(raw)
	if err != nil {
		t.Fatalf("schema %s không phải JSON hợp lệ: %v", name, err)
	}
	return doc
}

func generateRealEvidenceReportJSON(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	sqlBody := "-- nilgate-ignore: NG-DB-DRZ-003 reason=\"chờ duyệt\"\nALTER TABLE users ADD COLUMN phone text;\n"
	if err := os.WriteFile(filepath.Join(dir, "0041_users.sql"), []byte(sqlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	eng := engine.New()
	eng.Register(schemaTestPlugin{
		name: "db",
		result: engine.GroupResult{
			Group: "db",
			Findings: []report.Finding{{
				RuleID:       "NG-DB-DRZ-003",
				Severity:     report.SeverityError,
				Location:     report.Location{File: "0041_users.sql", StartLine: 2, EndLine: 2, Column: 1},
				TargetObject: &report.TargetObject{Schema: "public", Table: "users", Operation: "ALTER_TABLE"},
				Message:      "Column public.users.phone mismatch",
				SafeFixHint:  "Regenerate Drizzle snapshot",
				DocsURL:      "https://nilgate.ap.vn/docs/rules/ng-db-drz-003",
			}},
			CoverageGaps: []report.CoverageGap{{
				Category:  "outOfModel",
				RuleID:    "NG-DB-DRZ-003",
				Location:  report.Location{File: "0041_users.sql", StartLine: 2},
				Construct: "CREATE_TRIGGER",
				Detail:    "Custom trigger excluded from projection M",
			}},
		},
	})

	rep, err := eng.Execute(context.Background(), engine.Options{
		WorkDir:          dir,
		DisableDiff:      true,
		EvalTimeOverride: "2026-12-10T14:00:00Z",
		Groups:           []string{"db"},
	})
	if err != nil {
		t.Fatalf("Engine.Execute thất bại: %v", err)
	}
	rep.NewSuppressions = append(rep.NewSuppressions, report.NewSuppression{
		RuleID:     "NG-DB-DRZ-003",
		Location:   report.Location{File: "0041_users.sql", StartLine: 1},
		Reason:     "legacy backfill",
		State:      "pending",
		ApprovedBy: "",
	})
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("json.Marshal EvidenceReport thất bại: %v", err)
	}
	return raw
}

func marshalFullGatePolicyJSON(t *testing.T) []byte {
	t.Helper()
	cfg, err := config.Parse([]byte(`version: "0"
lang: en
defaultMode: advisory
diffScope:
  enabled: true
  baseRef: origin/main
approvers:
  - koolmaster
  - db-lead
rules:
  NG-DB-DRZ-003:
    mode: blocking
groups:
  db:
    ormProfile: drizzle-dag-v1
    migrationsDir: drizzle
    outOfBandDir: drizzle/out-of-band
    runnerWrapsInTx: true
    squawk:
      enabled: true
    rls:
      mode: auto
      exposedSchemas: ["public"]
      publicReadTables: ["public.countries"]
    snapshot:
      required: false
      publicKey: "ed25519:dGVzdA=="
      expectedEnvironment: production
      expectedDatabaseHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      maxAgeCeilingSeconds: 604800
      maxClockSkewSeconds: 300
      statsMaxAgeSeconds: 604800
      smallTableMaxRows: 10000
      smallTableMaxBytes: 10485760
      largeTableMinRows: 1000000
      largeTableMinBytes: 1073741824
      escalateLargeToBlocking: false
`))
	if err != nil {
		t.Fatalf("config.Parse cấu hình đầy đủ thất bại: %v", err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal GatePolicy thất bại: %v", err)
	}
	return raw
}

const validCatalogSnapshotJSON = `{
  "schemaVersion": "0.1.0",
  "generatedAt": "2026-12-10T14:00:00Z",
  "maxAgeSeconds": 86400,
  "environment": "production",
  "databaseHash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "relations": [
    {
      "oid": 16384,
      "schema": "public",
      "name": "audit_logs",
      "kind": "partitioned_parent",
      "reltuples": 0,
      "relpages": 0,
      "totalBytes": 0
    },
    {
      "oid": 16385,
      "schema": "public",
      "name": "audit_logs_2026",
      "kind": "partition_child",
      "parentOid": 16384,
      "reltuples": 5000000,
      "relpages": 12000,
      "totalBytes": 98304000,
      "lastAnalyzeAt": "2026-12-10T13:00:00Z"
    }
  ],
  "signature": {
    "keyId": "prod-key-2026",
    "algorithm": "ed25519",
    "value": "base64sig=="
  }
}`

const validSubsetPolicyJSON = `{
  "schemaVersion": "0.1.0",
  "policyName": "dev-seed",
  "status": "confirmed",
  "keyId": "subset-key-1",
  "emailDomain": "example.invalid",
  "budget": {
    "maxRows": 100000,
    "maxBytes": 104857600,
    "timeoutSeconds": 120
  },
  "seeds": [
    { "table": "public.users", "whereClause": "active = true", "limit": 500 }
  ],
  "tables": {
    "public.users": {
      "columns": {
        "id": { "classification": "keep" },
        "email": { "classification": "pseudonymize", "transformer": "email_det" },
        "secret_note": { "classification": "redact_const", "constValue": "REDACTED" }
      }
    }
  }
}`

const validBackupManifestJSON = `{
  "schemaVersion": "0.1.0",
  "archiveSha256": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "format": "pg_dump_custom",
  "pgMajor": 16,
  "createdAt": "2026-12-10T14:00:00Z",
  "allowedExtensions": ["pgcrypto", "uuid-ossp"],
  "expectedTableCount": 2,
  "tables": [
    { "schema": "public", "name": "users", "expectedRows": 1200 },
    { "schema": "public", "name": "orders", "expectedRows": 5400 }
  ],
  "signature": {
    "keyId": "backup-key-1",
    "algorithm": "ed25519",
    "value": "base64sig=="
  }
}`
