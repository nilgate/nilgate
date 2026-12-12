package config

import (
	"strings"
	"testing"
)

const fullValidPolicyYAML = `version: "0"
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
    ormProfile: auto
    migrationsDir: drizzle
    outOfBandDir: drizzle/out-of-band
    runnerWrapsInTx: true
    squawk:
      enabled: true
    rls:
      mode: auto
      exposedSchemas:
        - public
      publicReadTables:
        - public.countries
    snapshot:
      required: false
      publicKey: ed25519:abc123
      expectedEnvironment: production
      expectedDatabaseHash: sha256:deadbeef
      maxAgeCeilingSeconds: 604800
      maxClockSkewSeconds: 300
      statsMaxAgeSeconds: 604800
      smallTableMaxRows: 10000
      smallTableMaxBytes: 10485760
      largeTableMinRows: 1000000
      largeTableMinBytes: 1073741824
      escalateLargeToBlocking: false
`

func TestPolicyDigestExcludesLangAndNormalizesDefaults(t *testing.T) {
	t.Run("đổi lang giữa en và vi giữ nguyên 100% PolicyDigest", func(t *testing.T) {
		enCfg, err := Parse([]byte(fullValidPolicyYAML))
		if err != nil {
			t.Fatalf("Parse bản en thất bại: %v", err)
		}
		viCfg, err := Parse([]byte(strings.Replace(fullValidPolicyYAML, "lang: en", "lang: vi", 1)))
		if err != nil {
			t.Fatalf("Parse bản vi thất bại: %v", err)
		}
		if enCfg.PolicyDigest() != viCfg.PolicyDigest() {
			t.Fatalf("đổi lang làm đổi PolicyDigest: en=%s vi=%s", enCfg.PolicyDigest(), viCfg.PolicyDigest())
		}
	})

	t.Run("đảo thứ tự approvers và trùng lặp hoặc cấu hình mặc định tối giản cho cùng PolicyDigest", func(t *testing.T) {
		base, err := Parse([]byte(fullValidPolicyYAML))
		if err != nil {
			t.Fatalf("Parse base thất bại: %v", err)
		}
		reordered := strings.Replace(fullValidPolicyYAML, "  - koolmaster\n  - db-lead", "  - db-lead\n  - koolmaster\n  - db-lead", 1)
		alt, err := Parse([]byte(reordered))
		if err != nil {
			t.Fatalf("Parse bản đảo thứ tự thất bại: %v", err)
		}
		if base.PolicyDigest() != alt.PolicyDigest() {
			t.Fatalf("đảo thứ tự approvers làm đổi PolicyDigest: %s != %s", base.PolicyDigest(), alt.PolicyDigest())
		}
		minCfg, err := Parse([]byte("version: \"0\"\n"))
		if err != nil {
			t.Fatalf("Parse tối giản thất bại: %v", err)
		}
		if minCfg.PolicyDigest() != Default().PolicyDigest() {
			t.Fatalf("cấu hình tối giản phải khớp PolicyDigest của Default(): %s != %s", minCfg.PolicyDigest(), Default().PolicyDigest())
		}
	})
}

func TestPolicyDigestChangesOnEveryPolicyField(t *testing.T) {
	baseCfg, err := Parse([]byte(fullValidPolicyYAML))
	if err != nil {
		t.Fatalf("Parse base thất bại: %v", err)
	}
	baseDigest := baseCfg.PolicyDigest()

	mutations := []struct {
		name string
		old  string
		next string
	}{
		{"defaultMode", "defaultMode: advisory", "defaultMode: blocking"},
		{"diffScope.enabled", "  enabled: true\n  baseRef: origin/main", "  enabled: false\n  baseRef: origin/main"},
		{"diffScope.baseRef", "baseRef: origin/main", "baseRef: origin/release"},
		{"approvers", "  - db-lead", "  - sec-lead"},
		{"rules", "mode: blocking", "mode: advisory"},
		{"groups.db.ormProfile", "ormProfile: auto", "ormProfile: drizzle-dag-v1"},
		{"groups.db.migrationsDir", "migrationsDir: drizzle", "migrationsDir: db/migrations"},
		{"groups.db.outOfBandDir", "outOfBandDir: drizzle/out-of-band", "outOfBandDir: db/oob"},
		{"groups.db.runnerWrapsInTx", "runnerWrapsInTx: true", "runnerWrapsInTx: false"},
		{"groups.db.squawk.enabled", "    squawk:\n      enabled: true", "    squawk:\n      enabled: false"},
		{"groups.db.rls.mode", "      mode: auto", "      mode: on"},
		{"groups.db.rls.exposedSchemas", "        - public\n      publicReadTables", "        - app\n      publicReadTables"},
		{"groups.db.rls.publicReadTables", "        - public.countries", "        - public.regions"},
		{"groups.db.snapshot.required", "required: false", "required: true"},
		{"groups.db.snapshot.publicKey", "publicKey: ed25519:abc123", "publicKey: ed25519:xyz999"},
		{"groups.db.snapshot.expectedEnvironment", "expectedEnvironment: production", "expectedEnvironment: staging"},
		{"groups.db.snapshot.expectedDatabaseHash", "expectedDatabaseHash: sha256:deadbeef", "expectedDatabaseHash: sha256:cafebabe"},
		{"groups.db.snapshot.maxAgeCeilingSeconds", "maxAgeCeilingSeconds: 604800", "maxAgeCeilingSeconds: 86400"},
		{"groups.db.snapshot.maxClockSkewSeconds", "maxClockSkewSeconds: 300", "maxClockSkewSeconds: 60"},
		{"groups.db.snapshot.statsMaxAgeSeconds", "statsMaxAgeSeconds: 604800", "statsMaxAgeSeconds: 172800"},
		{"groups.db.snapshot.smallTableMaxRows", "smallTableMaxRows: 10000", "smallTableMaxRows: 5000"},
		{"groups.db.snapshot.smallTableMaxBytes", "smallTableMaxBytes: 10485760", "smallTableMaxBytes: 5242880"},
		{"groups.db.snapshot.largeTableMinRows", "largeTableMinRows: 1000000", "largeTableMinRows: 2000000"},
		{"groups.db.snapshot.largeTableMinBytes", "largeTableMinBytes: 1073741824", "largeTableMinBytes: 2147483648"},
		{"groups.db.snapshot.escalateLargeToBlocking", "escalateLargeToBlocking: false", "escalateLargeToBlocking: true"},
	}

	for _, tc := range mutations {
		t.Run("đổi "+tc.name+" phải làm đổi PolicyDigest", func(t *testing.T) {
			mutated := strings.Replace(fullValidPolicyYAML, tc.old, tc.next, 1)
			if mutated == fullValidPolicyYAML {
				t.Fatalf("mẫu thay thế %q không khớp trong YAML gốc", tc.old)
			}
			cfg, err := Parse([]byte(mutated))
			if err != nil {
				t.Fatalf("Parse biến thể %s thất bại: %v", tc.name, err)
			}
			if cfg.PolicyDigest() == baseDigest {
				t.Fatalf("đổi %s nhưng PolicyDigest không đổi (%s)", tc.name, baseDigest)
			}
		})
	}
}

func TestGroupsDBAndApproversSchemaValidation(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"key lạ ở cấp groups", "version: \"0\"\ngroups:\n  unknownGroup:\n    enabled: true\n"},
		{"key lạ bên trong groups.db", "version: \"0\"\ngroups:\n  db:\n    typoField: 123\n"},
		{"key lạ bên trong groups.db.snapshot", "version: \"0\"\ngroups:\n  db:\n    snapshot:\n      unknownThreshold: 1\n"},
		{"ormProfile không hợp lệ", "version: \"0\"\ngroups:\n  db:\n    ormProfile: sequelize\n"},
		{"rls.mode không hợp lệ", "version: \"0\"\ngroups:\n  db:\n    rls:\n      mode: strict\n"},
		{"approvers chứa phần tử rỗng", "version: \"0\"\napprovers:\n  - \"  \"\n"},
		{"exposedSchemas chứa phần tử rỗng", "version: \"0\"\ngroups:\n  db:\n    rls:\n      exposedSchemas:\n        - \"\"\n"},
		{"publicReadTables chứa phần tử rỗng", "version: \"0\"\ngroups:\n  db:\n    rls:\n      publicReadTables:\n        - \" \"\n"},
		{"migrationsDir thoát khỏi gốc kho", "version: \"0\"\ngroups:\n  db:\n    migrationsDir: ../outside\n"},
		{"outOfBandDir là đường dẫn tuyệt đối", "version: \"0\"\ngroups:\n  db:\n    outOfBandDir: /etc/oob\n"},
		{"ngưỡng snapshot âm", "version: \"0\"\ngroups:\n  db:\n    snapshot:\n      maxClockSkewSeconds: -1\n"},
		{"smallTableMaxRows lớn hơn largeTableMinRows", "version: \"0\"\ngroups:\n  db:\n    snapshot:\n      smallTableMaxRows: 2000000\n      largeTableMinRows: 1000000\n"},
		{"smallTableMaxBytes lớn hơn largeTableMinBytes", "version: \"0\"\ngroups:\n  db:\n    snapshot:\n      smallTableMaxBytes: 2048\n      largeTableMinBytes: 1024\n"},
	}

	for _, tc := range cases {
		t.Run("từ chối "+tc.name+" với ERR_CONFIG_SCHEMA_INVALID", func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), ErrConfigSchemaInvalid) {
				t.Fatalf("kỳ vọng lỗi %s cho %s, nhận: %v", ErrConfigSchemaInvalid, tc.name, err)
			}
		})
	}
}
