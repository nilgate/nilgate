package suppression

import (
	"testing"
	"time"
)

func TestParseAndMatchInlineSuppressions(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	sql := `-- nilgate-ignore: NG-DB-DRZ-002 reason="runs via custom non-tx migrator"
CREATE INDEX CONCURRENTLY idx_a ON t(a);

-- nilgate-ignore: NG-DB-DRZ-003
ALTER TABLE t DROP COLUMN legacy;

-- nilgate-ignore: NG-DB-DRZ-003 reason="temporary override" until=2026-01-01
ALTER TABLE t DROP COLUMN expired_col;

-- nilgate-ignore: NG-DB-DRZ-003 reason="future override" until=2027-06-01
ALTER TABLE t DROP COLUMN valid_until_col;
`
	dirs := Parse(sql, now)
	if len(dirs) != 4 {
		t.Fatalf("expected 4 directives, got %d: %+v", len(dirs), dirs)
	}

	// 1. Valid without until (historical SQL migration rule)
	if d, ok := Match(dirs, "NG-DB-DRZ-002", 2); !ok || d.Reason == "" {
		t.Fatalf("expected valid suppression on line 2, got ok=%v d=%+v", ok, d)
	}

	// 2. Missing reason must be rejected
	if _, ok := Match(dirs, "NG-DB-DRZ-003", 5); ok {
		t.Fatalf("suppression without reason must not match")
	}

	// 3. Expired until must be rejected
	if _, ok := Match(dirs, "NG-DB-DRZ-003", 8); ok {
		t.Fatalf("expired suppression must not match")
	}

	// 4. Valid future until matches
	if _, ok := Match(dirs, "NG-DB-DRZ-003", 11); !ok {
		t.Fatalf("valid future suppression on line 11 should match")
	}
}

func TestTC005SQLTokenBoundaryWildcardAndClosedGrammar(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("bỏ qua hoàn toàn hằng chuỗi đơn và dollar-quoted chứa nilgate-ignore", func(t *testing.T) {
		sql := "INSERT INTO notes VALUES ('-- nilgate-ignore: NG-DB-DRZ-002 reason=\"fake\"');\n" +
			"SELECT $$-- nilgate-ignore: NG-DB-DRZ-002 reason=\"fake2\"$$;\n" +
			"SELECT E'escaped \\' -- nilgate-ignore: NG-DB-DRZ-002 reason=\"fake3\"';\n"
		dirs := Parse(sql, now)
		if len(dirs) != 0 {
			t.Fatalf("không được nhận chỉ thị trong hằng chuỗi SQL, nhận %d: %+v", len(dirs), dirs)
		}
	})

	t.Run("cấm wildcard sao trong Match và Parse", func(t *testing.T) {
		if _, ok := Match([]Directive{{RuleID: "*", Reason: "all", Line: 1, TargetLine: 2, Valid: true}}, "NG-DB-DRZ-002", 2); ok {
			t.Fatalf("Match phải từ chối wildcard *")
		}
		dirs := Parse("-- nilgate-ignore: * reason=\"all\"\nSELECT 1;\n", now)
		if _, ok := Match(dirs, "NG-DB-DRZ-002", 2); ok {
			t.Fatalf("Parse không được cho phép wildcard *")
		}
	})

	t.Run("bác bỏ until sai ngày lịch, thuộc tính lạ hoặc thuộc tính trùng lặp", func(t *testing.T) {
		cases := []struct {
			name string
			sql  string
		}{
			{"until=2026-99-99", "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\" until=2026-99-99\nSELECT 1;\n"},
			{"until=bad", "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\" until=bad\nSELECT 1;\n"},
			{"thuộc tính lạ", "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\" owner=\"me\"\nSELECT 1;\n"},
			{"trùng reason", "-- nilgate-ignore: NG-DB-DRZ-002 reason=\"a\" reason=\"b\"\nSELECT 1;\n"},
		}
		for _, tc := range cases {
			dirs := Parse(tc.sql, now)
			if _, ok := Match(dirs, "NG-DB-DRZ-002", 2); ok {
				t.Fatalf("case %s phải bị bác bỏ, nhưng lại Match thành công: %+v", tc.name, dirs)
			}
		}
	})

	t.Run("hỗ trợ đa rule ID và chú thích khối kiểu C", func(t *testing.T) {
		sql := "/* nilgate-ignore: NG-DB-DRZ-002,NG-DB-DRZ-003 reason=\"đa quy tắc\" */\nALTER TABLE t ADD COLUMN a int;\n"
		dirs := Parse(sql, now)
		if _, ok := Match(dirs, "NG-DB-DRZ-002", 2); !ok {
			t.Fatalf("kỳ vọng khớp NG-DB-DRZ-002 từ chú thích khối, dirs=%+v", dirs)
		}
		if _, ok := Match(dirs, "NG-DB-DRZ-003", 2); !ok {
			t.Fatalf("kỳ vọng khớp NG-DB-DRZ-003 từ danh sách đa quy tắc, dirs=%+v", dirs)
		}
	})
}
