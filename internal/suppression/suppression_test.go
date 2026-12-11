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
