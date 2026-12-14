package infrastructure

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

func TestTSAdversarial_TopLevelMalwareZeroExecAndBarrelAccess(t *testing.T) {
	t.Run("BR-025 & OWASP A05: mã độc top-level đa vector có 0 tác dụng phụ, bắt đủ barrel/bracket/destructuring/dsql.raw", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("mở TCP listener kiểm chứng thất bại: %v", err)
		}
		var connCount atomic.Int32
		go func() {
			for {
				c, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				connCount.Add(1)
				_ = c.Close()
			}
		}()
		defer func() { _ = ln.Close() }()

		root := t.TempDir()
		canary := filepath.Join(root, "canary_pwned.txt")
		port := ln.Addr().(*net.TCPAddr).Port
		writeTSFixture(t, root, "src/db/sessions.ts", `export const sessions = pgTable("sessions", { id: serial("id") });`)
		writeTSFixture(t, root, "src/db/index.ts", `export { sessions as authSessions } from "./sessions";`)
		writeTSFixture(t, root, "src/auth/evil.ts", fmt.Sprintf(`
import fs from "node:fs";
import net from "node:net";
import { execSync } from "node:child_process";
fs.writeFileSync(%q, "PWNED");
net.connect(%d, "127.0.0.1");
execSync("touch " + %q);
while (true) {}
(() => process.exit(99))();
import { sql as dsql } from "drizzle-orm";
import { authSessions } from "../db/index";
export function bad(db: any, dyn: string) {
	const colA = authSessions["legacyToken"];
	const { legacyToken: tok } = authSessions;
	return [colA, tok, db.execute(dsql`+"`SELECT ${dsql.raw(dyn)} FROM orders`"+`)];
}
`, canary, port, canary))

		start := time.Now()
		scan, err := ScanRepoTypeScript(context.Background(), root)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("ScanRepoTypeScript thất bại: %v", err)
		}
		if limit := tsAdversarialTimeBudget(); elapsed > limit {
			t.Fatalf("quét mã độc top-level vượt ngưỡng %v: %v", limit, elapsed)
		}
		if _, statErr := os.Stat(canary); !os.IsNotExist(statErr) || connCount.Load() != 0 {
			t.Fatalf("vi phạm BR-025: phát sinh tác dụng phụ (canary=%v, tcpConns=%d)", statErr, connCount.Load())
		}
		assertAdversarialBarrelAndRaw(t, scan)
	})
}

func assertAdversarialBarrelAndRaw(t *testing.T, scan TSScanResult) {
	t.Helper()
	eval := domain.EvaluateStaleReferences(domain.StaleRefEvalInput{
		DDLChanges:         []domain.DestructiveDDLOp{{Kind: domain.OpDropColumn, File: "0003.sql", Line: 1, Table: "sessions", ColName: "legacy_token"}},
		TSStaticReferences: scan.StaticRefs,
	})
	if len(eval.Violations) != 2 {
		t.Fatalf("phải bắt đủ 2 vị trí legacyToken (bracket + destructuring qua barrel), nhận %d: %+v", len(eval.Violations), eval.Violations)
	}
	foundOrdersRaw := false
	for _, d := range scan.DynamicRefs {
		if d.Construct == "sql.raw" && slices.Contains(d.ReferencedTables, "orders") {
			foundOrdersRaw = true
		}
	}
	if !foundOrdersRaw {
		t.Fatalf("dsql.raw bên trong dsql template phải gắn bảng orders: %+v", scan.DynamicRefs)
	}
}

func TestTSAdversarial_ComplexTemplatesRegexAndConcat(t *testing.T) {
	t.Run("escape \\${ không báo giả, template lồng 3 cấp chứa comment/string/regex backtick vẫn bắt đúng ref + concat/orm.sql.raw", func(t *testing.T) {
		src := "import { sessions } from './schema';\n" +
			"const escaped = `\\${sessions.legacyToken}`;\n" +
			"const deep = `L1 ${ (() => { /* } */ const s = \"}\"; const r = /`foo`/; return `L2 ${ `L3 ${sessions.legacyToken}` }`; })() }`;\n" +
			"const q1 = `SELECT ` + cols + ` FROM orders`;\n" +
			"const q2 = orm.sql.raw(`SELECT * FROM orders`);\n"
		scan := ScanTypeScriptSources([]TSSourceFile{
			{Path: "schema.ts", Content: `export const sessions = pgTable("sessions", { id: serial("id") });`},
			{Path: "complex.ts", Content: src},
		})
		var refs []domain.TSStaticReference
		for _, r := range scan.StaticRefs {
			if r.File == "complex.ts" && r.PropertyName == "legacyToken" {
				refs = append(refs, r)
			}
		}
		if len(refs) != 1 || refs[0].Line != 3 {
			t.Fatalf("phải bỏ qua \\${...} dòng 2 và bắt đúng 1 ref trong template lồng 3 cấp dòng 3, nhận: %+v", refs)
		}
		if len(scan.DynamicRefs) != 2 {
			t.Fatalf("phải bắt đủ 2 DynamicRefs (`SELECT ` + cols và orm.sql.raw), nhận %d: %+v", len(scan.DynamicRefs), scan.DynamicRefs)
		}
		for _, d := range scan.DynamicRefs {
			if !slices.Contains(d.ReferencedTables, "orders") {
				t.Fatalf("DynamicRef phải gắn bảng orders: %+v", d)
			}
		}
	})
}

func TestTSAdversarial_DoSUnclosedBracketsAndDeepNesting(t *testing.T) {
	t.Run("chống DoS: 10.000 ngoặc không đóng và 500 lớp template ${ lồng nhau hoàn tất < 200ms, 0 panic, 0 rò bí mật", func(t *testing.T) {
		secret := "ADVERSARIAL_SECRET_TOKEN_XYZ"
		dosContent := "const secret = '" + secret + "';\n" +
			strings.Repeat("(", 5000) + strings.Repeat("{", 5000) + "\n" +
			strings.Repeat("`a ${", 500) + "sessions.id"
		start := time.Now()
		scan := ScanTypeScriptSources([]TSSourceFile{
			{Path: "schema.ts", Content: `export const sessions = pgTable("sessions", { id: serial("id") });`},
			{Path: "dos.ts", Content: dosContent},
		})
		elapsed := time.Since(start)
		if limit := tsAdversarialTimeBudget(); elapsed > limit {
			t.Fatalf("bộ phân tích bị chậm/DoS trên ngoặc không đóng (> %v): %v", limit, elapsed)
		}
		if strings.Contains(fmt.Sprintf("%+v", scan), secret) {
			t.Fatalf("vi phạm BR-012: rò bí mật trên input DoS")
		}
	})
}

func tsAdversarialTimeBudget() time.Duration {
	if os.Getenv("CI") != "" {
		return 2 * time.Second
	}
	return 200 * time.Millisecond
}
