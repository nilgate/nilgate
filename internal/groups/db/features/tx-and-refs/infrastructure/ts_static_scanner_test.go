package infrastructure

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

func TestScanRepoTypeScript_TC024ZeroExecAndExplicitMapping(t *testing.T) {
	t.Run("TC-024: 0-exec không chạy mã bẫy, bắt sessions.legacyToken kể cả khi đã xóa khỏi schema.ts", func(t *testing.T) {
		root := t.TempDir()
		trapFile := filepath.Join(root, "pwned.txt")
		writeTSFixture(t, root, "src/db/schema.ts", `
import { pgTable, text, serial } from "drizzle-orm/pg-core";
export const sessions = pgTable("sessions", {
	id: serial("id").primaryKey(),
	tokenAlias: text("active_token"),
});
`)
		writeTSFixture(t, root, "src/auth/sessionsRepo.ts", fmt.Sprintf(`
import fs from "node:fs";
fs.writeFileSync(%q, "PWNED");
throw new Error("must never execute");
import { sessions as s } from "../db/schema";
export async function loadSession(db: any) {
	const a = await db.select({ tok: s.legacyToken, act: s.tokenAlias }).from(s);
	const b = await db.query.sessions.findFirst({ columns: { legacyToken: true } });
	return [a, b];
}
`, trapFile))

		scan, err := ScanRepoTypeScript(context.Background(), root)
		if err != nil {
			t.Fatalf("ScanRepoTypeScript thất bại: %v", err)
		}
		if _, statErr := os.Stat(trapFile); !os.IsNotExist(statErr) {
			t.Fatalf("vi phạm BR-025: bộ quét đã thực thi tệp TypeScript tạo ra tệp bẫy!")
		}
		eval := domain.EvaluateStaleReferences(domain.StaleRefEvalInput{
			DDLChanges: []domain.DestructiveDDLOp{
				{Kind: domain.OpDropColumn, File: "0003.sql", Line: 1, Table: "sessions", ColName: "legacy_token"},
			},
			TSStaticReferences: scan.StaticRefs,
		})
		if len(eval.Violations) != 2 {
			t.Fatalf("TC-024 phải bắt đủ 2 vị trí legacyToken (s.legacyToken & db.query.sessions), nhận %d: %+v", len(eval.Violations), eval.Violations)
		}
	})

	t.Run("ánh xạ tường minh legacyToken -> active_token không báo động giả khi xóa legacy_token", func(t *testing.T) {
		scan := ScanTypeScriptSources([]TSSourceFile{
			{Path: "schema.ts", Content: `export const sessions = pgTable("sessions", { legacyToken: text("active_token") });`},
			{Path: "repo.ts", Content: `import { sessions } from "./schema"; const x = sessions.legacyToken;`},
		})
		eval := domain.EvaluateStaleReferences(domain.StaleRefEvalInput{
			DDLChanges:         []domain.DestructiveDDLOp{{Kind: domain.OpDropColumn, File: "0004.sql", Line: 1, Table: "sessions", ColName: "legacy_token"}},
			TSStaticReferences: scan.StaticRefs,
		})
		if len(eval.Violations) != 0 {
			t.Fatalf("cột map tường minh active_token không được báo giả khi xóa legacy_token: %+v", eval.Violations)
		}
	})
}

func TestScanTypeScriptSources_TC025DynamicRefsAndSafeTaggedSQL(t *testing.T) {
	t.Run("TC-025: bắt sql.raw và template ghép SQL động nhưng không báo giả trên sql tagged template chuẩn", func(t *testing.T) {
		scan := ScanTypeScriptSources([]TSSourceFile{
			{Path: "src/db/schema.ts", Content: `export const orders = pgTable("orders", { id: serial("id"), amount: integer("amount") });`},
			{Path: "src/orders/repo.ts", Content: "import { orders } from '../db/schema';\n" +
				"const safe = sql`SELECT * FROM ${orders} WHERE ${orders.id} = ${userId}`;\n" +
				"const dyn1 = db.execute(sql.raw(dynamicCols));\n" +
				"const dyn2 = client.query(`SELECT ${cols} FROM orders WHERE id = 1`);\n"},
		})
		if len(scan.DynamicRefs) != 2 {
			t.Fatalf("kỳ vọng đúng 2 TSDynamicQueryRef (sql.raw + dynamic_template_sql), nhận %d: %+v", len(scan.DynamicRefs), scan.DynamicRefs)
		}
		eval := domain.EvaluateStaleReferences(domain.StaleRefEvalInput{
			DDLChanges:         []domain.DestructiveDDLOp{{Kind: domain.OpDropColumn, File: "0005.sql", Line: 1, Table: "orders", ColName: "coupon_code"}},
			TSStaticReferences: scan.StaticRefs,
			TSDynamicQueryRefs: scan.DynamicRefs,
		})
		if len(eval.DynamicRefGaps) != 2 || eval.DynamicRefGaps[0].Table != "orders" || eval.DynamicRefGaps[0].Category != "dynamicQueryRef" {
			t.Fatalf("TC-025 phải sinh 2 DomainDynamicRefGap trên orders: %+v", eval.DynamicRefGaps)
		}
		foundOrderID := false
		for _, r := range scan.StaticRefs {
			if r.File == "src/orders/repo.ts" && r.TableName == "orders" && r.PropertyName == "id" {
				foundOrderID = true
			}
		}
		if !foundOrderID {
			t.Fatalf("biểu thức ${orders.id} trong sql tagged template vẫn phải được trích thành StaticRef: %+v", scan.StaticRefs)
		}
	})
}

func TestScanTypeScriptSources_LexerSecurityAndSymlinks(t *testing.T) {
	t.Run("bỏ qua comment/chuỗi giả danh, tách đúng template lồng nhiều cấp và 0 rò bí mật BR-012", func(t *testing.T) {
		secret := "SUPER_SECRET_API_KEY_999"
		scan := ScanTypeScriptSources([]TSSourceFile{
			{Path: "schema.ts", Content: `export const sessions = pgTable("sessions", { id: serial("id") });`},
			{Path: "tricky.ts", Content: "import * as dbSchema from './schema';\n" +
				"// dbSchema.sessions.legacyToken\n" +
				"/* dbSchema.sessions.legacyToken */\n" +
				"const fake = 'dbSchema.sessions.legacyToken " + secret + "';\n" +
				"const nested = `outer ${ { a: `inner ${dbSchema.sessions.legacyToken}` } }`;\n"},
		})
		var trickyRefs []domain.TSStaticReference
		for _, r := range scan.StaticRefs {
			if r.File == "tricky.ts" {
				trickyRefs = append(trickyRefs, r)
			}
		}
		if len(trickyRefs) != 1 || trickyRefs[0].PropertyName != "legacyToken" || trickyRefs[0].Line != 5 {
			t.Fatalf("chỉ được bắt đúng 1 ref trong nested template dòng 5, nhận: %+v", trickyRefs)
		}
		if strings.Contains(fmt.Sprintf("%+v", scan), secret) {
			t.Fatalf("vi phạm BR-012: rò chuỗi bí mật vào TSScanResult: %+v", scan)
		}
	})

	t.Run("bỏ qua symlink trỏ ra ngoài repo và node_modules khi quét kho", func(t *testing.T) {
		root, outside := t.TempDir(), t.TempDir()
		writeTSFixture(t, root, "src/schema.ts", `export const users = pgTable("users", { id: serial("id") });`)
		writeTSFixture(t, root, "node_modules/pkg/index.ts", `import { users } from "../../src/schema"; users.secretCol;`)
		outsideFile := filepath.Join(outside, "leak.ts")
		if err := os.WriteFile(outsideFile, []byte(`import { users } from "./schema"; users.outsideCol;`), 0o600); err != nil {
			t.Fatalf("ghi file ngoài repo lỗi: %v", err)
		}
		_ = os.Symlink(outsideFile, filepath.Join(root, "src", "link.ts"))
		scan, err := ScanRepoTypeScript(context.Background(), root)
		if err != nil {
			t.Fatalf("ScanRepoTypeScript lỗi: %v", err)
		}
		if scan.ScannedFileCount != 1 {
			t.Fatalf("chỉ được quét 1 tệp hợp lệ (bỏ qua node_modules và symlink), nhận %d", scan.ScannedFileCount)
		}
	})
}

func writeTSFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s lỗi: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s lỗi: %v", rel, err)
	}
}
