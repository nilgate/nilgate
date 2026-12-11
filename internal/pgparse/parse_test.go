package pgparse

import (
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestParseSQLDrizzleBreakpoints(t *testing.T) {
	t.Run("tệp nhiều DDL Drizzle có dấu chấm phẩy và dòng tiếng Việt UTF-8 giữ đúng tọa độ gốc", func(t *testing.T) {
		sqlText := strings.Join([]string{
			"-- Bảng tài khoản tiếng Việt có dấu",
			"CREATE TABLE accounts (id int4 PRIMARY KEY);",
			"--> statement-breakpoint",
			"  -- chú thích trước chỉ mục",
			"  CREATE INDEX idx_accounts_id ON accounts (id);",
			"--> statement-breakpoint",
			"ALTER TABLE accounts ADD COLUMN note text;",
		}, "\n")

		out, err := ParseSQL(sqlText)
		if err != nil {
			t.Fatalf("ParseSQL thất bại: %v", err)
		}
		if out.PGVersion != expectedPGVersion || out.BreakpointCount != 2 || len(out.Statements) != 3 {
			t.Fatalf("kết quả ParseOutput không khớp: version=%d, bp=%d, stmts=%d", out.PGVersion, out.BreakpointCount, len(out.Statements))
		}
		assertStmtCoords(t, sqlText, out.Statements[0], 0, 2, 1, "CREATE TABLE accounts")
		assertStmtCoords(t, sqlText, out.Statements[1], 1, 5, 3, "CREATE INDEX idx_accounts_id")
		assertStmtCoords(t, sqlText, out.Statements[2], 2, 7, 1, "ALTER TABLE accounts")
	})

	t.Run("tệp nhiều DDL Drizzle không có dấu chấm phẩy trước --> statement-breakpoint vẫn phân tích chính xác", func(t *testing.T) {
		sqlText := strings.Join([]string{
			"CREATE TABLE alpha (id int4 PRIMARY KEY)",
			"--> statement-breakpoint",
			"CREATE TABLE beta (id int4 PRIMARY KEY)",
		}, "\n")

		out, err := ParseSQL(sqlText)
		if err != nil {
			t.Fatalf("ParseSQL không có dấu chấm phẩy thất bại: %v", err)
		}
		if out.PGVersion != expectedPGVersion || out.BreakpointCount != 1 || len(out.Statements) != 2 {
			t.Fatalf("kết quả không khớp: version=%d, bp=%d, stmts=%d", out.PGVersion, out.BreakpointCount, len(out.Statements))
		}
		assertStmtCoords(t, sqlText, out.Statements[0], 0, 1, 1, "CREATE TABLE alpha")
		assertStmtCoords(t, sqlText, out.Statements[1], 1, 3, 1, "CREATE TABLE beta")
	})
}

func TestParseSQLDrizzleKitSameLineBreakpoint(t *testing.T) {
	t.Run("tệp chuẩn drizzle-kit gắn );--> statement-breakpoint và )--> statement-breakpoint ngay cuối dòng", func(t *testing.T) {
		sqlWithSemi := "CREATE TABLE u (\n\tid serial PRIMARY KEY\n);--> statement-breakpoint\nCREATE TABLE p (\n\tid serial PRIMARY KEY\n);"
		out, err := ParseSQL(sqlWithSemi)
		if err != nil {
			t.Fatalf("ParseSQL định dạng drizzle-kit thất bại: %v", err)
		}
		if out.BreakpointCount != 1 || len(out.Statements) != 2 {
			t.Fatalf("kết quả drizzle-kit không khớp: bp=%d, stmts=%d", out.BreakpointCount, len(out.Statements))
		}
		assertStmtCoords(t, sqlWithSemi, out.Statements[0], 0, 1, 1, "CREATE TABLE u")
		assertStmtCoords(t, sqlWithSemi, out.Statements[1], 1, 4, 1, "CREATE TABLE p")

		sqlNoSemi := "CREATE TABLE u (id int)--> statement-breakpoint\nCREATE TABLE p (id int)"
		outNoSemi, err := ParseSQL(sqlNoSemi)
		if err != nil {
			t.Fatalf("ParseSQL drizzle-kit không có ';' thất bại: %v", err)
		}
		if outNoSemi.BreakpointCount != 1 || len(outNoSemi.Statements) != 2 {
			t.Fatalf("kết quả drizzle-kit không ';' không khớp: bp=%d, stmts=%d", outNoSemi.BreakpointCount, len(outNoSemi.Statements))
		}
		assertStmtCoords(t, sqlNoSemi, outNoSemi.Statements[0], 0, 1, 1, "CREATE TABLE u")
		assertStmtCoords(t, sqlNoSemi, outNoSemi.Statements[1], 1, 2, 1, "CREATE TABLE p")
	})
}

func assertStmtCoords(t *testing.T, sqlText string, got ParsedStatement, wantIdx, wantLine, wantCol int, wantPrefix string) {
	t.Helper()
	if got.Index != wantIdx || got.Stmt == nil {
		t.Fatalf("câu lệnh %d không hợp lệ: index=%d, stmt=%v", wantIdx, got.Index, got.Stmt)
	}
	if got.Line != wantLine || got.Column != wantCol {
		t.Fatalf("câu lệnh %d sai tọa độ: nhận (%d:%d), kỳ vọng (%d:%d)", wantIdx, got.Line, got.Column, wantLine, wantCol)
	}
	if got.StartOffset < 0 || got.StartOffset >= got.EndOffset || got.EndOffset > len(sqlText) {
		t.Fatalf("câu lệnh %d sai khoảng byte [%d:%d] trên độ dài %d", wantIdx, got.StartOffset, got.EndOffset, len(sqlText))
	}
	snippet := sqlText[got.StartOffset:got.EndOffset]
	if !strings.HasPrefix(snippet, wantPrefix) {
		t.Fatalf("câu lệnh %d trích đoạn %q không bắt đầu bằng %q", wantIdx, snippet, wantPrefix)
	}
}

func TestParseSQLIgnoresFakeBreakpoints(t *testing.T) {
	t.Run("không cắt nhầm --> statement-breakpoint nằm trong hằng chuỗi, dollar-quote, định danh và block comment", func(t *testing.T) {
		sqlText := strings.Join([]string{
			"/* --> statement-breakpoint */",
			"SELECT '--> statement-breakpoint',",
			"       $tag$",
			"--> statement-breakpoint",
			"$tag$,",
			`       "--> statement-breakpoint"`,
			"FROM demo;",
		}, "\n")

		out, err := ParseSQL(sqlText)
		if err != nil {
			t.Fatalf("ParseSQL với breakpoint giả thất bại: %v", err)
		}
		if out.BreakpointCount != 0 || len(out.Statements) != 1 {
			t.Fatalf("breakpoint giả không được phép kích hoạt cắt đoạn: bp=%d, stmts=%d", out.BreakpointCount, len(out.Statements))
		}
		assertStmtCoords(t, sqlText, out.Statements[0], 0, 2, 1, "SELECT")

		inlineSQL := "CREATE TABLE keep_me (\n  id int4 --> statement-breakpoint\n);"
		_, inlineErr := ParseSQL(inlineSQL)
		var inlineRawErr *RawParseError
		if !errors.As(inlineErr, &inlineRawErr) {
			t.Fatalf("breakpoint giữa thân CREATE TABLE phải fail-closed khớp Drizzle migrator, nhận %T (%v)", inlineErr, inlineErr)
		}
	})

	t.Run("hỗ trợ xuống dòng Windows CRLF, nhiều lệnh không breakpoint và dấu chấm phẩy rỗng", func(t *testing.T) {
		sqlText := "; CREATE TABLE a (id int4);\r\n--> statement-breakpoint\r\nCREATE TABLE b (id int4); CREATE TABLE c (id int4);"
		out, err := ParseSQL(sqlText)
		if err != nil {
			t.Fatalf("ParseSQL CRLF thất bại: %v", err)
		}
		if out.BreakpointCount != 1 || len(out.Statements) != 3 {
			t.Fatalf("kết quả CRLF không khớp: bp=%d, stmts=%d", out.BreakpointCount, len(out.Statements))
		}
		assertStmtCoords(t, sqlText, out.Statements[0], 0, 1, 3, "CREATE TABLE a")
		assertStmtCoords(t, sqlText, out.Statements[1], 1, 3, 1, "CREATE TABLE b")
		assertStmtCoords(t, sqlText, out.Statements[2], 2, 3, 27, "CREATE TABLE c")
	})
}

func TestParseSQLEmptyAndCommentOnly(t *testing.T) {
	t.Run("tệp rỗng hoặc chỉ chứa khoảng trắng, chú thích và breakpoint trả 0 câu lệnh và err nil", func(t *testing.T) {
		cases := []string{
			"",
			"   \n\t\n",
			"-- chỉ có chú thích\n--> statement-breakpoint\n/* khối chú thích */\n",
		}
		for _, sqlText := range cases {
			out, err := ParseSQL(sqlText)
			if err != nil {
				t.Fatalf("ParseSQL(%q) phải trả err=nil, nhận %v", sqlText, err)
			}
			if out.PGVersion != expectedPGVersion || len(out.Statements) != 0 {
				t.Fatalf("ParseSQL(%q) kỳ vọng 0 câu lệnh và version %d, nhận %+v", sqlText, expectedPGVersion, out)
			}
		}
	})
}

func TestParseSQLErrorPreservesOriginalCoordinates(t *testing.T) {
	t.Run("lỗi cú pháp ở đoạn sau breakpoint và dòng UTF-8 tiếng Việt giữ đúng Line/Column gốc và 0 byte PII", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		sqlText := strings.Join([]string{
			"-- chú thích tiếng Việt dài để kiểm tra độ lệch UTF-8",
			"CREATE TABLE ok_tbl (id int4 PRIMARY KEY);",
			"--> statement-breakpoint",
			"-- đoạn hai có tiếng Việt: khách hàng",
			"  CREAT TABLE bad_tbl (secret text DEFAULT '" + bundle.CCCD + "');",
		}, "\n")

		_, err := ParseSQL(sqlText)
		var rawErr *RawParseError
		if !errors.As(err, &rawErr) {
			t.Fatalf("kỳ vọng *RawParseError, nhận %T: %v", err, err)
		}
		if rawErr.Line != 5 || rawErr.Column != 3 {
			t.Fatalf("sai tọa độ lỗi gốc: nhận (%d:%d, cursor=%d), kỳ vọng (5:3)", rawErr.Line, rawErr.Column, rawErr.CursorPos)
		}
		if strings.Contains(err.Error(), bundle.CCCD) || strings.Contains(err.Error(), "CREAT") {
			t.Fatalf("lỗi err.Error() bị rò literal/PII: %q", err.Error())
		}
	})

	t.Run("lỗi cú pháp không có breakpoint sau dòng tiếng Việt UTF-8 trả đúng Line 2 Column 1", func(t *testing.T) {
		sqlText := "-- chú thích tiếng Việt dài\nCREAT TABLE t (id int4);"
		_, err := ParseSQL(sqlText)
		var rawErr *RawParseError
		if !errors.As(err, &rawErr) {
			t.Fatalf("kỳ vọng *RawParseError, nhận %T: %v", err, err)
		}
		if rawErr.Line != 2 || rawErr.Column != 1 {
			t.Fatalf("sai tọa độ lỗi UTF-8: nhận (%d:%d, cursor=%d), kỳ vọng (2:1)", rawErr.Line, rawErr.Column, rawErr.CursorPos)
		}
	})
}
