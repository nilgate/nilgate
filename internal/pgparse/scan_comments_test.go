package pgparse

import (
	"errors"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

func TestScanCommentsSQLTokens(t *testing.T) {
	t.Run("TC-005: tách chính xác chú thích -- và /* nested */ đồng thời bỏ qua mọi hằng chuỗi và định danh", func(t *testing.T) {
		sqlText := strings.Join([]string{
			`SELECT '-- nilgate-ignore: NG-DB-001', E'\\\' -- fake', $$/* fake */$$, $q$-- fake2$q$, a$b$c, "-- fake3"`,
			"FROM t; -- chú thích dòng 2",
			"  /* ngoài /* lồng nhau */ cuối */ SELECT 1;",
		}, "\n")

		tokens, err := ScanComments([]byte(sqlText))
		if err != nil {
			t.Fatalf("ScanComments thất bại: %v", err)
		}
		if len(tokens) != 2 {
			t.Fatalf("kỳ vọng đúng 2 token chú thích thật, nhận %d: %+v", len(tokens), tokens)
		}

		first := tokens[0]
		if first.Kind != CommentKindLine || first.Line != 2 || first.Column != 9 || first.Text != "-- chú thích dòng 2" {
			t.Fatalf("token chú thích dòng không khớp: %+v", first)
		}
		if sqlText[first.Start:first.End] != first.Text {
			t.Fatalf("offset byte token 0 không khớp: [%d:%d] -> %q", first.Start, first.End, sqlText[first.Start:first.End])
		}

		second := tokens[1]
		if second.Kind != CommentKindBlock || second.Line != 3 || second.Column != 3 || second.Text != "/* ngoài /* lồng nhau */ cuối */" {
			t.Fatalf("token chú thích khối lồng nhau không khớp: %+v", second)
		}
		if sqlText[second.Start:second.End] != second.Text {
			t.Fatalf("offset byte token 1 không khớp: [%d:%d] -> %q", second.Start, second.End, sqlText[second.Start:second.End])
		}
	})
}

func TestScanCommentsUTF8AndErrors(t *testing.T) {
	t.Run("cột chú thích sau ký tự tiếng Việt đa byte tính theo rune 1-based", func(t *testing.T) {
		sqlText := "SELECT 'tiếng Việt'; -- ok"
		tokens, err := ScanComments([]byte(sqlText))
		if err != nil || len(tokens) != 1 {
			t.Fatalf("ScanComments thất bại: len=%d, err=%v", len(tokens), err)
		}
		// "SELECT 'tiếng Việt'; " có 21 ký tự Unicode -> "-- ok" bắt đầu ở cột 22.
		if tokens[0].Line != 1 || tokens[0].Column != 22 {
			t.Fatalf("sai tọa độ cột UTF-8: nhận (%d:%d), kỳ vọng (1:22)", tokens[0].Line, tokens[0].Column)
		}
	})

	t.Run("ScanComments trả *RawParseError đúng tọa độ SQL và 0 byte PII khi gặp chuỗi chưa đóng hoặc byte NUL", func(t *testing.T) {
		bundle := synthetic.NewGenerator(42).BuildTrapBundle()
		cases := []struct {
			name     string
			sqlText  string
			wantLine int
			wantCol  int
		}{
			{
				name:     "chuỗi chưa đóng ở dòng 2",
				sqlText:  "-- dòng tiếng Việt\nSELECT '" + bundle.CCCD,
				wantLine: 2,
				wantCol:  8,
			},
			{
				name:     "byte NUL nhúng sau tiếng Việt ở dòng 2",
				sqlText:  "SELECT 1;\n-- tiếng\x00" + bundle.DSN,
				wantLine: 2,
				wantCol:  9,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ScanComments([]byte(tc.sqlText))
				var rawErr *RawParseError
				if !errors.As(err, &rawErr) {
					t.Fatalf("kỳ vọng *RawParseError, nhận %T: %v", err, err)
				}
				if rawErr.Line != tc.wantLine || rawErr.Column != tc.wantCol {
					t.Fatalf("sai tọa độ lỗi: nhận (%d:%d), kỳ vọng (%d:%d)", rawErr.Line, rawErr.Column, tc.wantLine, tc.wantCol)
				}
				if strings.Contains(err.Error(), bundle.CCCD) || strings.Contains(err.Error(), bundle.DSN) {
					t.Fatalf("lỗi ScanComments rò rỉ PII: %q", err.Error())
				}
			})
		}
	})
}

func TestPositionHelpersEdgeCases(t *testing.T) {
	t.Run("lineColAtByte, runePosToByteOffset và remapRawParseError an toàn ở mọi giá trị biên", func(t *testing.T) {
		s := "a\nđồ"
		idx := newLineIndex(s)
		if l, c := idx.lineColAtByte(s, -5); l != 1 || c != 1 {
			t.Fatalf("offset âm phải kẹp về (1:1), nhận (%d:%d)", l, c)
		}
		if l, c := idx.lineColAtByte(s, 999); l != 2 || c != 3 {
			t.Fatalf("offset vượt biên phải kẹp về cuối dòng (2:3), nhận (%d:%d)", l, c)
		}
		if got := runePosToByteOffset(s, 0); got != 0 {
			t.Fatalf("runePos <= 1 phải trả 0, nhận %d", got)
		}
		if got := runePosToByteOffset(s, 99); got != len(s) {
			t.Fatalf("runePos vượt chiều dài phải kẹp về len(s)=%d, nhận %d", len(s), got)
		}
		plainErr := errors.New("plain")
		if got := remapRawParseError(plainErr, s, idx, 0, len(s)); !errors.Is(got, plainErr) {
			t.Fatalf("lỗi không phải *RawParseError phải giữ nguyên, nhận %v", got)
		}
		remapped := remapRawParseError(&RawParseError{CursorPos: 1}, s, idx, -1, 999)
		var rawErr *RawParseError
		if !errors.As(remapped, &rawErr) || rawErr.Line != 1 || rawErr.Column != 1 || rawErr.CursorPos != 1 {
			t.Fatalf("remap với chunk vượt biên bất thường: %+v", remapped)
		}

		// Khi CursorPos == 0 ở đoạn sau breakpoint, bỏ qua khoảng trắng/xuống dòng dẫn đầu để trỏ đúng dòng lệnh đầu đoạn 2.
		bpSQL := "SELECT 1;\n--> statement-breakpoint\n  SELECT 2;"
		bpIdx := newLineIndex(bpSQL)
		bpEnd := strings.Index(bpSQL, "\n  SELECT 2;")
		zeroRemap := remapRawParseError(&RawParseError{CursorPos: 0}, bpSQL, bpIdx, bpEnd, len(bpSQL))
		var zeroRaw *RawParseError
		if !errors.As(zeroRemap, &zeroRaw) || zeroRaw.Line != 3 || zeroRaw.Column != 3 {
			t.Fatalf("remap CursorPos==0 sau breakpoint phải trỏ vào dòng 3 cột 3, nhận %+v", zeroRemap)
		}
	})
}
