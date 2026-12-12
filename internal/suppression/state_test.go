package suppression

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nilgate/nilgate/internal/report"
)

func TestTC004ScrubForeignDirectivesAndPendingState(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("TC-004: tẩy squawk-ignore và pgfence-ignore đồng độ dài byte giữ nguyên dòng/cột và khóa pending", func(t *testing.T) {
		sql := "-- squawk-ignore prefer-robust-stmts\n" +
			"/* pgfence-ignore lock-timeout\nsecond line */\n" +
			"SELECT '-- squawk-ignore literal', $tag$-- pgfence-ignore literal$tag$, $1;\n" +
			"-- nilgate-ignore: NG-DB-SQK-L01 reason=\"fast fix\"\n" +
			"ALTER TABLE users ADD COLUMN score int;\n"

		res := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:             []byte(sql),
			FileRelPath:          "0006_new.sql",
			HasBaseFile:          false,
			RegisteredRules:      map[string]bool{"NG-DB-SQK-L01": true},
			EvaluationTime:       now,
			PolicyLockedFromBase: true,
			Lang:                 "en",
		})

		if len(res.SanitizedSQLForSubtools) != len(sql) {
			t.Fatalf("độ dài byte bị thay đổi: got=%d want=%d", len(res.SanitizedSQLForSubtools), len(sql))
		}
		if bytes.Count(res.SanitizedSQLForSubtools, []byte{'\n'}) != strings.Count(sql, "\n") {
			t.Fatalf("số dòng bị lệch sau khi tẩy chỉ thị ngoại lai")
		}
		sanitized := string(res.SanitizedSQLForSubtools)
		if strings.Contains(sanitized, "prefer-robust-stmts") || strings.Contains(sanitized, "lock-timeout") {
			t.Fatalf("chỉ thị ngoại lai trong chú thích thật chưa bị tẩy: %q", sanitized)
		}
		if !strings.Contains(sanitized, "'-- squawk-ignore literal'") || !strings.Contains(sanitized, "$tag$-- pgfence-ignore literal$tag$") {
			t.Fatalf("hằng chuỗi SQL bị sửa nhầm khi tẩy chỉ thị ngoại lai: %q", sanitized)
		}
		if len(res.NewSuppressions) != 1 || res.NewSuppressions[0].State != StatePending || res.NewSuppressions[0].CanSuppressBlocking() {
			t.Fatalf("miễn trừ mới trong PR phải ở trạng thái pending và không miễn trừ blocking: %+v", res.NewSuppressions)
		}
		if _, ok := Match(res.Directives, "NG-DB-SQK-L01", 6); ok {
			t.Fatalf("Match không được khớp miễn trừ đang pending")
		}
	})
}

func TestTC005InvalidDirectivesEmitNGCoreSup001AndLexerEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	registered := map[string]bool{"NG-DB-DRZ-002": true, "NG-DB-DRZ-003": true}

	t.Run("TC-005: bỏ qua chuỗi hằng/định danh/tham số $1 và xử lý chú thích khối lồng nhau", func(t *testing.T) {
		sql := "SELECT \"-- nilgate-ignore: NG-DB-DRZ-002 reason=\\\"col\\\"\", $1, E'it\\'s -- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\"';\n" +
			"/* outer /* inner */ nilgate-ignore: NG-DB-DRZ-002 reason=\"nested \\\"ok\\\"\" until=2026-12-10 */\n" +
			"SELECT 2;\n"
		res := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:        []byte(sql),
			FileRelPath:     "0002.sql",
			RegisteredRules: registered,
			EvaluationTime:  now,
		})
		if len(res.InvalidFindings) != 0 || len(res.Directives) != 1 {
			t.Fatalf("kỳ vọng đúng 1 directive hợp lệ từ block comment lồng nhau, got dirs=%+v invalid=%+v", res.Directives, res.InvalidFindings)
		}
		if d, ok := Match(res.Directives, "NG-DB-DRZ-002", 3); !ok || d.Reason != `nested "ok"` {
			t.Fatalf("kỳ vọng khớp directive với reason đã giải thoát ngoặc kép, got ok=%v d=%+v", ok, d)
		}
	})

	t.Run("TC-005: sinh NG-CORE-SUP-001 (en và vi) cho mọi lỗi ngữ pháp, rule lạ và quá hạn", func(t *testing.T) {
		badLines := []string{
			"-- nilgate-ignore: * reason=\"all\"",
			"-- nilgate-ignore: NG-DB-UNKNOWN-999 reason=\"unknown rule\"",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"bad date\" until=2026-99-99",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"bad cal\" until=2026-02-30",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"expired\" until=2026-12-09",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"   \"",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"unclosed",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\" extra=1",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"x\" until=2027-01-01 until=2027-01-02",
			"-- nilgate-ignore: NG-DB-DRZ-002, reason=\"trailing comma\"",
			"-- nilgate-ignore: ",
			"-- nilgate-ignore: NG-DB-DRZ-002 reason=\"SECRET_LITERAL_XYZ\" junk",
		}
		sql := strings.Join(badLines, "\n") + "\nSELECT 1;\n"
		resVI := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:        []byte(sql),
			FileRelPath:     "bad.sql",
			RegisteredRules: registered,
			EvaluationTime:  now,
			Lang:            "vi",
		})
		if len(resVI.InvalidFindings) != len(badLines) {
			t.Fatalf("kỳ vọng %d finding NG-CORE-SUP-001, nhận %d", len(badLines), len(resVI.InvalidFindings))
		}
		for _, f := range resVI.InvalidFindings {
			if f.RuleID != RuleSuppressionInvalid || f.Group != "core" || f.Severity != report.SeverityError || f.DocsURL != SuppressionInvalidDocsURL {
				t.Fatalf("siêu dữ liệu NG-CORE-SUP-001 không đúng: %+v", f)
			}
			if strings.Contains(f.Message, "SECRET_LITERAL_XYZ") {
				t.Fatalf("rò rỉ hằng SQL vào thông điệp NG-CORE-SUP-001: %q", f.Message)
			}
		}
	})
}

func TestTC006HistoricalStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	baseSQL := []byte("-- nilgate-ignore: NG-DB-DRZ-002 reason=\"legacy\"\nCREATE INDEX CONCURRENTLY idx_a ON t(a);\n")

	t.Run("TC-006: tệp lịch sử giữ nguyên byte mang trạng thái historical còn sửa 1 byte chuyển sang pending", func(t *testing.T) {
		resA := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:             baseSQL,
			FileRelPath:          "0005.sql",
			BaseFileBytes:        baseSQL,
			HasBaseFile:          true,
			EvaluationTime:       now,
			PolicyLockedFromBase: true,
		})
		if len(resA.Directives) != 1 || resA.Directives[0].State != StateHistorical || !resA.Directives[0].CanSuppressBlocking() {
			t.Fatalf("trường hợp A phải là historical hợp lệ: %+v", resA.Directives)
		}
		if len(resA.NewSuppressions) != 0 {
			t.Fatalf("miễn trừ historical không được nằm trong NewSuppressions: %+v", resA.NewSuppressions)
		}

		modified := append(append([]byte(nil), baseSQL...), '\n')
		resB := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:             modified,
			FileRelPath:          "0005.sql",
			BaseFileBytes:        baseSQL,
			HasBaseFile:          true,
			EvaluationTime:       now,
			PolicyLockedFromBase: true,
		})
		if len(resB.Directives) != 1 || resB.Directives[0].State != StatePending || resB.Directives[0].CanSuppressBlocking() {
			t.Fatalf("trường hợp B sửa 1 byte phải thu hồi historical sang pending: %+v", resB.Directives)
		}
		if len(resB.NewSuppressions) != 1 {
			t.Fatalf("miễn trừ trên tệp bị sửa phải xuất hiện trong NewSuppressions")
		}
	})
}

func TestLexerDollarIdentUTF8AndStackedComments(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	t.Run("định danh chứa dấu đô la a$b$c và UTF-8 têne không nuốt chú thích phía sau", func(t *testing.T) {
		sql := "SELECT a$b$c, têne'abc\\' -- nilgate-ignore: NG-DB-DRZ-002 reason=\"utf8\"\n" +
			"-- squawk-ignore prefer-robust-stmts\n" +
			"-- nilgate-ignore: * reason=\"all\"\n" +
			"SELECT 1;\n"

		res := AnalyzeSQL(AnalyzeOptions{
			SQLBytes:       []byte(sql),
			FileRelPath:    "ident.sql",
			EvaluationTime: now,
		})
		if strings.Contains(string(res.SanitizedSQLForSubtools), "prefer-robust-stmts") {
			t.Fatalf("định danh a$b$c đã làm trượt tẩy squawk-ignore: %q", string(res.SanitizedSQLForSubtools))
		}
		if _, ok := Match(res.Directives, "NG-DB-DRZ-002", 1); !ok {
			t.Fatalf("têne'...' không được hiểu nhầm thành E'...' làm nuốt chú thích dòng 1: %+v", res.Directives)
		}
		if len(res.InvalidFindings) != 1 || res.InvalidFindings[0].RuleID != RuleSuppressionInvalid || res.InvalidFindings[0].Location.StartLine != 3 {
			t.Fatalf("kỳ vọng 1 NG-CORE-SUP-001 tại dòng 3 sau a$b$c, nhận: %+v", res.InvalidFindings)
		}
	})

	t.Run("nhiều dòng chú thích xếp chồng và chú thích khối kèm chú thích dòng nhắm đúng câu lệnh đích", func(t *testing.T) {
		sql := "-- nilgate-ignore: NG-DB-SQK-L01 reason=\"ok\"\n" +
			"-- squawk-ignore prefer-robust-stmts\n" +
			"-- chú thích giải thích thêm\n" +
			"ALTER TABLE users ADD COLUMN x int;\n" +
			"/* nilgate-ignore: NG-DB-DRZ-002 reason=\"block\" */ -- ghi chú\n" +
			"CREATE INDEX CONCURRENTLY idx_x ON users(x);\n"

		dirs := Parse(sql, now)
		if _, ok := Match(dirs, "NG-DB-SQK-L01", 4); !ok {
			t.Fatalf("chú thích xếp chồng phải nhắm đúng dòng 4, dirs=%+v", dirs)
		}
		if _, ok := Match(dirs, "NG-DB-DRZ-002", 6); !ok {
			t.Fatalf("chú thích khối kèm -- ghi chú phải nhắm đúng dòng 6, dirs=%+v", dirs)
		}
	})
}
