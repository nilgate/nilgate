package pgparse

import (
	"io"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/testutil/synthetic"
)

const fuzzCanarySecret = "CANARY_SECRET_TOKEN_991827"

var allowedParseCategories = map[ParseErrorCategory]bool{
	CategoryInvalidNULByte:          true,
	CategoryUnterminatedComment:     true,
	CategoryUnterminatedDollarQuote: true,
	CategoryUnterminatedString:      true,
	CategoryUnterminatedIdentifier:  true,
	CategoryUnexpectedEOF:           true,
	CategorySyntaxError:             true,
	CategoryParseFailure:            true,
}

func FuzzParseAndSanitize(f *testing.F) {
	bundle := synthetic.NewGenerator(42).BuildTrapBundle()
	seeds := [][]byte{
		[]byte("SELECT 1;"),
		[]byte("CREATE TABLE t (id int4 PRIMARY KEY);--> statement-breakpoint\nCREATE INDEX idx_t ON t (id);"),
		[]byte(bundle.BrokenSQLWithPII),
		[]byte("SELECT 'unterminated " + fuzzCanarySecret),
		[]byte("/* unterminated comment " + fuzzCanarySecret),
		[]byte("SELECT $tag$unterminated " + fuzzCanarySecret),
		[]byte(`SELECT "unterminated_` + fuzzCanarySecret),
		[]byte("SELECT 1;\x00DROP TABLE " + fuzzCanarySecret),
		[]byte("SELECT '\xff\xfe" + fuzzCanarySecret),
		[]byte("SELECT ((((((((1)))))))) FROM"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 8192 {
			return
		}
		if wasmStdoutSink != io.Discard || wasmStderrSink != io.Discard {
			t.Fatal("luồng WASM không còn gắn io.Discard")
		}
		sqlText := string(raw)
		if _, err := ParseSQL(sqlText); err != nil {
			assertFuzzDiagnosticSafe(t, err, "")
		}
		if _, err := ScanComments(raw); err != nil {
			assertFuzzDiagnosticSafe(t, err, "")
		}
		// Luôn kiểm chứng một đầu vào lỗi nhúng canary tĩnh để đảm bảo 0% rò rỉ token gốc.
		canarySQL := sqlText + "\nCREAT TABLE fuzz_bad (s text DEFAULT '" + fuzzCanarySecret + "');"
		if _, err := ParseSQL(canarySQL); err != nil {
			assertFuzzDiagnosticSafe(t, err, fuzzCanarySecret)
		}
	})
}

func assertFuzzDiagnosticSafe(t *testing.T, err error, canary string) {
	t.Helper()
	diag := SanitizeParseError("drizzle/0001_fuzz.sql", err)
	if diag == nil || diag.ExitCode != exitcode.Incomplete || !diag.Incomplete || diag.RuleID != RuleIDParseError {
		t.Fatalf("SanitizeParseError vi phạm hợp đồng INCOMPLETE/NG-DB-PARSE-001: %+v", diag)
	}
	if !allowedParseCategories[diag.Category] {
		t.Fatalf("category ngoài allowlist tĩnh: %q", diag.Category)
	}
	if canary == "" {
		return
	}
	outputs := []string{
		diag.Error(),
		diag.ToFinding("en").Message,
		diag.ToFinding("vi").Message,
		diag.ToFinding("en").SafeFixHint,
		diag.ToFinding("vi").SafeFixHint,
		diag.IncompleteReason("en"),
		diag.IncompleteReason("vi"),
	}
	for _, out := range outputs {
		if strings.Contains(out, canary) {
			t.Fatalf("phát hiện rò rỉ canary trong đầu ra chẩn đoán: %q", out)
		}
	}
}
