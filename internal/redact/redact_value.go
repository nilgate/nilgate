package redact

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
)

// maxRedactDepth chặn đệ quy vô hạn khi gặp cấu trúc vòng hoặc lồng quá sâu.
const maxRedactDepth = 32

var reSQLState = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// RedactValue duyệt đệ quy chuỗi, slice, map (cả key lẫn value) và con trỏ để che lọc toàn bộ dữ liệu nhạy cảm.
func (r *Redactor) RedactValue(v any) any {
	return r.redactValueDepth(v, 0)
}

func (r *Redactor) redactValueDepth(v any, depth int) any {
	if v == nil {
		return nil
	}
	if depth > maxRedactDepth {
		r.droppedFieldCount++
		return "[REDACTED:MAX_DEPTH]"
	}

	switch typed := v.(type) {
	case string:
		return r.Text(typed)
	case []string:
		out := make([]string, len(typed))
		for i, item := range typed {
			out[i] = r.Text(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = r.redactValueDepth(item, depth+1)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			out[r.Text(k)] = r.redactValueDepth(val, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for k, val := range typed {
			out[r.Text(k)] = r.Text(val)
		}
		return out
	default:
		return r.redactReflectValue(reflect.ValueOf(v), depth)
	}
}

func (r *Redactor) redactReflectValue(rv reflect.Value, depth int) any {
	switch rv.Kind() {
	case reflect.String:
		return r.Text(rv.String())
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		return r.redactValueDepth(rv.Elem().Interface(), depth+1)
	case reflect.Slice:
		if rv.IsNil() {
			return nil
		}
		out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			assignRedactedValue(out.Index(i), r.redactValueDepth(rv.Index(i).Interface(), depth+1))
		}
		return out.Interface()
	case reflect.Array:
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out[i] = r.redactValueDepth(rv.Index(i).Interface(), depth+1)
		}
		return out
	case reflect.Struct:
		return r.redactStructValue(rv, depth)
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		out := make(map[string]any, rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			keyAny := r.redactValueDepth(iter.Key().Interface(), depth+1)
			keyStr, ok := keyAny.(string)
			if !ok {
				keyStr = r.Text(iter.Key().String())
			}
			out[keyStr] = r.redactValueDepth(iter.Value().Interface(), depth+1)
		}
		return out
	default:
		return rv.Interface()
	}
}

func (r *Redactor) redactStructValue(rv reflect.Value, depth int) any {
	out := reflect.New(rv.Type()).Elem()
	out.Set(rv)
	t := rv.Type()
	for i := 0; i < rv.NumField(); i++ {
		if !t.Field(i).IsExported() {
			continue
		}
		redacted := r.redactValueDepth(rv.Field(i).Interface(), depth+1)
		assignRedactedValue(out.Field(i), redacted)
	}
	return out.Interface()
}

func assignRedactedValue(dst reflect.Value, val any) {
	if !dst.CanSet() {
		return
	}
	if val == nil {
		dst.Set(reflect.Zero(dst.Type()))
		return
	}
	rv := reflect.ValueOf(val)
	if rv.Type().AssignableTo(dst.Type()) {
		dst.Set(rv)
		return
	}
	if rv.Type().ConvertibleTo(dst.Type()) {
		dst.Set(rv.Convert(dst.Type()))
		return
	}
	if dst.Kind() == reflect.Pointer {
		ptr := reflect.New(dst.Type().Elem())
		assignRedactedValue(ptr.Elem(), val)
		dst.Set(ptr)
	}
}

// ScrubParserError chuyển mọi lỗi parser SQL/PostgreSQL (kể cả DETAIL:/CONTEXT:/HINT:/STATEMENT:)
// thành danh mục lỗi cấu trúc an toàn, tuyệt đối không sao chép hằng giá trị SQL nguồn.
func ScrubParserError(engine string, rawErr error) string {
	return SanitizeParseError(engine, rawErr, 0, 0, "")
}

// SanitizeParseError tạo chuỗi chẩn đoán cấu trúc tối thiểu (không rò rỉ DETAIL:/trích đoạn SQL nguồn).
func SanitizeParseError(engine string, rawErr error, line, col int, sqlState string) string {
	if rawErr == nil {
		return ""
	}
	category := classifyParserError(rawErr.Error())
	safeEngine := EncodeText(New().Text(strings.TrimSpace(engine)))
	if safeEngine == "" {
		safeEngine = "parser"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", safeEngine, category)
	if reSQLState.MatchString(sqlState) {
		fmt.Fprintf(&b, " [%s]", sqlState)
	}
	if line > 0 && col > 0 {
		fmt.Fprintf(&b, " at line %d, column %d", line, col)
	} else if line > 0 {
		fmt.Fprintf(&b, " at line %d", line)
	}
	b.WriteString(" (raw SQL token redacted per D8)")
	return New().Text(b.String())
}

func classifyParserError(raw string) string {
	// Cắt bỏ mọi đoạn DETAIL/CONTEXT/HINT/STATEMENT trước khi phân loại.
	head := raw
	for _, marker := range []string{"DETAIL:", "CONTEXT:", "HINT:", "STATEMENT:"} {
		if idx := strings.Index(strings.ToUpper(head), marker); idx >= 0 {
			head = head[:idx]
		}
	}
	lower := strings.ToLower(head)
	switch {
	case strings.Contains(lower, "unterminated quoted string"):
		return "unterminated_string"
	case strings.Contains(lower, "at end of input"):
		return "unexpected_eof"
	case strings.Contains(lower, "syntax error"):
		return "syntax_error"
	case strings.Contains(lower, "invalid input syntax"):
		return "invalid_syntax"
	default:
		return "parse_failure"
	}
}
