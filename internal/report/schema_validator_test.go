package report_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const draft202012URI = "https://json-schema.org/draft/2020-12/schema"

// schemaDoc giữ gốc JSON Schema Draft 2020-12 để phân giải $ref nội bộ (#/$defs/...).
type schemaDoc struct{ root map[string]any }

func parseSchemaDoc(raw []byte) (*schemaDoc, error) {
	val, err := decodeJSONUseNumber(raw)
	if err != nil {
		return nil, err
	}
	if obj, ok := val.(map[string]any); ok {
		return &schemaDoc{root: obj}, nil
	}
	return nil, fmt.Errorf("schema gốc phải là JSON object")
}

func decodeJSONUseNumber(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("dư dữ liệu sau JSON gốc")
	}
	return v, nil
}

func (d *schemaDoc) validateJSON(raw []byte) error {
	val, err := decodeJSONUseNumber(raw)
	if err != nil {
		return fmt.Errorf("JSON đầu vào không hợp lệ: %w", err)
	}
	return d.validateNode("$", val, d.root)
}

func (d *schemaDoc) resolveRef(ref string) (map[string]any, error) {
	if !strings.HasPrefix(ref, "#/$defs/") {
		return nil, fmt.Errorf("không hỗ trợ $ref %q", ref)
	}
	defs, _ := d.root["$defs"].(map[string]any)
	target, ok := defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("không tìm thấy %s", ref)
	}
	return target, nil
}

func (d *schemaDoc) validateNode(path string, val any, schema map[string]any) error {
	if ref, ok := schema["$ref"].(string); ok {
		target, err := d.resolveRef(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := d.validateNode(path, val, target); err != nil {
			return err
		}
	}
	if typ, ok := schema["type"].(string); ok {
		if err := validateType(path, val, typ); err != nil {
			return err
		}
	}
	if cVal, hasConst := schema["const"]; hasConst && !jsonEqual(val, cVal) {
		return fmt.Errorf("%s: giá trị %v không khớp const %v", path, val, cVal)
	}
	if enumList, ok := schema["enum"].([]any); ok && !inEnum(val, enumList) {
		return fmt.Errorf("%s: giá trị %v không nằm trong enum %v", path, val, enumList)
	}
	switch typed := val.(type) {
	case string:
		return validateStringConstraints(path, typed, schema)
	case json.Number:
		return validateNumberConstraints(path, typed, schema)
	case []any:
		return d.validateArrayConstraints(path, typed, schema)
	case map[string]any:
		return d.validateObjectConstraints(path, typed, schema)
	default:
		return nil
	}
}

func validateType(path string, val any, want string) error {
	var ok bool
	switch want {
	case "object":
		_, ok = val.(map[string]any)
	case "array":
		_, ok = val.([]any)
	case "string":
		_, ok = val.(string)
	case "boolean":
		_, ok = val.(bool)
	case "integer":
		num, isNum := val.(json.Number)
		ok = isNum && isJSONInteger(num)
	case "number":
		_, ok = val.(json.Number)
	case "null":
		ok = val == nil
	default:
		return fmt.Errorf("%s: kiểu schema không hỗ trợ %q", path, want)
	}
	if !ok {
		return fmt.Errorf("%s: kỳ vọng %s, nhận %T (%v)", path, want, val, val)
	}
	return nil
}

func validateStringConstraints(path, s string, schema map[string]any) error {
	if minLen, ok := numberField(schema, "minLength"); ok && float64(utf8.RuneCountInString(s)) < minLen {
		return fmt.Errorf("%s: chuỗi quá ngắn (minLength=%v)", path, minLen)
	}
	if pat, ok := schema["pattern"].(string); ok {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("%s: pattern %q không hợp lệ: %w", path, pat, err)
		}
		if !re.MatchString(s) {
			return fmt.Errorf("%s: chuỗi %q không khớp pattern %q", path, s, pat)
		}
	}
	if format, ok := schema["format"].(string); ok {
		if format != "date-time" {
			return fmt.Errorf("%s: format %q chưa được validator hỗ trợ", path, format)
		}
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			return fmt.Errorf("%s: chuỗi %q không phải RFC3339 date-time", path, s)
		}
	}
	return nil
}

func validateNumberConstraints(path string, num json.Number, schema map[string]any) error {
	f, err := num.Float64()
	if err != nil {
		return fmt.Errorf("%s: số %q không hợp lệ", path, num.String())
	}
	if v, ok := numberField(schema, "minimum"); ok && f < v {
		return fmt.Errorf("%s: %v < minimum %v", path, f, v)
	}
	if v, ok := numberField(schema, "maximum"); ok && f > v {
		return fmt.Errorf("%s: %v > maximum %v", path, f, v)
	}
	return nil
}

func (d *schemaDoc) validateArrayConstraints(path string, arr []any, schema map[string]any) error {
	if minItems, ok := numberField(schema, "minItems"); ok && float64(len(arr)) < minItems {
		return fmt.Errorf("%s: mảng có %d phần tử, nhỏ hơn minItems=%v", path, len(arr), minItems)
	}
	if itemSchema, ok := schema["items"].(map[string]any); ok {
		for i, elem := range arr {
			if err := d.validateNode(fmt.Sprintf("%s[%d]", path, i), elem, itemSchema); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *schemaDoc) validateObjectConstraints(path string, obj map[string]any, schema map[string]any) error {
	if reqs, ok := schema["required"].([]any); ok {
		for _, r := range reqs {
			if key := r.(string); !hasKey(obj, key) {
				return fmt.Errorf("%s: thiếu trường bắt buộc %q", path, key)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	addProps, hasAddProps := schema["additionalProperties"]
	for k, v := range obj {
		if propSchema, defined := props[k].(map[string]any); defined {
			if err := d.validateNode(path+"."+k, v, propSchema); err != nil {
				return err
			}
			continue
		}
		if hasKey(props, k) || !hasAddProps {
			continue
		}
		switch ap := addProps.(type) {
		case bool:
			if !ap {
				return fmt.Errorf("%s: trường lạ %q bị từ chối bởi additionalProperties: false", path, k)
			}
		case map[string]any:
			if err := d.validateNode(path+"."+k, v, ap); err != nil {
				return err
			}
		}
	}
	return nil
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func isJSONInteger(n json.Number) bool {
	if _, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
		return true
	}
	f, err := n.Float64()
	return err == nil && math.Trunc(f) == f && !math.IsInf(f, 0) && !math.IsNaN(f)
}

func numberField(schema map[string]any, key string) (float64, bool) {
	if num, ok := schema[key].(json.Number); ok {
		f, err := num.Float64()
		return f, err == nil
	}
	return 0, false
}

func inEnum(val any, list []any) bool {
	for _, item := range list {
		if jsonEqual(val, item) {
			return true
		}
	}
	return false
}

func jsonEqual(a, b any) bool {
	na, okA := a.(json.Number)
	nb, okB := b.(json.Number)
	if okA && okB {
		fa, errA := na.Float64()
		fb, errB := nb.Float64()
		return errA == nil && errB == nil && fa == fb
	}
	return fmt.Sprintf("%T:%v", a, a) == fmt.Sprintf("%T:%v", b, b)
}
