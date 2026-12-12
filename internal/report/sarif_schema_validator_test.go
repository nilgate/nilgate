package report_test

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// sarifSchemaDoc kiểm tra JSON đầu ra dựa trên JSON Schema chính thức OASIS SARIF 2.1.0 (offline 100%).
type sarifSchemaDoc struct{ root map[string]any }

func parseSARIFSchema(path string) (*sarifSchemaDoc, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("đọc schema SARIF %s: %w", path, err)
	}
	val, err := decodeJSONUseNumber(raw)
	if err != nil {
		return nil, err
	}
	if obj, ok := val.(map[string]any); ok {
		return &sarifSchemaDoc{root: obj}, nil
	}
	return nil, fmt.Errorf("schema SARIF gốc phải là JSON object")
}

func (d *sarifSchemaDoc) validateJSON(raw []byte) error {
	val, err := decodeJSONUseNumber(raw)
	if err != nil {
		return fmt.Errorf("JSON đầu vào không hợp lệ: %w", err)
	}
	return d.validateNode("$", val, d.root)
}

func (d *sarifSchemaDoc) resolveRef(ref string) (map[string]any, error) {
	for _, prefix := range []string{"#/definitions/", "#/$defs/"} {
		if !strings.HasPrefix(ref, prefix) {
			continue
		}
		defs, _ := d.root[strings.Trim(strings.TrimPrefix(prefix, "#/"), "/")].(map[string]any)
		if target, ok := defs[strings.TrimPrefix(ref, prefix)].(map[string]any); ok {
			return target, nil
		}
		return nil, fmt.Errorf("không tìm thấy %s", ref)
	}
	return nil, fmt.Errorf("không hỗ trợ $ref %q", ref)
}

func (d *sarifSchemaDoc) validateNode(path string, val any, schema map[string]any) error {
	if ref, ok := schema["$ref"].(string); ok {
		target, err := d.resolveRef(ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := d.validateNode(path, val, target); err != nil {
			return err
		}
	}
	if err := validateSARIFType(path, val, schema["type"]); err != nil {
		return err
	}
	if cVal, ok := schema["const"]; ok && !jsonEqual(val, cVal) {
		return fmt.Errorf("%s: giá trị %v không khớp const %v", path, val, cVal)
	}
	if enumList, ok := schema["enum"].([]any); ok && !inEnum(val, enumList) {
		return fmt.Errorf("%s: giá trị %v không nằm trong enum %v", path, val, enumList)
	}
	if err := d.validateCombinators(path, val, schema); err != nil {
		return err
	}
	switch typed := val.(type) {
	case string:
		return validateSARIFString(path, typed, schema)
	case json.Number:
		return validateNumberConstraints(path, typed, schema)
	case []any:
		return d.validateSARIFArray(path, typed, schema)
	case map[string]any:
		return d.validateSARIFObject(path, typed, schema)
	}
	return nil
}

func validateSARIFType(path string, val, rawType any) error {
	switch t := rawType.(type) {
	case nil:
		return nil
	case string:
		return validateType(path, val, t)
	case []any:
		for _, item := range t {
			if name, ok := item.(string); ok && validateType(path, val, name) == nil {
				return nil
			}
		}
		return fmt.Errorf("%s: giá trị %T không khớp kiểu %v", path, val, t)
	default:
		return fmt.Errorf("%s: khai báo type không hợp lệ %T", path, rawType)
	}
}

func (d *sarifSchemaDoc) validateCombinators(path string, val any, schema map[string]any) error {
	if allOf, ok := schema["allOf"].([]any); ok && d.countMatches(path, val, allOf) != len(allOf) {
		return fmt.Errorf("%s: không thỏa đủ toàn bộ nhánh allOf", path)
	}
	if anyOf, ok := schema["anyOf"].([]any); ok && d.countMatches(path, val, anyOf) == 0 {
		return fmt.Errorf("%s: không thỏa bất kỳ nhánh anyOf nào", path)
	}
	if oneOf, ok := schema["oneOf"].([]any); ok && d.countMatches(path, val, oneOf) != 1 {
		return fmt.Errorf("%s: không thỏa duy nhất 1 nhánh oneOf", path)
	}
	if notSub, ok := schema["not"].(map[string]any); ok && d.validateNode(path, val, notSub) == nil {
		return fmt.Errorf("%s: vi phạm ràng buộc not", path)
	}
	return nil
}

func (d *sarifSchemaDoc) countMatches(path string, val any, list []any) int {
	n := 0
	for _, sub := range list {
		if m, ok := sub.(map[string]any); ok && d.validateNode(path, val, m) == nil {
			n++
		}
	}
	return n
}

func validateSARIFString(path, s string, schema map[string]any) error {
	if minLen, ok := numberField(schema, "minLength"); ok && float64(utf8.RuneCountInString(s)) < minLen {
		return fmt.Errorf("%s: chuỗi quá ngắn (minLength=%v)", path, minLen)
	}
	if pat, ok := schema["pattern"].(string); ok {
		if re, err := regexp.Compile(pat); err != nil || !re.MatchString(s) {
			return fmt.Errorf("%s: chuỗi %q không khớp pattern %q", path, s, pat)
		}
	}
	if format, ok := schema["format"].(string); ok {
		return validateSARIFFormat(path, s, format)
	}
	return nil
}

func validateSARIFFormat(path, s, format string) error {
	switch format {
	case "date-time":
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			return fmt.Errorf("%s: chuỗi %q không phải RFC3339 date-time", path, s)
		}
	case "uri":
		u, err := url.Parse(s)
		if hasInvalidURIRune(s) || err != nil || u.Scheme == "" || (u.Host == "" && u.Opaque == "" && u.Path == "") {
			return fmt.Errorf("%s: chuỗi %q không phải URI hợp lệ", path, s)
		}
	case "uri-reference":
		if _, err := url.Parse(s); hasInvalidURIRune(s) || err != nil {
			return fmt.Errorf("%s: URI-reference %q không hợp lệ theo RFC 3986", path, s)
		}
	default:
		return fmt.Errorf("%s: format %q chưa được validator hỗ trợ", path, format)
	}
	return nil
}

func hasInvalidURIRune(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f {
			return true
		}
	}
	return false
}

func (d *sarifSchemaDoc) validateSARIFArray(path string, arr []any, schema map[string]any) error {
	if minItems, ok := numberField(schema, "minItems"); ok && float64(len(arr)) < minItems {
		return fmt.Errorf("%s: mảng có %d phần tử < minItems=%v", path, len(arr), minItems)
	}
	if unique, ok := schema["uniqueItems"].(bool); ok && unique {
		seen := make(map[string]bool, len(arr))
		for i, elem := range arr {
			raw, err := json.Marshal(elem)
			if err != nil || seen[string(raw)] {
				return fmt.Errorf("%s[%d]: phần tử trùng lặp vi phạm uniqueItems", path, i)
			}
			seen[string(raw)] = true
		}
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

func (d *sarifSchemaDoc) validateSARIFObject(path string, obj map[string]any, schema map[string]any) error {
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
		if ps, ok := props[k].(map[string]any); ok {
			if err := d.validateNode(path+"."+k, v, ps); err != nil {
				return err
			}
			continue
		}
		if hasKey(props, k) || !hasAddProps {
			continue
		}
		if apBool, ok := addProps.(bool); ok && !apBool {
			return fmt.Errorf("%s: trường lạ %q bị từ chối bởi additionalProperties: false", path, k)
		}
		if apSchema, ok := addProps.(map[string]any); ok {
			if err := d.validateNode(path+"."+k, v, apSchema); err != nil {
				return err
			}
		}
	}
	return nil
}
