package internal_test

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxFileLines      = 250
	maxFuncLines      = 60
	defaultModulePath = "github.com/nilgate/nilgate"
)

var skippedDirs = map[string]bool{
	"vendor":       true,
	"testdata":     true,
	"node_modules": true,
	"action":       true,
}

// layerContext mô tả vị trí tầng Clean Architecture của một tệp thuộc internal/groups/<group>/.
type layerContext struct {
	group   string
	kind    string // "feature" hoặc "shared"
	feature string
	layer   string // domain, application, infrastructure, presentation
}

// checkRepoArchitecture duyệt AST toàn bộ mã Go trong rootDir để kiểm kích thước và luật tầng 4 lớp.
func checkRepoArchitecture(rootDir, modulePath string) ([]string, error) {
	var violations []string
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != rootDir && (strings.HasPrefix(d.Name(), ".") || skippedDirs[d.Name()]) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") || !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return err
		}
		fileViolations, err := checkGoFile(path, filepath.ToSlash(rel), modulePath)
		if err != nil {
			return err
		}
		violations = append(violations, fileViolations...)
		return nil
	})
	return violations, err
}

func checkGoFile(absPath, relPath, modulePath string) ([]string, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	var violations []string
	if lineCount := countFileLines(raw); lineCount > maxFileLines {
		violations = append(violations, fmt.Sprintf("%s: vượt trần kích thước tệp (%d > %d dòng)", relPath, lineCount, maxFileLines))
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, absPath, raw, 0)
	if err != nil {
		return nil, fmt.Errorf("không thể phân tích AST %s: %w", relPath, err)
	}
	violations = append(violations, checkFuncLengths(fset, file, relPath)...)

	ctx, tracked, structErr := classifyGroupLayer(relPath)
	if structErr != "" {
		violations = append(violations, structErr)
		return violations, nil
	}
	if !tracked {
		return violations, nil
	}
	for _, impSpec := range file.Imports {
		impPath, err := strconv.Unquote(impSpec.Path.Value)
		if err != nil {
			continue
		}
		if reason := validateLayerImport(ctx, impPath, modulePath); reason != "" {
			violations = append(violations, fmt.Sprintf("%s: cấm import %q (%s)", relPath, impPath, reason))
		}
	}
	return violations, nil
}

func checkFuncLengths(fset *token.FileSet, file *ast.File, relPath string) []string {
	var violations []string
	ast.Inspect(file, func(node ast.Node) bool {
		switch fn := node.(type) {
		case *ast.FuncDecl:
			span := fset.Position(fn.End()).Line - fset.Position(fn.Pos()).Line + 1
			if span > maxFuncLines {
				violations = append(violations, fmt.Sprintf("%s: hàm %s vượt trần (%d > %d dòng)", relPath, fn.Name.Name, span, maxFuncLines))
			}
		case *ast.FuncLit:
			start := fset.Position(fn.Pos()).Line
			span := fset.Position(fn.End()).Line - start + 1
			if span > maxFuncLines {
				violations = append(violations, fmt.Sprintf("%s: hàm ẩn danh tại dòng %d vượt trần (%d > %d dòng)", relPath, start, span, maxFuncLines))
			}
		}
		return true
	})
	return violations
}

func countFileLines(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	n := bytes.Count(raw, []byte{'\n'})
	if raw[len(raw)-1] != '\n' {
		n++
	}
	return n
}

func classifyGroupLayer(relPath string) (layerContext, bool, string) {
	parts := strings.Split(relPath, "/")
	if len(parts) < 3 || parts[0] != "internal" || parts[1] != "groups" {
		return layerContext{}, false, ""
	}
	// Tệp đặt trực tiếp ở gốc nhóm internal/groups/<group>/*.go (ví dụ plugin.go) là lớp lắp ráp mỏng hợp lệ.
	if len(parts) == 4 {
		return layerContext{}, false, ""
	}
	if len(parts) < 4 {
		return layerContext{}, false, fmt.Sprintf("%s: không được đặt tệp trực tiếp trong internal/groups/", relPath)
	}
	group := parts[2]
	switch parts[3] {
	case "shared":
		return layerContext{group: group, kind: "shared"}, true, ""
	case "features":
		if len(parts) >= 7 && isValidLayerName(parts[5]) {
			return layerContext{group: group, kind: "feature", feature: parts[4], layer: parts[5]}, true, ""
		}
		return layerContext{}, false, fmt.Sprintf("%s: vi phạm cấu trúc 4 tầng Clean Architecture (bắt buộc dưới features/<feature>/{domain,application,infrastructure,presentation}/)", relPath)
	default:
		return layerContext{}, false, fmt.Sprintf("%s: thư mục %q dưới internal/groups/%s/ vi phạm cấu trúc (chỉ cho phép gốc nhóm, shared/ hoặc features/)", relPath, parts[3], group)
	}
}

func isValidLayerName(name string) bool {
	switch name {
	case "domain", "application", "infrastructure", "presentation":
		return true
	default:
		return false
	}
}
