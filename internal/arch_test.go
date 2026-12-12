package internal_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRepositoryArchitectureAndSizeLimits(t *testing.T) {
	t.Run("toàn bộ mã Go trong kho tuân thủ trần <=250 dòng/tệp, <=60 dòng/hàm và luật tầng Clean Architecture", func(t *testing.T) {
		violations, err := checkRepoArchitecture("..", defaultModulePath)
		if err != nil {
			t.Fatalf("kiểm tra kiến trúc kho thất bại: %v", err)
		}
		if len(violations) > 0 {
			t.Fatalf("phát hiện %d vi phạm kiến trúc/kích thước:\n- %s", len(violations), strings.Join(violations, "\n- "))
		}
	})
}

func TestTC055IntentionalArchitectureViolationsCaught(t *testing.T) {
	t.Run("TC-055: bắt đúng 100% fixture vi phạm tầng, chéo nhóm, sai tên tầng, vượt 250 dòng/tệp, vượt 60 dòng/hàm và FuncLit", func(t *testing.T) {
		tmp := t.TempDir()
		writeValidArchFixtures(t, tmp)
		writeInvalidArchFixtures(t, tmp)

		violations, err := checkRepoArchitecture(tmp, defaultModulePath)
		if err != nil {
			t.Fatalf("chạy checkRepoArchitecture trên fixture thất bại: %v", err)
		}
		joined := strings.Join(violations, "\n")

		// Không được báo giả trên bất kỳ tệp hợp lệ nào.
		for _, okFile := range []string{"good_shared.go", "good_domain.go", "good_app.go", "good_infra.go", "good_pres.go"} {
			if strings.Contains(joined, okFile) {
				t.Fatalf("báo giả vi phạm trên tệp hợp lệ %s:\n%s", okFile, joined)
			}
		}

		for _, tc := range expectedTC055Violations() {
			if !strings.Contains(joined, tc.substr) {
				t.Fatalf("bỏ sót vi phạm %s (kỳ vọng chứa %q), thực tế:\n%s", tc.name, tc.substr, joined)
			}
		}
	})
}

func expectedTC055Violations() []struct{ name, substr string } {
	return []struct{ name, substr string }{
		{"domain_import_infrastructure", `bad_layer.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"`},
		{"domain_import_os_exec", `bad_layer.go: cấm import "os/exec"`},
		{"domain_import_pgparse", `bad_layer.go: cấm import "github.com/nilgate/nilgate/internal/pgparse"`},
		{"domain_test_import_os", `bad_test.go: cấm import "os"`},
		{"application_import_infrastructure", `bad_app.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"`},
		{"application_cross_group_shared", `bad_app.go: cấm import "github.com/nilgate/nilgate/internal/groups/web/shared/foo" (cấm import chéo nhóm`},
		{"application_test_import_infrastructure", `bad_app_test.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"`},
		{"infrastructure_cross_feature", `bad_cross.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/sample/domain" (cấm import chéo feature`},
		{"infrastructure_import_presentation", `bad_cross.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/other/presentation"`},
		{"infrastructure_import_group_root", `bad_cross.go: cấm import "github.com/nilgate/nilgate/internal/groups/db" (cấm import ngược gói gốc nhóm`},
		{"shared_import_features", `bad_shared.go: cấm import "github.com/nilgate/nilgate/internal/groups/db/features/sample/domain"`},
		{"invalid_layer_folder", `features/sample/utils/bad.go: vi phạm cấu trúc 4 tầng Clean Architecture`},
		{"file_over_250_lines", `over_file_limit.go: vượt trần kích thước tệp (251 > 250 dòng)`},
		{"func_over_60_lines", `over_func_limit.go: hàm TooLongFunc vượt trần (61 > 60 dòng)`},
		{"funclit_over_60_lines", `over_funclit_limit.go: hàm ẩn danh tại dòng 3 vượt trần (61 > 60 dòng)`},
	}
}

func writeValidArchFixtures(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"internal/groups/db/shared/catalogmodel/good_shared.go": "package catalogmodel\n\ntype Good struct{ Name string }\n",
		"internal/groups/db/features/sample/domain/good_domain.go": `package domain

import "github.com/nilgate/nilgate/internal/groups/db/shared/catalogmodel"

func Keep(g catalogmodel.Good) string { return g.Name }
`,
		"internal/groups/db/features/sample/application/good_app.go": `package application

import "github.com/nilgate/nilgate/internal/groups/db/features/sample/domain"

var _ = domain.Keep
`,
		"internal/groups/db/features/sample/infrastructure/good_infra.go": `package infrastructure

import "github.com/nilgate/nilgate/internal/groups/db/features/sample/application"

var _ = application.Keep
`,
		"internal/groups/db/features/sample/presentation/good_pres.go": `package presentation

import (
	"github.com/nilgate/nilgate/internal/groups/db/features/sample/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"
)

var _, _ = application.Keep, infrastructure.Keep
`,
	}
	for rel, content := range files {
		writeFixtureFile(t, root, rel, content)
	}
}

func writeInvalidArchFixtures(t *testing.T, root string) {
	t.Helper()
	files := map[string]string{
		"internal/groups/db/features/sample/domain/bad_layer.go": `package domain

import (
	_ "os/exec"
	_ "github.com/nilgate/nilgate/internal/pgparse"
	_ "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"
)
`,
		"internal/groups/db/features/sample/domain/bad_test.go": `package domain

import (
	_ "os"
	"testing"
)

func TestDummy(t *testing.T) {}
`,
		"internal/groups/db/features/sample/application/bad_app.go": `package application

import (
	_ "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"
	_ "github.com/nilgate/nilgate/internal/groups/web/shared/foo"
)
`,
		"internal/groups/db/features/sample/application/bad_app_test.go": `package application

import (
	_ "github.com/nilgate/nilgate/internal/groups/db/features/sample/infrastructure"
	"testing"
)

func TestBadApp(t *testing.T) {}
`,
		"internal/groups/db/features/other/infrastructure/bad_cross.go": `package infrastructure

import (
	_ "github.com/nilgate/nilgate/internal/groups/db"
	_ "github.com/nilgate/nilgate/internal/groups/db/features/sample/domain"
	_ "github.com/nilgate/nilgate/internal/groups/db/features/other/presentation"
)
`,
		"internal/groups/db/shared/bad_shared.go": `package shared

import _ "github.com/nilgate/nilgate/internal/groups/db/features/sample/domain"
`,
		"internal/groups/db/features/sample/utils/bad.go": "package utils\n\nfunc Bad() {}\n",
		"internal/groups/db/over_file_limit.go":           buildLinesFixture("package db\n", 251),
		"internal/groups/db/over_func_limit.go":           buildLongFuncFixture(61),
		"internal/groups/db/over_funclit_limit.go":        buildLongFuncLitFixture(61),
	}
	for rel, content := range files {
		writeFixtureFile(t, root, rel, content)
	}
}

func buildLinesFixture(header string, totalLines int) string {
	var b strings.Builder
	b.WriteString(header)
	for i := 2; i <= totalLines; i++ {
		fmt.Fprintf(&b, "// dòng phụ trợ %d\n", i)
	}
	return b.String()
}

func buildLongFuncFixture(funcLines int) string {
	var b strings.Builder
	b.WriteString("package db\n\nfunc TooLongFunc() int {\n\tsum := 0\n")
	for i := 0; i < funcLines-4; i++ {
		b.WriteString("\tsum++\n")
	}
	b.WriteString("\treturn sum\n}\n")
	return b.String()
}

func buildLongFuncLitFixture(funcLines int) string {
	var b strings.Builder
	b.WriteString("package db\n\nvar TooLongClosure = func() int {\n\tsum := 0\n")
	for i := 0; i < funcLines-4; i++ {
		b.WriteString("\tsum++\n")
	}
	b.WriteString("\treturn sum\n}\n")
	return b.String()
}

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("tạo thư mục %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("ghi tệp %s: %v", full, err)
	}
}
