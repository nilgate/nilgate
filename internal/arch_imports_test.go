package internal_test

import (
	"fmt"
	"strings"
)

var (
	domainBannedPackages = []string{
		"os",
		"net",
		"syscall",
		"io/fs",
		"io/ioutil",
		"path/filepath",
		"database/sql",
		"plugin",
		"github.com/jackc/pgx",
		"github.com/tetratelabs/wazero",
		"github.com/wasilibs/go-pgquery",
	}
	driverBannedPackages = []string{
		"os/exec",
		"database/sql",
		"github.com/jackc/pgx",
		"github.com/tetratelabs/wazero",
		"github.com/wasilibs/go-pgquery",
	}
	domainBannedInternalPackages = []string{
		"internal/config",
		"internal/gitdiff",
		"internal/engine",
		"internal/pgparse",
	}
)

func validateLayerImport(ctx layerContext, impPath, modulePath string) string {
	if matchesPkgPrefix(impPath, modulePath+"/cmd") {
		return "cấm phụ thuộc ngược vào cmd/"
	}
	if ctx.kind == "shared" {
		return validateSharedImport(ctx, impPath, modulePath)
	}
	return validateFeatureLayerImport(ctx, impPath, modulePath)
}

func validateSharedImport(ctx layerContext, impPath, modulePath string) string {
	if hasAnyPkgPrefix(impPath, driverBannedPackages) || matchesPkgPrefix(impPath, modulePath+"/internal/pgparse") {
		return "shared cấm import driver/exec/pgparse ngoại vi"
	}
	rel, ok := trimModulePrefix(impPath, modulePath)
	if !ok {
		return ""
	}
	parts := strings.Split(rel, "/")
	if len(parts) < 3 || parts[0] != "internal" || parts[1] != "groups" {
		return ""
	}
	if parts[2] != ctx.group {
		return fmt.Sprintf("shared cấm import chéo nhóm %s -> %s", ctx.group, parts[2])
	}
	if len(parts) == 3 {
		return fmt.Sprintf("shared cấm import ngược gói gốc nhóm internal/groups/%s", ctx.group)
	}
	if parts[3] == "features" {
		return "shared cấm import ngược vào features/"
	}
	if parts[3] != "shared" {
		return "shared chỉ được import nội bộ shared/ trong cùng nhóm"
	}
	return ""
}

func validateFeatureLayerImport(ctx layerContext, impPath, modulePath string) string {
	if ctx.layer == "domain" {
		if hasAnyPkgPrefix(impPath, domainBannedPackages) {
			return "domain cấm import IO/hệ thống/driver"
		}
		for _, corePkg := range domainBannedInternalPackages {
			if matchesPkgPrefix(impPath, modulePath+"/"+corePkg) {
				return "domain cấm phụ thuộc vào " + corePkg
			}
		}
	}
	if ctx.layer == "application" {
		if hasAnyPkgPrefix(impPath, driverBannedPackages) || matchesPkgPrefix(impPath, modulePath+"/internal/pgparse") {
			return "application cấm import driver/exec/pgparse trực tiếp"
		}
	}
	rel, ok := trimModulePrefix(impPath, modulePath)
	if !ok {
		return ""
	}
	return validateInternalGroupImport(ctx, rel)
}

func validateInternalGroupImport(ctx layerContext, relImp string) string {
	parts := strings.Split(relImp, "/")
	if len(parts) < 3 || parts[0] != "internal" || parts[1] != "groups" {
		return ""
	}
	if parts[2] != ctx.group {
		return fmt.Sprintf("cấm import chéo nhóm %s -> %s", ctx.group, parts[2])
	}
	if len(parts) == 3 {
		return fmt.Sprintf("cấm import ngược gói gốc nhóm internal/groups/%s", ctx.group)
	}
	switch parts[3] {
	case "shared":
		return ""
	case "features":
		if len(parts) >= 5 && parts[4] != ctx.feature {
			return fmt.Sprintf("cấm import chéo feature %s -> %s", ctx.feature, parts[4])
		}
		if len(parts) < 6 {
			return "cấm import gói feature không thuộc 4 tầng hợp lệ"
		}
		if isForbiddenSameFeatureLayer(ctx.layer, parts[5]) {
			return fmt.Sprintf("cấm import ngược tầng %s -> %s", ctx.layer, parts[5])
		}
		return ""
	default:
		return "cấm import thư mục ngoài cấu trúc shared/ và features/"
	}
}

func isForbiddenSameFeatureLayer(fromLayer, toLayer string) bool {
	if !isValidLayerName(toLayer) {
		return true
	}
	switch fromLayer {
	case "domain":
		return toLayer != "domain"
	case "application":
		return toLayer == "infrastructure" || toLayer == "presentation"
	case "infrastructure":
		return toLayer == "presentation"
	case "presentation":
		return false
	default:
		return true
	}
}

func trimModulePrefix(impPath, modulePath string) (string, bool) {
	return strings.CutPrefix(impPath, modulePath+"/")
}

func hasAnyPkgPrefix(impPath string, prefixes []string) bool {
	for _, p := range prefixes {
		if matchesPkgPrefix(impPath, p) {
			return true
		}
	}
	return false
}

func matchesPkgPrefix(impPath, prefix string) bool {
	return impPath == prefix || strings.HasPrefix(impPath, prefix+"/")
}
