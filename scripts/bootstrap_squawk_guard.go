package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const maxRedirects = 10

func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("base-url không hợp lệ: %q", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("chỉ chấp nhận https hoặc http loopback cho base-url, nhận %q", raw)
}

func validateRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("vượt quá giới hạn %d lần chuyển hướng HTTP", maxRedirects)
	}
	if len(via) == 0 {
		return validateBaseURL(req.URL.String())
	}
	origin := via[0].URL
	target := req.URL
	if target == nil || target.Host == "" {
		return errors.New("từ chối chuyển hướng tới URL rỗng")
	}
	if origin.Scheme == "https" {
		if target.Scheme != "https" {
			return fmt.Errorf("từ chối hạ cấp chuyển hướng từ https sang %s", target.Scheme)
		}
		if isLocalOrPrivateHost(target.Hostname()) {
			return fmt.Errorf("từ chối chuyển hướng từ https tới địa chỉ nội bộ/loopback %q", target.Hostname())
		}
		return nil
	}
	if origin.Scheme == "http" && isLoopbackHost(origin.Hostname()) {
		if target.Scheme == "http" && isLoopbackHost(target.Hostname()) {
			return nil
		}
		return fmt.Errorf("từ chối chuyển hướng từ http loopback sang %q", target.String())
	}
	return fmt.Errorf("chuyển hướng không hợp lệ từ %q sang %q", origin.String(), target.String())
}

func isLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip := net.ParseIP(lower)
	return ip != nil && ip.IsLoopback()
}

func isLocalOrPrivateHost(host string) bool {
	if isLoopbackHost(host) {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsUnspecified()
}

func ensureSafeDir(dir string) error {
	return ensureSafeDirWithMode(dir, 0o750)
}

func ensureSafeDirWithMode(dir string, mode os.FileMode) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	anchor := resolveTrustedAnchor(absDir)
	if err := inspectDirSegments(anchor, absDir, false); err != nil {
		return err
	}
	if err := os.MkdirAll(absDir, mode); err != nil { // #nosec G301 -- thư mục cục bộ đã kiểm chặn symlink mọi chặng
		return err
	}
	return inspectDirSegments(anchor, absDir, true)
}

func resolveTrustedAnchor(absDir string) string {
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}
	candidates = append(candidates, os.TempDir(), "/tmp")

	best := filepath.VolumeName(absDir) + string(filepath.Separator)
	for _, raw := range candidates {
		for _, cand := range expandAnchorVariants(raw) {
			if isPathWithin(absDir, cand) && len(cand) > len(best) {
				best = cand
			}
		}
	}
	return best
}

func expandAnchorVariants(raw string) []string {
	abs, err := filepath.Abs(raw)
	if err != nil {
		return nil
	}
	abs = filepath.Clean(abs)
	out := []string{abs}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = filepath.Clean(resolved)
		if resolved != abs {
			out = append(out, resolved)
		}
	}
	return out
}

func isPathWithin(target, base string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func inspectDirSegments(anchor, absDir string, mustExist bool) error {
	rel, err := filepath.Rel(anchor, absDir)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	cur := anchor
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if mustExist {
				return fmt.Errorf("thư mục cache không tồn tại sau khi tạo: %s", cur)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("từ chối đường dẫn cache đi qua symlink: %s", cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("thành phần đường dẫn cache không phải thư mục: %s", cur)
		}
	}
	return nil
}

func verifyTargetNotSymlink(targetPath string) error {
	info, err := os.Lstat(targetPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("từ chối ghi đè tệp đích là symlink: %s", targetPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("từ chối ghi đè tệp đích không phải tệp thường: %s", targetPath)
	}
	return nil
}
