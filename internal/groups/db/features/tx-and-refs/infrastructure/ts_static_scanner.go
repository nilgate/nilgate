package infrastructure

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/tx-and-refs/domain"
)

const (
	maxTSScanFileBytes = 1 << 20 // 1 MiB giới hạn dung lượng mỗi tệp TS
	maxTSScanFiles     = 5000
)

var ignoredTSDirs = map[string]bool{
	"node_modules": true, ".git": true, "dist": true, "build": true,
	".next": true, ".turbo": true, "coverage": true, "vendor": true,
	".nuxt": true, ".svelte-kit": true, ".cache": true,
}

// TSSourceFile chứa đường dẫn chuẩn hóa và nội dung văn bản của một tệp TypeScript trong kho.
type TSSourceFile struct {
	Path    string
	Content string
}

// TSScanResult tổng hợp tham chiếu tĩnh và tham chiếu truy vấn động quét được từ mã nguồn TypeScript (0-exec).
type TSScanResult struct {
	StaticRefs       []domain.TSStaticReference
	DynamicRefs      []domain.TSDynamicQueryRef
	ScannedFileCount int
}

// ScanRepoTypeScript quét tĩnh toàn bộ tệp TypeScript trong workDir không chạy node/tsc (BR-025).
func ScanRepoTypeScript(ctx context.Context, workDir string) (TSScanResult, error) {
	if err := ctx.Err(); err != nil {
		return TSScanResult{}, err
	}
	root, err := os.OpenRoot(workDir)
	if err != nil {
		return TSScanResult{}, fmt.Errorf("mở thư mục gốc repo thất bại: %w", err)
	}
	defer func() { _ = root.Close() }()

	var sources []TSSourceFile
	err = filepath.WalkDir(workDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if path != workDir && ignoredTSDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if len(sources) >= maxTSScanFiles || !isScannableTSFile(d.Name()) {
			return nil
		}
		rel, relErr := filepath.Rel(workDir, path)
		if relErr != nil {
			return nil
		}
		content, ok := readSafeTSFile(root, rel)
		if ok {
			sources = append(sources, TSSourceFile{Path: filepath.ToSlash(rel), Content: content})
		}
		return nil
	})
	if err != nil {
		return TSScanResult{}, err
	}
	slices.SortFunc(sources, func(a, b TSSourceFile) int { return cmp.Compare(a.Path, b.Path) })
	return ScanTypeScriptSources(sources), nil
}

// ScanTypeScriptSources quét tĩnh danh sách tệp TypeScript trong bộ nhớ (2 pha: schema Drizzle -> truy vấn & sql.raw).
func ScanTypeScriptSources(files []TSSourceFile) TSScanResult {
	tokenized := make([]tsTokenizedFile, len(files))
	for i, f := range files {
		tokenized[i] = tsTokenizedFile{Path: f.Path, Tokens: lexTypeScript(f.Content)}
	}
	reg, staticRefs := extractDrizzleSchemas(tokenized)
	var dynRefs []domain.TSDynamicQueryRef
	for _, tf := range tokenized {
		sRefs, dRefs := extractFileQueryRefs(tf, reg)
		staticRefs = append(staticRefs, sRefs...)
		dynRefs = append(dynRefs, dRefs...)
	}
	return TSScanResult{
		StaticRefs:       dedupAndSortStaticRefs(staticRefs),
		DynamicRefs:      dedupAndSortDynamicRefs(dynRefs),
		ScannedFileCount: len(files),
	}
}

func isScannableTSFile(name string) bool {
	lower := strings.ToLower(name)
	if strings.HasSuffix(lower, ".d.ts") || strings.HasSuffix(lower, ".d.mts") || strings.HasSuffix(lower, ".d.cts") {
		return false
	}
	return strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".tsx") ||
		strings.HasSuffix(lower, ".mts") || strings.HasSuffix(lower, ".cts")
}

func readSafeTSFile(root *os.Root, rel string) (string, bool) {
	info, err := root.Lstat(rel)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() || info.Size() > maxTSScanFileBytes {
		return "", false
	}
	f, err := root.Open(rel)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxTSScanFileBytes+1))
	if err != nil || len(data) > maxTSScanFileBytes {
		return "", false
	}
	return string(data), true
}

func dedupAndSortStaticRefs(refs []domain.TSStaticReference) []domain.TSStaticReference {
	seen := make(map[string]bool, len(refs))
	out := make([]domain.TSStaticReference, 0, len(refs))
	for _, r := range refs {
		k := r.File + ":" + strconv.Itoa(r.Line) + ":" + strconv.Itoa(r.Column) + ":" + r.TableName + ":" + r.PropertyName
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b domain.TSStaticReference) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), cmp.Compare(a.PropertyName, b.PropertyName))
	})
	return out
}

func dedupAndSortDynamicRefs(refs []domain.TSDynamicQueryRef) []domain.TSDynamicQueryRef {
	seen := make(map[string]bool, len(refs))
	out := make([]domain.TSDynamicQueryRef, 0, len(refs))
	for _, r := range refs {
		k := r.File + ":" + strconv.Itoa(r.Line) + ":" + strconv.Itoa(r.Column) + ":" + r.Construct
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b domain.TSDynamicQueryRef) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), cmp.Compare(a.Construct, b.Construct))
	})
	return out
}
