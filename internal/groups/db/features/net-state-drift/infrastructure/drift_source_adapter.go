package infrastructure

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/net-state-drift/domain"
)

const maxDriftFileBytes int64 = 16 << 20

var (
	errDriftInvalidPath = errors.New("đường dẫn tệp không hợp lệ hoặc vượt khỏi gốc kho")
	errDriftUnsafeEntry = errors.New("phát hiện symlink hoặc tệp không thường")
	errDriftFileTooBig  = errors.New("tệp vượt trần kích thước an toàn 16 MiB")
)

// FSDriftSourceAdapter hiện thực application.DriftSourcePort đọc an toàn tệp SQL và snapshot trên working tree.
type FSDriftSourceAdapter struct {
	workDir string
}

var _ application.DriftSourcePort = (*FSDriftSourceAdapter)(nil)

// NewFSDriftSourceAdapter khởi tạo adapter đọc nguồn đối soát cho thư mục kho workDir.
func NewFSDriftSourceAdapter(workDir string) *FSDriftSourceAdapter {
	return &FSDriftSourceAdapter{workDir: workDir}
}

// LoadStepSQLInputs đọc tệp SQL chính và các tệp outOfBandDir rồi chuyển AST libpg_query sang lệnh miền.
func (a *FSDriftSourceAdapter) LoadStepSQLInputs(
	ctx context.Context,
	mainSQLFile string,
	outOfBandFiles []string,
) ([]domain.ClassifiedStatementInput, *application.SQLParseFailure, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	rawMain, err := a.readSafeRepoFile(mainSQLFile)
	if err != nil {
		return nil, nil, err
	}
	oobSources := make([]SQLSourceFile, 0, len(outOfBandFiles))
	for _, oobPath := range outOfBandFiles {
		rawOOB, err := a.readSafeRepoFile(oobPath)
		if err != nil {
			return nil, nil, err
		}
		oobSources = append(oobSources, SQLSourceFile{Path: oobPath, Content: string(rawOOB)})
	}

	merged := MergeSQLAndOutOfBandInputs(
		[]SQLSourceFile{{Path: mainSQLFile, Content: string(rawMain)}},
		oobSources,
	)
	if merged.ParseDiag != nil {
		return nil, &application.SQLParseFailure{
			File:     merged.ParseDiag.File,
			Line:     merged.ParseDiag.Line,
			Column:   merged.ParseDiag.Column,
			Category: string(merged.ParseDiag.Category),
		}, nil
	}
	return merged.Inputs, nil, nil
}

// LoadStepSchemas nạp cặp lược đồ S_prev và S_target cho cả v0 (file snapshot) và v1 (entities đã tái dựng).
func (a *FSDriftSourceAdapter) LoadStepSchemas(
	ctx context.Context,
	spec application.DriftStepSpec,
) (application.StepSchemas, *application.SnapshotLoadFailure, error) {
	if ctx != nil && ctx.Err() != nil {
		return application.StepSchemas{}, nil, ctx.Err()
	}
	if spec.UseV1Entities {
		return loadV1EntitySchemas(spec)
	}
	return a.loadV0FileSchemas(spec)
}

func loadV1EntitySchemas(spec application.DriftStepSpec) (application.StepSchemas, *application.SnapshotLoadFailure, error) {
	if !spec.HasV1SchemaPayload {
		return application.StepSchemas{HasSchemaPayload: false}, nil, nil
	}
	prevModel := domain.NewSchemaModel()
	if len(spec.PrevV1Entities) > 0 {
		mapped, err := MapDrizzleV1EntitiesToSchema(bytesToRawMessages(spec.PrevV1Entities), spec.PrevSnapshotPath)
		if err != nil {
			return application.StepSchemas{}, toSnapshotFailure(err, spec.PrevSnapshotPath), nil
		}
		prevModel = mapped
	}
	targetModel, err := MapDrizzleV1EntitiesToSchema(bytesToRawMessages(spec.TargetV1Entities), spec.TargetSnapshotPath)
	if err != nil {
		return application.StepSchemas{}, toSnapshotFailure(err, spec.TargetSnapshotPath), nil
	}
	return application.StepSchemas{Prev: prevModel, Target: targetModel, HasSchemaPayload: true}, nil, nil
}

func (a *FSDriftSourceAdapter) loadV0FileSchemas(spec application.DriftStepSpec) (application.StepSchemas, *application.SnapshotLoadFailure, error) {
	if strings.TrimSpace(spec.TargetSnapshotPath) == "" {
		return application.StepSchemas{HasSchemaPayload: false}, nil, nil
	}
	rawTarget, err := a.readSafeRepoFile(spec.TargetSnapshotPath)
	if err != nil {
		return application.StepSchemas{}, nil, err
	}
	hasPayload, ok := SnapshotBytesHaveSchemaPayload(rawTarget)
	if !ok {
		return application.StepSchemas{}, &application.SnapshotLoadFailure{
			Kind: string(ErrSnapshotInvalidJSON), File: spec.TargetSnapshotPath,
		}, nil
	}
	if !hasPayload {
		return application.StepSchemas{HasSchemaPayload: false}, nil, nil
	}
	targetModel, err := MapDrizzleSnapshotToSchema(rawTarget, spec.TargetSnapshotPath)
	if err != nil {
		return application.StepSchemas{}, toSnapshotFailure(err, spec.TargetSnapshotPath), nil
	}

	prevModel := domain.NewSchemaModel()
	if strings.TrimSpace(spec.PrevSnapshotPath) != "" {
		rawPrev, err := a.readSafeRepoFile(spec.PrevSnapshotPath)
		if err != nil {
			return application.StepSchemas{}, nil, err
		}
		if prevHas, prevOK := SnapshotBytesHaveSchemaPayload(rawPrev); prevOK && prevHas {
			mappedPrev, err := MapDrizzleSnapshotToSchema(rawPrev, spec.PrevSnapshotPath)
			if err != nil {
				return application.StepSchemas{}, toSnapshotFailure(err, spec.PrevSnapshotPath), nil
			}
			prevModel = mappedPrev
		}
	}
	return application.StepSchemas{Prev: prevModel, Target: targetModel, HasSchemaPayload: true}, nil, nil
}

// SnapshotBytesHaveSchemaPayload kiểm tra tệp snapshot có thực sự mang payload lược đồ ("tables"/"enums" hoặc "ddl"/"delta").
func SnapshotBytesHaveSchemaPayload(raw []byte) (bool, bool) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return false, false
	}
	for _, key := range []string{"tables", "enums", "ddl", "delta"} {
		if _, exists := top[key]; exists {
			return true, true
		}
	}
	return false, true
}

func (a *FSDriftSourceAdapter) readSafeRepoFile(relPath string) ([]byte, error) {
	cleanRel, err := cleanDriftRepoPath(relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(filepath.Join(a.workDir, filepath.FromSlash(cleanRel)))
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errDriftUnsafeEntry
	}
	root, err := os.OpenRoot(a.workDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxDriftFileBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > maxDriftFileBytes {
		return nil, errDriftFileTooBig
	}
	return data, nil
}

func cleanDriftRepoPath(rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.Contains(rel, "\\") || strings.HasPrefix(rel, "/") {
		return "", errDriftInvalidPath
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", errDriftInvalidPath
		}
	}
	cleaned := path.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errDriftInvalidPath
	}
	return cleaned, nil
}

func bytesToRawMessages(rawList [][]byte) []json.RawMessage {
	out := make([]json.RawMessage, len(rawList))
	for i, b := range rawList {
		out[i] = json.RawMessage(b)
	}
	return out
}

func toSnapshotFailure(err error, file string) *application.SnapshotLoadFailure {
	var se *SnapshotMapperError
	if errors.As(err, &se) {
		return &application.SnapshotLoadFailure{Kind: string(se.Kind), File: se.File, Token: se.Token}
	}
	return &application.SnapshotLoadFailure{Kind: string(ErrSnapshotInvalidJSON), File: file}
}
