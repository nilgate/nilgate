package domain

import "fmt"

// HistoryChangeOp biểu diễn trạng thái thay đổi tệp trong cây Git (tách biệt hoàn toàn khỏi internal/gitdiff).
type HistoryChangeOp string

const (
	ChangeAdded       HistoryChangeOp = "A"
	ChangeCopied      HistoryChangeOp = "C"
	ChangeModified    HistoryChangeOp = "M"
	ChangeRenamed     HistoryChangeOp = "R"
	ChangeDeleted     HistoryChangeOp = "D"
	ChangeTypeChanged HistoryChangeOp = "T"
)

// HistoryFileChange mô tả một sự kiện thay đổi tệp thuần khiết truyền từ tầng application xuống domain.
type HistoryFileChange struct {
	Op      HistoryChangeOp
	Path    string
	OldPath string
}

// HistoryViolationKind phân loại vi phạm tính bất biến lịch sử baseline (ánh xạ NG-DB-DRZ-004 ở presentation).
type HistoryViolationKind string

const (
	HistoryViolationDeleted          HistoryViolationKind = "history_deleted"
	HistoryViolationRenamed          HistoryViolationKind = "history_renamed"
	HistoryViolationModified         HistoryViolationKind = "history_modified"
	HistoryViolationTypeChanged      HistoryViolationKind = "history_type_changed"
	HistoryViolationMetadataTampered HistoryViolationKind = "history_metadata_tampered"
)

// HistoryViolation mô tả một vi phạm bất biến lịch sử baseline (0% literal SQL).
type HistoryViolation struct {
	Kind         HistoryViolationKind
	ArtifactFile string
	NewPath      string
	ArtifactID   string
	Tag          string
	Detail       string
}

// HistoryGuardInput gom trạng thái baseline, trạng thái hiện tại, danh sách đổi tệp và tệp đã được duyệt ngoại lệ.
type HistoryGuardInput struct {
	JournalPath          string
	Baseline             []MigrationArtifact
	Current              []MigrationArtifact
	BaselineTrackedFiles []string
	Changes              []HistoryFileChange
	ApprovedFiles        map[string]bool
}

type baselineFileMeta struct {
	hash string
	id   string
	tag  string
}

type historyContext struct {
	baseFiles     map[string]baselineFileMeta
	curHashByPath map[string]string
	curByTag      map[string]MigrationArtifact
	curBySQL      map[string]MigrationArtifact
	curBySnap     map[string]MigrationArtifact
	curByID       map[string]MigrationArtifact
	curByIdx      map[int]MigrationArtifact
}

// CheckHistoryImmutability kiểm tra tính bất biến lịch sử baseline theo BR-057 / SPEC-006 (0 IO).
func CheckHistoryImmutability(in HistoryGuardInput) []HistoryViolation {
	ctx := buildHistoryContext(in)
	handled := make(map[string]bool)
	violations := evaluateHistoryChanges(in, ctx, handled)
	violations = append(violations, evaluateBaselineArtifacts(in, ctx, handled)...)
	return dedupeAndSortHistoryViolations(violations)
}

func buildHistoryContext(in HistoryGuardInput) historyContext {
	ctx := historyContext{
		baseFiles:     make(map[string]baselineFileMeta, len(in.Baseline)*2+len(in.BaselineTrackedFiles)+1),
		curHashByPath: make(map[string]string, len(in.Current)*2),
		curByTag:      make(map[string]MigrationArtifact, len(in.Current)),
		curBySQL:      make(map[string]MigrationArtifact, len(in.Current)),
		curBySnap:     make(map[string]MigrationArtifact, len(in.Current)),
		curByID:       make(map[string]MigrationArtifact, len(in.Current)),
		curByIdx:      make(map[int]MigrationArtifact, len(in.Current)),
	}
	for _, f := range in.BaselineTrackedFiles {
		if f != "" {
			ctx.baseFiles[f] = baselineFileMeta{}
		}
	}
	for _, b := range in.Baseline {
		if b.HasSQL && b.SQLPath != "" {
			ctx.baseFiles[b.SQLPath] = baselineFileMeta{hash: b.SQLContentHash, id: b.ID, tag: b.Tag}
		}
		if b.HasSnapshot && b.SnapshotPath != "" {
			ctx.baseFiles[b.SnapshotPath] = baselineFileMeta{hash: b.SnapshotContentHash, id: b.ID, tag: b.Tag}
		}
	}
	indexCurrentArtifacts(in.Current, &ctx)
	return ctx
}

func indexCurrentArtifacts(current []MigrationArtifact, ctx *historyContext) {
	for _, c := range current {
		if c.HasSQL && c.SQLPath != "" && c.SQLContentHash != "" {
			ctx.curHashByPath[c.SQLPath] = c.SQLContentHash
		}
		if c.HasSnapshot && c.SnapshotPath != "" && c.SnapshotContentHash != "" {
			ctx.curHashByPath[c.SnapshotPath] = c.SnapshotContentHash
		}
		if c.Tag != "" {
			ctx.curByTag[c.Tag] = c
		}
		if c.SQLPath != "" {
			ctx.curBySQL[c.SQLPath] = c
		}
		if c.SnapshotPath != "" {
			ctx.curBySnap[c.SnapshotPath] = c
		}
		if c.ID != "" {
			ctx.curByID[c.ID] = c
		}
		if c.InJournal {
			ctx.curByIdx[c.Idx] = c
		}
	}
}

func evaluateHistoryChanges(in HistoryGuardInput, ctx historyContext, handled map[string]bool) []HistoryViolation {
	var violations []HistoryViolation
	for _, ch := range in.Changes {
		if v, ok := evaluateSingleHistoryChange(in, ctx, handled, ch); ok {
			violations = append(violations, v)
		}
	}
	return violations
}

func evaluateSingleHistoryChange(in HistoryGuardInput, ctx historyContext, handled map[string]bool, ch HistoryFileChange) (HistoryViolation, bool) {
	if ch.Op == ChangeAdded || ch.Op == ChangeCopied {
		return HistoryViolation{}, false
	}
	basePath := ch.Path
	if ch.Op == ChangeRenamed && ch.OldPath != "" {
		basePath = ch.OldPath
	}
	if basePath == "" || in.ApprovedFiles[basePath] {
		return HistoryViolation{}, false
	}
	isJournal := in.JournalPath != "" && basePath == in.JournalPath
	meta, isTracked := ctx.baseFiles[basePath]
	if !isJournal && !isTracked {
		return HistoryViolation{}, false
	}
	switch ch.Op {
	case ChangeRenamed:
		handled[basePath] = true
		return HistoryViolation{
			Kind: HistoryViolationRenamed, ArtifactFile: basePath, NewPath: ch.Path, ArtifactID: meta.id, Tag: meta.tag,
			Detail: fmt.Sprintf("tệp lịch sử baseline bị đổi tên sang %q", ch.Path),
		}, true
	case ChangeDeleted:
		handled[basePath] = true
		return HistoryViolation{
			Kind: HistoryViolationDeleted, ArtifactFile: basePath, ArtifactID: meta.id, Tag: meta.tag,
			Detail: "tệp lịch sử baseline bị xóa",
		}, true
	case ChangeTypeChanged:
		handled[basePath] = true
		return HistoryViolation{
			Kind: HistoryViolationTypeChanged, ArtifactFile: basePath, ArtifactID: meta.id, Tag: meta.tag,
			Detail: "tệp lịch sử baseline bị thay đổi loại tệp (ví dụ chuyển sang symlink)",
		}, true
	case ChangeModified:
		if isJournal {
			return HistoryViolation{}, false
		}
		handled[basePath] = true
		curHash := ctx.curHashByPath[basePath]
		if meta.hash != "" && curHash != "" && meta.hash == curHash {
			return HistoryViolation{}, false
		}
		return HistoryViolation{
			Kind: HistoryViolationModified, ArtifactFile: basePath, ArtifactID: meta.id, Tag: meta.tag,
			Detail: "nội dung tệp lịch sử baseline đã bị sửa đổi (lệch mã băm chuẩn hóa)",
		}, true
	default:
		return HistoryViolation{}, false
	}
}
