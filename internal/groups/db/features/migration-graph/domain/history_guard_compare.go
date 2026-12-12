package domain

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

func evaluateBaselineArtifacts(in HistoryGuardInput, ctx historyContext, handled map[string]bool) []HistoryViolation {
	var violations []HistoryViolation
	for _, base := range in.Baseline {
		if base.HasSQL && base.SQLPath != "" && !handled[base.SQLPath] && !in.ApprovedFiles[base.SQLPath] {
			curSQL, ok := ctx.curBySQL[base.SQLPath]
			if v, bad := checkArtifactFileDelta(base.SQLPath, base.SQLContentHash, curSQL.HasSQL, curSQL.SQLContentHash, ok, base.Tag, base.ID); bad {
				violations = append(violations, v)
			}
		}
		if base.HasSnapshot && base.SnapshotPath != "" && !handled[base.SnapshotPath] && !in.ApprovedFiles[base.SnapshotPath] {
			curSnap, ok := ctx.curBySnap[base.SnapshotPath]
			if v, bad := checkArtifactFileDelta(base.SnapshotPath, base.SnapshotContentHash, curSnap.HasSnapshot, curSnap.SnapshotContentHash, ok, base.Tag, base.ID); bad {
				violations = append(violations, v)
			}
		}
		if !base.InJournal || (in.JournalPath != "" && (handled[in.JournalPath] || in.ApprovedFiles[in.JournalPath])) {
			continue
		}
		cur, found := matchCurrentArtifact(base, ctx)
		if v, bad := checkJournalEntryTamper(in.JournalPath, base, cur, found); bad {
			violations = append(violations, v)
		}
	}
	return violations
}

func checkArtifactFileDelta(path, baseHash string, curHas bool, curHash string, curFound bool, tag, id string) (HistoryViolation, bool) {
	if !curFound || !curHas {
		return HistoryViolation{
			Kind: HistoryViolationDeleted, ArtifactFile: path, ArtifactID: id, Tag: tag,
			Detail: "tệp lịch sử baseline không còn tồn tại ở trạng thái hiện tại",
		}, true
	}
	if baseHash != "" && curHash != "" && baseHash != curHash {
		return HistoryViolation{
			Kind: HistoryViolationModified, ArtifactFile: path, ArtifactID: id, Tag: tag,
			Detail: "mã băm nội dung tệp lịch sử baseline bị thay đổi so với gốc",
		}, true
	}
	return HistoryViolation{}, false
}

func matchCurrentArtifact(base MigrationArtifact, ctx historyContext) (MigrationArtifact, bool) {
	if base.Tag != "" {
		if cur, ok := ctx.curByTag[base.Tag]; ok {
			return cur, true
		}
	}
	if base.SQLPath != "" {
		if cur, ok := ctx.curBySQL[base.SQLPath]; ok {
			return cur, true
		}
	}
	if base.SnapshotPath != "" {
		if cur, ok := ctx.curBySnap[base.SnapshotPath]; ok {
			return cur, true
		}
	}
	if base.ID != "" {
		if cur, ok := ctx.curByID[base.ID]; ok {
			return cur, true
		}
	}
	if cur, ok := ctx.curByIdx[base.Idx]; ok {
		return cur, true
	}
	return MigrationArtifact{}, false
}

func checkJournalEntryTamper(journalPath string, base, cur MigrationArtifact, found bool) (HistoryViolation, bool) {
	file := journalPath
	if file == "" {
		file = artifactDisplayFile(base)
	}
	if !found || !cur.InJournal {
		return HistoryViolation{
			Kind: HistoryViolationMetadataTampered, ArtifactFile: file, ArtifactID: base.ID, Tag: base.Tag,
			Detail: fmt.Sprintf("mục lịch sử %q (idx=%d) đã bị xóa khỏi _journal.json", base.Tag, base.Idx),
		}, true
	}
	var changed []string
	if cur.Idx != base.Idx {
		changed = append(changed, "idx")
	}
	if base.Tag != "" && cur.Tag != base.Tag {
		changed = append(changed, "tag")
	}
	if base.When != 0 && cur.When != base.When {
		changed = append(changed, "when")
	}
	if base.ID != "" && cur.ID != base.ID {
		changed = append(changed, "id")
	}
	if !slices.Equal(base.PrevIDs, cur.PrevIDs) {
		changed = append(changed, "prevIds")
	}
	if len(changed) == 0 {
		return HistoryViolation{}, false
	}
	return HistoryViolation{
		Kind: HistoryViolationMetadataTampered, ArtifactFile: file, ArtifactID: base.ID, Tag: base.Tag,
		Detail: fmt.Sprintf("siêu dữ liệu lịch sử của %q bị sửa đổi (%s)", base.Tag, strings.Join(changed, ", ")),
	}, true
}

func dedupeAndSortHistoryViolations(vs []HistoryViolation) []HistoryViolation {
	if len(vs) == 0 {
		return []HistoryViolation{}
	}
	slices.SortFunc(vs, func(a, b HistoryViolation) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ArtifactFile, b.ArtifactFile); c != 0 {
			return c
		}
		if c := cmp.Compare(a.NewPath, b.NewPath); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Tag, b.Tag); c != 0 {
			return c
		}
		if c := cmp.Compare(a.ArtifactID, b.ArtifactID); c != 0 {
			return c
		}
		return cmp.Compare(a.Detail, b.Detail)
	})
	out := make([]HistoryViolation, 0, len(vs))
	for _, v := range vs {
		if len(out) > 0 && out[len(out)-1].Kind == v.Kind && out[len(out)-1].ArtifactFile == v.ArtifactFile &&
			out[len(out)-1].NewPath == v.NewPath && out[len(out)-1].Tag == v.Tag && out[len(out)-1].ArtifactID == v.ArtifactID {
			continue
		}
		out = append(out, v)
	}
	return out
}
