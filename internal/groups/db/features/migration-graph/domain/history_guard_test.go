package domain

import (
	"slices"
	"testing"
)

const testJournalPath = "drizzle/meta/_journal.json"

func makeHistoryArtifact(idx int, id, prevID, tag, sqlPath, sqlHash, snapHash string) MigrationArtifact {
	a := makeValidV0Artifact(idx, id, prevID, tag)
	a.SQLPath = sqlPath
	a.SQLContentHash = sqlHash
	a.SnapshotContentHash = snapHash
	return a
}

func baselineThreeSteps() []MigrationArtifact {
	return []MigrationArtifact{
		makeHistoryArtifact(0, "id-0", ZeroPrevID, "0000_init", "drizzle/0000_init.sql", "hash-sql-0", "hash-snap-0"),
		makeHistoryArtifact(1, "id-1", "id-0", "0001_users", "drizzle/0001_users.sql", "hash-sql-1", "hash-snap-1"),
		makeHistoryArtifact(2, "id-2", "id-1", "0012 người dùng", "drizzle/0012 người dùng.sql", "hash-sql-2", "hash-snap-2"),
	}
}

func hasHistoryViolation(vs []HistoryViolation, kind HistoryViolationKind, file string) bool {
	for _, v := range vs {
		if v.Kind == kind && v.ArtifactFile == file {
			return true
		}
	}
	return false
}

func TestCheckHistoryImmutability_ValidAppendNewMigration(t *testing.T) {
	t.Run("TC-014: thêm migration mới + append _journal.json + copy tệp cho 0 vi phạm BR-057", func(t *testing.T) {
		base := baselineThreeSteps()
		cur := append(slices.Clone(base),
			makeHistoryArtifact(3, "id-3", "id-2", "0013_orders", "drizzle/0013_orders.sql", "hash-sql-3", "hash-snap-3"),
		)
		vs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath,
			Baseline:    base,
			Current:     cur,
			Changes: []HistoryFileChange{
				{Op: ChangeAdded, Path: "drizzle/0013_orders.sql"},
				{Op: ChangeAdded, Path: "drizzle/meta/0003_snapshot.json"},
				{Op: ChangeModified, Path: testJournalPath},
				{Op: ChangeCopied, OldPath: "drizzle/0000_init.sql", Path: "drizzle/0014_copy.sql"},
			},
		})
		if vs == nil || len(vs) != 0 {
			t.Fatalf("PR thêm migration hợp lệ phải có 0 vi phạm (không nil), nhận %+v", vs)
		}
	})
}

func TestTC015_DeleteRenameModifyBaselineFiles(t *testing.T) {
	t.Run("TC-015: bắt xóa (D), đổi tên (R), sửa nội dung (M) và symlink (T) trên đường dẫn có khoảng trắng/UTF-8, không báo giả CRLF->LF", func(t *testing.T) {
		utf8Path := "drizzle/0012 người dùng.sql"

		// (a) Xóa tệp baseline (D) -> chỉ báo 1 lần history_deleted.
		baseDel := baselineThreeSteps()
		curDel := slices.Clone(baseDel)
		curDel[2].HasSQL = false
		delVs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: baseDel, Current: curDel,
			Changes: []HistoryFileChange{{Op: ChangeDeleted, Path: utf8Path}},
		})
		if len(delVs) != 1 || !hasHistoryViolation(delVs, HistoryViolationDeleted, utf8Path) {
			t.Fatalf("xóa tệp baseline phải báo đúng 1 history_deleted, nhận %+v", delVs)
		}

		// (b) Đổi tên tệp baseline (R) -> báo history_renamed kèm NewPath, không trùng thêm history_deleted.
		baseRen := baselineThreeSteps()
		curRen := slices.Clone(baseRen)
		curRen[2].SQLPath = "drizzle/0012_renamed.sql"
		renVs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: baseRen, Current: curRen,
			Changes: []HistoryFileChange{{Op: ChangeRenamed, OldPath: utf8Path, Path: "drizzle/0012_renamed.sql"}},
		})
		if len(renVs) != 1 || renVs[0].Kind != HistoryViolationRenamed || renVs[0].ArtifactFile != utf8Path || renVs[0].NewPath != "drizzle/0012_renamed.sql" {
			t.Fatalf("đổi tên tệp baseline phải báo đúng 1 history_renamed, nhận %+v", renVs)
		}

		// (c) Sửa nội dung tệp SQL (M + lệch hash) -> báo history_modified.
		baseMod := baselineThreeSteps()
		curMod := slices.Clone(baseMod)
		curMod[2].SQLContentHash = "hash-sql-2-tampered"
		modVs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: baseMod, Current: curMod,
			Changes: []HistoryFileChange{{Op: ChangeModified, Path: utf8Path}},
		})
		if len(modVs) != 1 || !hasHistoryViolation(modVs, HistoryViolationModified, utf8Path) {
			t.Fatalf("sửa nội dung SQL baseline phải báo 1 history_modified, nhận %+v", modVs)
		}

		// (d) Chỉ đổi CRLF <-> LF (M nhưng hash chuẩn hóa \n giữ nguyên) -> 0 vi phạm.
		crlfVs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: baselineThreeSteps(), Current: baselineThreeSteps(),
			Changes: []HistoryFileChange{{Op: ChangeModified, Path: utf8Path}},
		})
		if len(crlfVs) != 0 {
			t.Fatalf("đổi CRLF<->LF giữ nguyên hash chuẩn hóa không được báo giả, nhận %+v", crlfVs)
		}

		// (e) Đổi sang symlink (T) dù hash giống -> bắt buộc báo history_type_changed.
		symVs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: baselineThreeSteps(), Current: baselineThreeSteps(),
			Changes: []HistoryFileChange{{Op: ChangeTypeChanged, Path: utf8Path}},
		})
		if len(symVs) != 1 || !hasHistoryViolation(symVs, HistoryViolationTypeChanged, utf8Path) {
			t.Fatalf("đổi loại tệp (symlink T) phải báo 1 history_type_changed, nhận %+v", symVs)
		}
	})
}

func TestCheckHistoryImmutability_SnapshotJournalAndNoGitDiff(t *testing.T) {
	t.Run("bắt sửa/xóa snapshot khi không có gitdiff và bắt xóa/sửa metadata lịch sử trong _journal.json", func(t *testing.T) {
		base := baselineThreeSteps()
		cur := slices.Clone(base)
		cur[0].HasSnapshot = false
		cur[1].SnapshotContentHash = "hash-snap-1-tampered"
		cur[2].Idx = 9
		cur[2].PrevIDs = []string{"id-tampered"}
		cur[2].When = 9999999

		vs := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath,
			Baseline:    base,
			Current:     cur,
		})
		if !hasHistoryViolation(vs, HistoryViolationDeleted, base[0].SnapshotPath) {
			t.Fatalf("thiếu history_deleted cho snapshot 0000: %+v", vs)
		}
		if !hasHistoryViolation(vs, HistoryViolationModified, base[1].SnapshotPath) {
			t.Fatalf("thiếu history_modified cho snapshot 0001: %+v", vs)
		}
		if !hasHistoryViolation(vs, HistoryViolationMetadataTampered, testJournalPath) {
			t.Fatalf("thiếu history_metadata_tampered cho entry 0012: %+v", vs)
		}

		// Xóa trắng when=0 hoặc id="" trên entry lịch sử cũng phải bị bắt là metadata_tampered.
		curZero := slices.Clone(base)
		curZero[0].When = 0
		curZero[1].ID = ""
		zeroVs := CheckHistoryImmutability(HistoryGuardInput{JournalPath: testJournalPath, Baseline: base, Current: curZero})
		if len(zeroVs) != 2 || !hasHistoryViolation(zeroVs, HistoryViolationMetadataTampered, testJournalPath) {
			t.Fatalf("xóa trắng when=0 hoặc id='' phải báo 2 history_metadata_tampered, nhận %+v", zeroVs)
		}

		// Xóa hoặc đổi tên _journal.json bị bắt ngay ở Pha 1.
		jDel := CheckHistoryImmutability(HistoryGuardInput{
			JournalPath: testJournalPath, Baseline: base, Current: base,
			Changes: []HistoryFileChange{{Op: ChangeDeleted, Path: testJournalPath}},
		})
		if !hasHistoryViolation(jDel, HistoryViolationDeleted, testJournalPath) {
			t.Fatalf("xóa _journal.json phải báo history_deleted: %+v", jDel)
		}
	})
}

func TestCheckHistoryImmutability_ApprovedFilesAndDeterminism(t *testing.T) {
	t.Run("ApprovedFiles miễn trừ đúng tệp được duyệt và 10 lần chạy liên tiếp tất định 100% (NFR-8)", func(t *testing.T) {
		base := baselineThreeSteps()
		cur := slices.Clone(base)
		cur[0].SQLContentHash = "approved-change"
		cur[1].SQLContentHash = "unapproved-change"

		input := HistoryGuardInput{
			JournalPath:          testJournalPath,
			Baseline:             base,
			Current:              cur,
			BaselineTrackedFiles: []string{"sql/out_of_band/0001_hotfix.sql"},
			Changes: []HistoryFileChange{
				{Op: ChangeModified, Path: base[0].SQLPath},
				{Op: ChangeModified, Path: base[1].SQLPath},
				{Op: ChangeDeleted, Path: "sql/out_of_band/0001_hotfix.sql"},
			},
			ApprovedFiles: map[string]bool{base[0].SQLPath: true},
		}

		baselineVs := CheckHistoryImmutability(input)
		if hasHistoryViolation(baselineVs, HistoryViolationModified, base[0].SQLPath) {
			t.Fatalf("tệp đã nằm trong ApprovedFiles không được báo vi phạm: %+v", baselineVs)
		}
		if !hasHistoryViolation(baselineVs, HistoryViolationModified, base[1].SQLPath) ||
			!hasHistoryViolation(baselineVs, HistoryViolationDeleted, "sql/out_of_band/0001_hotfix.sql") {
			t.Fatalf("tệp chưa được duyệt vẫn phải bị bắt đầy đủ: %+v", baselineVs)
		}
		for run := range 10 {
			got := CheckHistoryImmutability(input)
			if !slices.Equal(baselineVs, got) {
				t.Fatalf("lần chạy %d không tất định:\ngot:  %+v\nwant: %+v", run, got, baselineVs)
			}
		}
	})
}
