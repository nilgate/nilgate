package presentation

import (
	"fmt"
	"strings"

	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/application"
	"github.com/nilgate/nilgate/internal/groups/db/features/migration-graph/domain"
	"github.com/nilgate/nilgate/internal/pgparse"
)

type bilingualMsg struct {
	en string
	vi string
}

var graphViolationTemplates = map[domain.ViolationKind]bilingualMsg{
	domain.ViolationSplitHead: {
		en: "Drizzle migration split-head detected: multiple snapshots [%s] share the same prevId %q.",
		vi: "Phát hiện rẽ nhánh split-head Drizzle: nhiều snapshot [%s] cùng trỏ về prevId %q.",
	},
	domain.ViolationCycle: {
		en: "Drizzle migration dependency cycle detected involving nodes [%s].",
		vi: "Phát hiện chu trình phụ thuộc trong đồ thị migration Drizzle tại các nút [%s].",
	},
	domain.ViolationMissingParent: {
		en: "Drizzle snapshot %q references a missing parent prevId [%s].",
		vi: "Snapshot Drizzle %q trỏ tới nút cha prevId không tồn tại [%s].",
	},
	domain.ViolationMissingRoot: {
		en: "Drizzle migration graph has no root snapshot pointing to ZeroPrevID.",
		vi: "Đồ thị migration Drizzle không có nút gốc trỏ về ZeroPrevID.",
	},
	domain.ViolationDisconnectedNode: {
		en: "Drizzle snapshot %q is disconnected from the ZeroPrevID root chain.",
		vi: "Snapshot Drizzle %q không liên thông về chuỗi gốc ZeroPrevID.",
	},
	domain.ViolationDuplicateIdx: {
		en: "Duplicate migration index in _journal.json for tag %q.",
		vi: "Trùng chỉ số idx trong _journal.json tại mục %q.",
	},
	domain.ViolationNonContiguousIdx: {
		en: "Non-contiguous migration index sequence in _journal.json (expected 0..N-1).",
		vi: "Chuỗi chỉ số idx trong _journal.json bị gián đoạn (kỳ vọng liên tục 0..N-1).",
	},
	domain.ViolationIdxOrderMismatch: {
		en: "Journal index order for %q contradicts the snapshot prevId chain.",
		vi: "Thứ tự idx của %q trong _journal.json mâu thuẫn với chuỗi prevId của snapshot.",
	},
	domain.ViolationMissingTag: {
		en: "A _journal.json entry is missing its tag identifier.",
		vi: "Một mục trong _journal.json bị thiếu giá trị tag.",
	},
	domain.ViolationDuplicateTag: {
		en: "Duplicate migration tag %q in _journal.json.",
		vi: "Trùng giá trị tag %q trong _journal.json.",
	},
	domain.ViolationMissingSQL: {
		en: "Missing SQL migration file for journal entry %q.",
		vi: "Thiếu tệp SQL migration tương ứng với mục %q trong _journal.json.",
	},
	domain.ViolationMissingSnapshot: {
		en: "Missing snapshot JSON file for journal entry %q.",
		vi: "Thiếu tệp snapshot JSON tương ứng với mục %q trong _journal.json.",
	},
	domain.ViolationMissingNodeID: {
		en: "Snapshot metadata for %q is missing its id field.",
		vi: "Tệp snapshot của mục %q thiếu định danh id.",
	},
	domain.ViolationDuplicateNodeID: {
		en: "Duplicate snapshot id %q across entries [%s].",
		vi: "Trùng định danh snapshot id %q giữa các mục [%s].",
	},
	domain.ViolationInvalidMultiParentV0: {
		en: "Snapshot %q declares multiple prevIds under drizzle-journal-v0 profile.",
		vi: "Snapshot %q khai báo nhiều prevIds không hợp lệ trong hồ sơ drizzle-journal-v0.",
	},
	domain.ViolationOrphanArtifact: {
		en: "Orphan migration artifact %q is not referenced by _journal.json.",
		vi: "Phát hiện tệp migration/snapshot mồ côi %q không nằm trong _journal.json.",
	},
}

func formatGraphViolationMessage(v domain.GraphViolation, lang string) string {
	tpl, ok := graphViolationTemplates[v.Kind]
	if !ok {
		tpl = graphViolationTemplates[domain.ViolationOrphanArtifact]
	}
	pattern := tpl.en
	if lang == "vi" {
		pattern = tpl.vi
	}
	related := strings.Join(v.RelatedIDs, ", ")
	switch v.Kind {
	case domain.ViolationSplitHead:
		return fmt.Sprintf(pattern, related, v.ArtifactID)
	case domain.ViolationCycle:
		return fmt.Sprintf(pattern, related)
	case domain.ViolationMissingParent, domain.ViolationDuplicateNodeID:
		return fmt.Sprintf(pattern, v.ArtifactID, related)
	case domain.ViolationDisconnectedNode, domain.ViolationInvalidMultiParentV0:
		return fmt.Sprintf(pattern, v.ArtifactID)
	case domain.ViolationDuplicateIdx, domain.ViolationIdxOrderMismatch, domain.ViolationDuplicateTag,
		domain.ViolationMissingSQL, domain.ViolationMissingSnapshot, domain.ViolationMissingNodeID:
		return fmt.Sprintf(pattern, v.Tag)
	case domain.ViolationMissingRoot, domain.ViolationNonContiguousIdx, domain.ViolationMissingTag:
		return pattern
	default:
		return fmt.Sprintf(pattern, v.ArtifactFile)
	}
}

func formatGraphViolationFixHint(kind domain.ViolationKind, lang string) string {
	if lang == "vi" {
		if kind == domain.ViolationSplitHead {
			return "Rebase nhánh PR trên nhánh chuẩn mới nhất và sinh lại migration bằng 'drizzle-kit generate' để nối chuỗi prevId đơn tuyến."
		}
		return "Đồng bộ lại meta/_journal.json, các tệp *_snapshot.json và tệp .sql tương ứng bằng 'drizzle-kit generate' rồi chạy lại nilgate."
	}
	if kind == domain.ViolationSplitHead {
		return "Rebase the PR branch onto the latest base branch and regenerate the new migration with 'drizzle-kit generate' so prevId forms a single linear chain."
	}
	return "Repair meta/_journal.json, *_snapshot.json, and matching .sql files with 'drizzle-kit generate', then re-run nilgate."
}

func formatHistoryViolationMessage(hv domain.HistoryViolation, lang string) string {
	if lang == "vi" {
		switch hv.Kind {
		case domain.HistoryViolationDeleted:
			return fmt.Sprintf("Tệp migration lịch sử baseline %q đã bị xóa trái quy tắc bất biến BR-057.", hv.ArtifactFile)
		case domain.HistoryViolationRenamed:
			return fmt.Sprintf("Tệp migration lịch sử baseline %q bị đổi tên sang %q trái quy tắc bất biến BR-057.", hv.ArtifactFile, hv.NewPath)
		case domain.HistoryViolationModified:
			return fmt.Sprintf("Nội dung tệp migration lịch sử baseline %q đã bị sửa đổi (lệch mã băm chuẩn hóa).", hv.ArtifactFile)
		case domain.HistoryViolationTypeChanged:
			return fmt.Sprintf("Tệp migration lịch sử baseline %q bị đổi loại tệp (ví dụ chuyển sang symlink).", hv.ArtifactFile)
		default:
			return fmt.Sprintf("Siêu dữ liệu mục lịch sử %q trong %q đã bị chỉnh sửa hoặc xóa.", hv.Tag, hv.ArtifactFile)
		}
	}
	switch hv.Kind {
	case domain.HistoryViolationDeleted:
		return fmt.Sprintf("Historical baseline migration file %q was deleted (violates immutability rule BR-057).", hv.ArtifactFile)
	case domain.HistoryViolationRenamed:
		return fmt.Sprintf("Historical baseline migration file %q was renamed to %q (violates immutability rule BR-057).", hv.ArtifactFile, hv.NewPath)
	case domain.HistoryViolationModified:
		return fmt.Sprintf("Historical baseline migration file %q was modified (normalized content hash mismatch).", hv.ArtifactFile)
	case domain.HistoryViolationTypeChanged:
		return fmt.Sprintf("Historical baseline migration file %q changed file type (for example replaced with a symlink).", hv.ArtifactFile)
	default:
		return fmt.Sprintf("Historical journal metadata for %q in %q was tampered with or removed.", hv.Tag, hv.ArtifactFile)
	}
}

func formatHistoryViolationFixHint(_ domain.HistoryViolationKind, lang string) string {
	if lang == "vi" {
		return "Khôi phục nguyên trạng tệp lịch sử baseline và tạo một migration nối tiếp mới để điều chỉnh schema thay vì sửa lịch sử đã phát hành."
	}
	return "Restore the baseline migration artifact verbatim and append a new forward migration instead of mutating published history."
}

func formatMetadataMessage(diag application.MetadataDiagnostic, lang string) string {
	safeKind := sanitizeMetadataKind(diag.Kind)
	safeVersion := sanitizeShortToken(diag.Version)
	if lang == "vi" {
		switch safeKind {
		case application.ReasonUnsupportedSnapshotVersion:
			return fmt.Sprintf("Phiên bản snapshot Drizzle %q tại %q chưa được hỗ trợ; dừng an toàn sang INCOMPLETE.", safeVersion, diag.File)
		case application.ReasonInvalidJSON:
			return fmt.Sprintf("Siêu dữ liệu JSON Drizzle tại %q không hợp lệ (đã ẩn nội dung gốc).", diag.File)
		default:
			return fmt.Sprintf("Hồ sơ đồ thị ORM %q chưa được hỗ trợ ở phiên bản hiện tại; dừng an toàn sang INCOMPLETE.", safeVersion)
		}
	}
	switch safeKind {
	case application.ReasonUnsupportedSnapshotVersion:
		return fmt.Sprintf("Unsupported Drizzle snapshot version %q in %q; failing closed to INCOMPLETE.", safeVersion, diag.File)
	case application.ReasonInvalidJSON:
		return fmt.Sprintf("Invalid Drizzle JSON metadata in %q (raw content redacted).", diag.File)
	default:
		return fmt.Sprintf("ORM migration profile %q is not yet supported in this version; failing closed to INCOMPLETE.", safeVersion)
	}
}

func formatMetadataFixHint(kind application.MetadataReasonKind, lang string) string {
	safeKind := sanitizeMetadataKind(kind)
	if lang == "vi" {
		if safeKind == application.ReasonInvalidJSON {
			return "Kiểm tra lại cú pháp JSON của tệp meta/_journal.json và *_snapshot.json rồi chạy lại nilgate."
		}
		return "Nâng cấp nilgate lên phiên bản hỗ trợ định dạng snapshot/profile mới hoặc cấu hình đúng ormProfile."
	}
	if safeKind == application.ReasonInvalidJSON {
		return "Fix the JSON syntax in meta/_journal.json or *_snapshot.json and re-run nilgate."
	}
	return "Upgrade nilgate to a release supporting this snapshot version/ORM profile or verify your ormProfile configuration."
}

func formatMetadataIncompleteReason(diag application.MetadataDiagnostic, lang string) string {
	safeKind := sanitizeMetadataKind(diag.Kind)
	if lang == "vi" {
		return fmt.Sprintf("%s: không thể xác minh siêu dữ liệu migration [%s] (đã ẩn nội dung gốc)", pgparse.RuleIDParseError, safeKind)
	}
	return fmt.Sprintf("%s: unable to verify migration metadata [%s] (raw content redacted)", pgparse.RuleIDParseError, safeKind)
}

func sanitizeMetadataKind(kind application.MetadataReasonKind) application.MetadataReasonKind {
	switch kind {
	case application.ReasonInvalidJSON,
		application.ReasonUnsupportedSnapshotVersion,
		application.ReasonUnsupportedORMProfile,
		application.ReasonRepositoryReadFailed,
		application.ReasonContextCanceled:
		return kind
	default:
		return application.ReasonInvalidJSON
	}
}

func sanitizeShortToken(raw string) string {
	if len(raw) == 0 || len(raw) > 24 {
		return "untrusted"
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '.' && b != '_' && b != '-' {
			return "untrusted"
		}
	}
	return raw
}

func defaultIncompleteReason(lang string) string {
	if lang == "vi" {
		return "không thể hoàn tất xác minh đồ thị migration một cách an toàn"
	}
	return "migration graph verification could not complete safely"
}
