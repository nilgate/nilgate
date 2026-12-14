package i18n

import (
	"slices"
	"strings"
	"testing"
)

func TestStage1Catalog_ParityCompletenessAndMetadata(t *testing.T) {
	ids := Stage1RuleIDs()
	if len(ids) != 37 {
		t.Fatalf("kỳ vọng đúng 37 mã quy tắc Stage 1, nhận %d", len(ids))
	}
	if !slices.IsSorted(ids) {
		t.Fatalf("Stage1RuleIDs phải được sắp xếp tất định: %v", ids)
	}

	enCat := Catalog("en")
	viCat := Catalog("vi")
	if len(enCat) != 37 || len(viCat) != 37 {
		t.Fatalf("danh mục en (%d) và vi (%d) phải chứa đủ 37 quy tắc Stage 1", len(enCat), len(viCat))
	}

	for i, wantID := range ids {
		en := enCat[i]
		vi := viCat[i]
		if en.RuleID != wantID || vi.RuleID != wantID {
			t.Fatalf("vị trí %d không khớp khóa 1-1: want=%s en=%s vi=%s", i, wantID, en.RuleID, vi.RuleID)
		}
		assertCatalogEntryComplete(t, en, vi)
	}
}

func assertCatalogEntryComplete(t *testing.T, en, vi RuleCatalogEntry) {
	t.Helper()
	wantURL := "https://nilgate.ap.vn/docs/rules/" + strings.ToLower(en.RuleID)
	wantCeiling := "blocking"
	if en.RuleID == "NG-CORE-POL-001" {
		wantCeiling = "advisory"
	}
	for _, entry := range []RuleCatalogEntry{en, vi} {
		if entry.Family == "" || entry.DefaultSeverity == "" || entry.Stage != "stage1" ||
			entry.Title == "" || entry.Summary == "" || entry.DefaultMessage == "" || entry.DefaultSafeFixHint == "" {
			t.Fatalf("quy tắc %s có trường rỗng hoặc sai stage: %+v", entry.RuleID, entry)
		}
		if entry.ModeCeiling != wantCeiling {
			t.Fatalf("quy tắc %s: kỳ vọng ModeCeiling=%q, nhận %q", entry.RuleID, wantCeiling, entry.ModeCeiling)
		}
		if entry.DocsURL != wantURL {
			t.Fatalf("quy tắc %s: kỳ vọng DocsURL=%q, nhận %q", entry.RuleID, wantURL, entry.DocsURL)
		}
	}
	if en.Family != vi.Family || en.DefaultSeverity != vi.DefaultSeverity {
		t.Fatalf("quy tắc %s lệch Family/DefaultSeverity giữa en và vi", en.RuleID)
	}
	if en.Title == vi.Title || en.Summary == vi.Summary || en.DefaultMessage == vi.DefaultMessage || en.DefaultSafeFixHint == vi.DefaultSafeFixHint {
		t.Fatalf("quy tắc %s chưa được dịch khác biệt đầy đủ giữa en và vi: en=%+v vi=%+v", en.RuleID, en, vi)
	}
}

func TestLookup_CaseInsensitiveFallbackAndUnknown(t *testing.T) {
	entryVI, ok := Lookup("VI", "ng-db-rls-002")
	if !ok || entryVI.RuleID != "NG-DB-RLS-002" {
		t.Fatalf("Lookup vi không phân biệt hoa thường thất bại: ok=%v entry=%+v", ok, entryVI)
	}
	entryFallback, ok := Lookup("", "NG-DB-RLS-002")
	if !ok || entryFallback.DefaultMessage == entryVI.DefaultMessage {
		t.Fatalf("Lookup lang rỗng phải fallback sang bản en: ok=%v en=%+v vi=%+v", ok, entryFallback, entryVI)
	}
	entryOther, ok := Lookup("fr", "NG-CORE-POL-001")
	if !ok || entryOther.ModeCeiling != "advisory" {
		t.Fatalf("Lookup lang lạ phải fallback en và giữ ModeCeiling=advisory: %+v", entryOther)
	}
	if _, found := Lookup("vi", "NG-UNKNOWN-999"); found {
		t.Fatal("Lookup mã quy tắc không tồn tại phải trả false")
	}
}
