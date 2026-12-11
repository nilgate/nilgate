package benchharness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// DogfoodSuite biểu diễn bộ kịch bản lịch sử migration tổng hợp mô phỏng dogfood (BR-017).
type DogfoodSuite struct {
	SchemaVersion string            `json:"schemaVersion"`
	Scenarios     []DogfoodScenario `json:"scenarios"`
}

// DogfoodScenario mô tả một kịch bản lịch sử migration tổng hợp dùng để kiểm định lõi và NFR-2.
type DogfoodScenario struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	ORMProfile        string         `json:"ormProfile"`
	MigrationFile     string         `json:"migrationFile"`
	BaseSQL           string         `json:"baseSql"`
	HeadSQL           string         `json:"headSql"`
	SyntheticInternal bool           `json:"syntheticInternal"`
	ExpectedOutcome   string         `json:"expectedOutcome"`
	ExpectedExitCode  int            `json:"expectedExitCode"`
	ExpectedRules     []ExpectedRule `json:"expectedRules"`
	Notes             string         `json:"notes"`
}

// LoadDogfoodScenarios đọc và xác thực nghiêm ngặt bộ kịch bản tổng hợp dogfood tuân thủ BR-017.
func LoadDogfoodScenarios(path string) (DogfoodSuite, error) {
	raw, err := readRegularManifestFile(path)
	if err != nil {
		return DogfoodSuite{}, err
	}
	if err := assertNoInternalOrPIIData(string(raw)); err != nil {
		return DogfoodSuite{}, err
	}
	suite, err := decodeStrictDogfoodSuite(raw)
	if err != nil {
		return DogfoodSuite{}, err
	}
	if err := assertDecodedDogfoodClean(suite); err != nil {
		return DogfoodSuite{}, err
	}
	if err := validateDogfoodSuite(suite); err != nil {
		return DogfoodSuite{}, err
	}
	return suite, nil
}

func decodeStrictDogfoodSuite(raw []byte) (DogfoodSuite, error) {
	var suite DogfoodSuite
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&suite); err != nil {
		return DogfoodSuite{}, fmt.Errorf("lỗi giải mã JSON kịch bản dogfood: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return DogfoodSuite{}, errors.New("tệp kịch bản dogfood chứa dữ liệu JSON thừa phía sau")
	}
	return suite, nil
}

func assertDecodedDogfoodClean(s DogfoodSuite) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return fmt.Errorf("không thể chuẩn hóa UTF-8 kịch bản dogfood để quét BR-017: %w", err)
	}
	return assertNoInternalOrPIIData(buf.String())
}

func validateDogfoodSuite(s DogfoodSuite) error {
	if s.SchemaVersion != SchemaVersionV010 {
		return fmt.Errorf("schemaVersion không hợp lệ: %q", s.SchemaVersion)
	}
	if len(s.Scenarios) == 0 {
		return errors.New("bộ kịch bản dogfood phải chứa ít nhất 1 kịch bản")
	}
	seenIDs := make(map[string]struct{}, len(s.Scenarios))
	for i, sc := range s.Scenarios {
		if err := validateDogfoodScenario(sc); err != nil {
			return fmt.Errorf("scenarios[%d] (%s): %w", i, sc.ID, err)
		}
		if _, dup := seenIDs[sc.ID]; dup {
			return fmt.Errorf("trùng id kịch bản dogfood %q", sc.ID)
		}
		seenIDs[sc.ID] = struct{}{}
	}
	return nil
}

func validateDogfoodScenario(sc DogfoodScenario) error {
	if !entryIDPattern.MatchString(sc.ID) {
		return fmt.Errorf("id kịch bản không hợp lệ: %q", sc.ID)
	}
	if strings.TrimSpace(sc.Name) == "" {
		return errors.New("tên kịch bản không được rỗng")
	}
	if !sc.SyntheticInternal {
		return errors.New("kịch bản dogfood bắt buộc đặt syntheticInternal=true theo BR-017")
	}
	if sc.ORMProfile != ProfileDrizzleV0 && sc.ORMProfile != ProfileDrizzleV1 {
		return fmt.Errorf("ormProfile không hợp lệ: %q", sc.ORMProfile)
	}
	if err := validateCleanRelPath("migrationFile", sc.MigrationFile); err != nil {
		return err
	}
	if strings.TrimSpace(sc.HeadSQL) == "" {
		return errors.New("headSql không được rỗng")
	}
	if err := validateDogfoodExitCode(sc.ExpectedOutcome, sc.ExpectedExitCode); err != nil {
		return err
	}
	return validateGroundTruth(GroundTruth{
		ExpectedOutcome: sc.ExpectedOutcome,
		ExpectedRules:   sc.ExpectedRules,
		Notes:           sc.Notes,
	})
}

func validateDogfoodExitCode(outcome string, code int) error {
	var want int
	switch outcome {
	case "PASS":
		want = 0
	case "FAIL":
		want = 1
	case "INCOMPLETE":
		want = 3
	default:
		return fmt.Errorf("expectedOutcome không hợp lệ: %q", outcome)
	}
	if code != want {
		return fmt.Errorf("expectedExitCode=%d không khớp expectedOutcome=%s (kỳ vọng %d)", code, outcome, want)
	}
	return nil
}
