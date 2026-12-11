package report

import (
	"os"
	"strings"

	"github.com/nilgate/nilgate/internal/redact"
)

// SchemaVersion là phiên bản hợp đồng EvidenceReport v0 (tương thích ngược cho Stage 1 -> Stage 4).
const SchemaVersion = "0.1.0"

// Status biểu diễn 3 kết luận cấp phiên an toàn (BR-001 / D6).
type Status string

const (
	StatusPass       Status = "PASS"
	StatusFail       Status = "FAIL"
	StatusIncomplete Status = "INCOMPLETE"
)

// Severity mô tả mức nghiêm trọng độc lập với chế độ blocking/advisory.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// SourceContext định danh ngữ cảnh thực thi (cục bộ hoặc CI).
type SourceContext struct {
	Type        string `json:"type"` // local | github | gitlab | runner
	Repository  string `json:"repository,omitempty"`
	RepoID      string `json:"repositoryId,omitempty"`
	OwnerID     string `json:"ownerId,omitempty"`
	CommitSHA   string `json:"commitSha,omitempty"`
	BaseRef     string `json:"baseRef,omitempty"`
	PullRequest string `json:"pullRequest,omitempty"`
}

// Location xác định tọa độ tệp/dòng/cột của một phát hiện hoặc giới hạn phủ.
type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
	Column    int    `json:"column,omitempty"`
}

// TargetObject định danh đối tượng CSDL chịu tác động của một phát hiện (SDD §2.3).
type TargetObject struct {
	Schema    string `json:"schema,omitempty"`
	Table     string `json:"table,omitempty"`
	Operation string `json:"operation,omitempty"`
}

// Finding biểu diễn một phát hiện quy tắc đã qua che lọc và phân giải chế độ cưỡng chế.
type Finding struct {
	RuleID            string        `json:"ruleId"`
	Group             string        `json:"group"`
	Severity          Severity      `json:"severity"`
	Mode              string        `json:"mode"` // advisory | blocking
	Suppressed        bool          `json:"suppressed,omitempty"`
	SuppressionState  string        `json:"suppressionState,omitempty"`
	SuppressionReason string        `json:"suppressionReason,omitempty"`
	Location          Location      `json:"location"`
	TargetObject      *TargetObject `json:"targetObject,omitempty"`
	Message           string        `json:"message"`
	ImpactEstimate    string        `json:"impactEstimate,omitempty"`
	SafeFixHint       string        `json:"safeFixHint,omitempty"`
	DocsURL           string        `json:"docsUrl,omitempty"`
}

// CoverageGap ghi nhận câu lệnh hoặc đối tượng nằm ngoài miền mô hình hóa của một quy tắc (BR-001).
type CoverageGap struct {
	Category  string   `json:"category"`
	RuleID    string   `json:"ruleId"`
	Location  Location `json:"location"`
	Construct string   `json:"construct,omitempty"`
	Detail    string   `json:"detail"`
}

// NewSuppression ghi nhận miễn trừ mới hoặc bị sửa trong PR đang chờ duyệt/đã duyệt (BR-006).
type NewSuppression struct {
	RuleID     string   `json:"ruleId"`
	Location   Location `json:"location"`
	Reason     string   `json:"reason"`
	State      string   `json:"state"`
	ApprovedBy string   `json:"approvedBy"`
}

// Attestation ghi nhận trạng thái chữ ký của báo cáo bằng chứng.
type Attestation struct {
	State  string `json:"state"` // unsigned | signed
	Bundle string `json:"bundle,omitempty"`
}

// EvidenceReport là hợp đồng đầu ra chuẩn EvidenceReport.v0 (SDD §2.3).
type EvidenceReport struct {
	SchemaVersion    string           `json:"schemaVersion"`
	RunID            string           `json:"runId"`
	ToolVersion      string           `json:"toolVersion"`
	GeneratedAt      string           `json:"generatedAt"`
	PolicyDigest     string           `json:"policyDigest"`
	PolicySource     string           `json:"policySource"`
	SourceContext    SourceContext    `json:"sourceContext"`
	Status           Status           `json:"status"`
	ExitCode         int              `json:"exitCode"`
	IncompleteReason string           `json:"incompleteReason,omitempty"`
	Groups           []string         `json:"groups"`
	Findings         []Finding        `json:"findings"`
	CoverageGaps     []CoverageGap    `json:"coverageGaps"`
	NewSuppressions  []NewSuppression `json:"newSuppressions"`
	Redaction        redact.Summary   `json:"redaction"`
	Attestation      Attestation      `json:"attestation"`
	EffectiveLang    string           `json:"-"` // ngôn ngữ hiển thị nội bộ (không xuất vào JSON/SARIF)
}

// DetectSourceContext nhận diện ngữ cảnh CI chuẩn hoặc mặc định về local.
func DetectSourceContext(baseRef string) SourceContext {
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		pr := ""
		if ref := os.Getenv("GITHUB_REF"); strings.HasPrefix(ref, "refs/pull/") {
			parts := strings.Split(ref, "/")
			if len(parts) >= 3 {
				pr = parts[2]
			}
		}
		return SourceContext{
			Type:        "github",
			Repository:  os.Getenv("GITHUB_REPOSITORY"),
			RepoID:      os.Getenv("GITHUB_REPOSITORY_ID"),
			OwnerID:     os.Getenv("GITHUB_REPOSITORY_OWNER_ID"),
			CommitSHA:   os.Getenv("GITHUB_SHA"),
			BaseRef:     baseRef,
			PullRequest: pr,
		}
	}
	if os.Getenv("GITLAB_CI") == "true" {
		return SourceContext{
			Type:       "gitlab",
			Repository: os.Getenv("CI_PROJECT_PATH"),
			CommitSHA:  os.Getenv("CI_COMMIT_SHA"),
			BaseRef:    baseRef,
		}
	}
	return SourceContext{
		Type:    "local",
		BaseRef: baseRef,
	}
}
