package report

import (
	"os"
	"strings"

	"github.com/nilgate/nilgate/internal/redact"
)

// SchemaVersion is the EvidenceReport v0 contract version (frozen for v1 only after M3 per D18).
const SchemaVersion = "0.1.0"

// Status represents the 3 fail-safe verification outcomes (D6).
type Status string

const (
	StatusPass       Status = "PASS"
	StatusFail       Status = "FAIL"
	StatusIncomplete Status = "INCOMPLETE"
)

// Severity describes finding impact independent of blocking/advisory mode.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// SourceContext identifies where nilgate ran. Works locally without GitHub metadata.
type SourceContext struct {
	Type        string `json:"type"` // local | github | gitlab | runner
	Repository  string `json:"repository,omitempty"`
	RepoID      string `json:"repositoryId,omitempty"`
	OwnerID     string `json:"ownerId,omitempty"`
	CommitSHA   string `json:"commitSha,omitempty"`
	BaseRef     string `json:"baseRef,omitempty"`
	PullRequest string `json:"pullRequest,omitempty"`
}

// Location pinpoints a finding inside a repository file.
type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"startLine,omitempty"`
	EndLine   int    `json:"endLine,omitempty"`
	Column    int    `json:"column,omitempty"`
}

// Finding represents a single rule result emitted by a plugin/group.
type Finding struct {
	RuleID            string   `json:"ruleId"`
	Group             string   `json:"group"`
	Severity          Severity `json:"severity"`
	Mode              string   `json:"mode"` // advisory | blocking
	Suppressed        bool     `json:"suppressed,omitempty"`
	SuppressionReason string   `json:"suppressionReason,omitempty"`
	Location          Location `json:"location"`
	Message           string   `json:"message"`
	ImpactEstimate    string   `json:"impactEstimate,omitempty"`
	SafeFixHint       string   `json:"safeFixHint,omitempty"`
	DocsURL           string   `json:"docsUrl,omitempty"`
}

// Attestation records signature status of the report artifact.
type Attestation struct {
	State  string `json:"state"` // unsigned | signed
	Bundle string `json:"bundle,omitempty"`
}

// EvidenceReport is the canonical EvidenceReport.v0 output contract (Architecture §7).
type EvidenceReport struct {
	SchemaVersion    string         `json:"schemaVersion"`
	RunID            string         `json:"runId"`
	ToolVersion      string         `json:"toolVersion"`
	GeneratedAt      string         `json:"generatedAt"`
	PolicyDigest     string         `json:"policyDigest"`
	PolicySource     string         `json:"policySource"`
	SourceContext    SourceContext  `json:"sourceContext"`
	Status           Status         `json:"status"`
	ExitCode         int            `json:"exitCode"`
	IncompleteReason string         `json:"incompleteReason,omitempty"`
	Groups           []string       `json:"groups"`
	Findings         []Finding      `json:"findings"`
	Redaction        redact.Summary `json:"redaction"`
	Attestation      Attestation    `json:"attestation"`
	EffectiveLang    string         `json:"-"` // ngôn ngữ hiển thị nội bộ (không xuất vào JSON/SARIF)
}

// DetectSourceContext populates SourceContext from standard CI env vars or defaults to local.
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
