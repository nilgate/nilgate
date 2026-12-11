package report

import (
	"encoding/json"

	"github.com/nilgate/nilgate/internal/exitcode"
)

// SARIF 2.1.0 minimal schema structs strictly following Architecture §7.2.
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
}

type sarifInvocation struct {
	ExecutionSuccessful            bool                `json:"executionSuccessful"`
	ToolConfigurationNotifications []sarifNotification `json:"toolConfigurationNotifications,omitempty"`
	ToolExecutionNotifications     []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      sarifMessage      `json:"message"`
	Locations    []sarifLocation   `json:"locations,omitempty"`
	Suppressions []sarifSuppressed `json:"suppressions,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifSuppressed struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

// RenderSARIF kết xuất EvidenceReport.v0 sang SARIF 2.1.0 JSON theo §7.2:
//   - Exit 0 (PASS / chỉ advisory): executionSuccessful=true, advisory -> warning/note
//   - Exit 1 (FAIL): executionSuccessful=true, blocking -> error
//   - Exit 2 (ToolError): executionSuccessful=false + toolConfigurationNotifications
//   - Exit 3 (INCOMPLETE): executionSuccessful=false + toolExecutionNotifications
func RenderSARIF(rep *EvidenceReport) ([]byte, error) {
	inv := buildSARIFInvocation(rep)
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		results = append(results, buildSARIFResult(f))
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "nilgate",
					Version:        rep.ToolVersion,
					InformationURI: "https://nilgate.ap.vn",
				},
			},
			Invocations: []sarifInvocation{inv},
			Results:     results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func buildSARIFInvocation(rep *EvidenceReport) sarifInvocation {
	inv := sarifInvocation{
		ExecutionSuccessful: rep.ExitCode == exitcode.Pass || rep.ExitCode == exitcode.Fail,
	}
	switch rep.ExitCode {
	case exitcode.ToolError:
		reason := rep.IncompleteReason
		if reason == "" {
			reason = "nilgate tool or configuration error"
		}
		inv.ToolConfigurationNotifications = []sarifNotification{
			{Level: "error", Message: sarifMessage{Text: StripANSI(reason)}},
		}
	case exitcode.Incomplete:
		reason := rep.IncompleteReason
		if reason == "" {
			reason = "verification could not complete safely"
		}
		inv.ToolExecutionNotifications = []sarifNotification{
			{Level: "warning", Message: sarifMessage{Text: StripANSI(reason)}},
		}
	}
	return inv
}

func buildSARIFResult(f Finding) sarifResult {
	level := "warning"
	if f.Mode == "blocking" && !f.Suppressed {
		level = "error"
	} else if f.Severity == SeverityInfo {
		level = "note"
	}
	res := sarifResult{
		RuleID:  f.RuleID,
		Level:   level,
		Message: sarifMessage{Text: StripANSI(f.Message)},
	}
	if f.Location.File != "" {
		pl := sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: StripANSI(f.Location.File)},
		}
		if f.Location.StartLine > 0 {
			pl.Region = &sarifRegion{
				StartLine:   f.Location.StartLine,
				EndLine:     f.Location.EndLine,
				StartColumn: f.Location.Column,
			}
		}
		res.Locations = []sarifLocation{{PhysicalLocation: pl}}
	}
	if f.Suppressed {
		res.Suppressions = []sarifSuppressed{{
			Kind:          "inSource",
			Justification: StripANSI(f.SuppressionReason),
		}}
	}
	return res
}
