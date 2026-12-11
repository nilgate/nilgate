package report

import (
	"net/url"
	"strings"
)

// Cấu trúc DTO tuân thủ chặt JSON Schema chính thức OASIS SARIF 2.1.0 (04-sdd §2.3 & Architecture §7.2).
type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Language    string            `json:"language,omitempty"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                     `json:"name"`
	Version        string                     `json:"version"`
	InformationURI string                     `json:"informationUri"`
	Rules          []sarifReportingDescriptor `json:"rules,omitempty"`
}

type sarifReportingDescriptor struct {
	ID      string `json:"id"`
	HelpURI string `json:"helpUri,omitempty"`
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
	RuleID       string            `json:"ruleId,omitempty"`
	RuleIndex    *int              `json:"ruleIndex,omitempty"`
	Level        string            `json:"level"`
	Message      sarifMessage      `json:"message"`
	Locations    []sarifLocation   `json:"locations,omitempty"`
	Suppressions []sarifSuppressed `json:"suppressions,omitempty"`
	Properties   map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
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

type sarifLogicalLocation struct {
	Name               string         `json:"name,omitempty"`
	FullyQualifiedName string         `json:"fullyQualifiedName,omitempty"`
	Kind               string         `json:"kind,omitempty"`
	Properties         map[string]any `json:"properties,omitempty"`
}

type sarifSuppressed struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

func buildSARIFResultProperties(f Finding) map[string]any {
	props := map[string]any{"suppressed": f.Suppressed}
	if v := StripANSI(f.Group); v != "" {
		props["group"] = v
	}
	if v := StripANSI(string(f.Severity)); v != "" {
		props["severity"] = v
	}
	if v := StripANSI(f.Mode); v != "" {
		props["mode"] = v
	}
	if v := StripANSI(f.SuppressionState); v != "" {
		props["suppressionState"] = v
	} else if f.Suppressed {
		props["suppressionState"] = "suppressed"
	}
	if target := sanitizeTargetObjectMap(f.TargetObject); len(target) > 0 {
		props["targetObject"] = target
	}
	if v := StripANSI(f.ImpactEstimate); v != "" {
		props["impactEstimate"] = v
	}
	if v := StripANSI(f.SafeFixHint); v != "" {
		props["safeFixHint"] = v
	}
	if isSafeDocsURL(f.DocsURL) {
		props["docsUrl"] = f.DocsURL
	}
	return props
}

func buildSARIFRunProperties(rep *EvidenceReport) map[string]any {
	props := map[string]any{
		"schemaVersion": StripANSI(rep.SchemaVersion),
		"status":        StripANSI(string(rep.Status)),
		"exitCode":      rep.ExitCode,
	}
	if v := StripANSI(rep.RunID); v != "" {
		props["runId"] = v
	}
	if v := StripANSI(rep.PolicyDigest); v != "" {
		props["policyDigest"] = v
	}
	if v := StripANSI(rep.PolicySource); v != "" {
		props["policySource"] = v
	}
	if len(rep.CoverageGaps) > 0 {
		gaps := make([]map[string]any, 0, len(rep.CoverageGaps))
		for _, g := range rep.CoverageGaps {
			gaps = append(gaps, map[string]any{
				"category": StripANSI(g.Category), "ruleId": StripANSI(g.RuleID),
				"file": StripANSI(g.Location.File), "startLine": g.Location.StartLine,
				"construct": StripANSI(g.Construct), "detail": StripANSI(g.Detail),
			})
		}
		props["coverageGaps"] = gaps
	}
	if len(rep.NewSuppressions) > 0 {
		sups := make([]map[string]any, 0, len(rep.NewSuppressions))
		for _, s := range rep.NewSuppressions {
			sups = append(sups, map[string]any{
				"ruleId": StripANSI(s.RuleID), "file": StripANSI(s.Location.File),
				"startLine": s.Location.StartLine, "state": StripANSI(s.State),
				"reason": StripANSI(s.Reason), "approvedBy": StripANSI(s.ApprovedBy),
			})
		}
		props["newSuppressions"] = sups
	}
	return props
}

func sanitizeTargetObjectMap(target *TargetObject) map[string]string {
	if target == nil {
		return nil
	}
	out := make(map[string]string, 3)
	if v := StripANSI(target.Schema); v != "" {
		out["schema"] = v
	}
	if v := StripANSI(target.Table); v != "" {
		out["table"] = v
	}
	if v := StripANSI(target.Operation); v != "" {
		out["operation"] = v
	}
	return out
}

func encodeSARIFURI(raw string) string {
	normalized := strings.ReplaceAll(StripANSI(raw), "\\", "/")
	parts := strings.Split(normalized, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func normalizeSARIFLanguage(lang string) string {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "en":
		return "en"
	case "vi":
		return "vi"
	default:
		return ""
	}
}
