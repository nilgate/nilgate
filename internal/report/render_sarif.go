package report

import (
	"encoding/json"
	"strings"

	"github.com/nilgate/nilgate/internal/exitcode"
)

const (
	sarifVersion          = "2.1.0"
	sarifSchemaURI        = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifInformationURI   = "https://nilgate.ap.vn"
	sarifDefaultToolVer   = "0.1.0"
	sarifSuppressionInSrc = "inSource"
)

// RenderSARIF kết xuất EvidenceReport.v0 sang OASIS SARIF 2.1.0 JSON theo §2.3 & §7.2:
//   - Exit 0 (PASS / chỉ advisory): executionSuccessful=true, advisory -> warning/note
//   - Exit 1 (FAIL): executionSuccessful=true, blocking -> error
//   - Exit 2 (ToolError): executionSuccessful=false + toolConfigurationNotifications
//   - Exit 3 (INCOMPLETE): executionSuccessful=false + toolExecutionNotifications
func RenderSARIF(rep *EvidenceReport) ([]byte, error) {
	if rep == nil {
		rep = &EvidenceReport{SchemaVersion: SchemaVersion, Status: StatusPass, ExitCode: exitcode.Pass}
	}
	rules, ruleIndex := collectSARIFRules(rep.Findings)
	results := make([]sarifResult, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		results = append(results, buildSARIFResult(f, ruleIndex))
	}
	toolVer := StripANSI(rep.ToolVersion)
	if toolVer == "" {
		toolVer = sarifDefaultToolVer
	}
	log := sarifLog{
		Version: sarifVersion,
		Schema:  sarifSchemaURI,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "nilgate",
					Version:        toolVer,
					InformationURI: sarifInformationURI,
					Rules:          rules,
				},
			},
			Language:    normalizeSARIFLanguage(rep.EffectiveLang),
			Invocations: []sarifInvocation{buildSARIFInvocation(rep)},
			Results:     results,
			Properties:  buildSARIFRunProperties(rep),
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func collectSARIFRules(findings []Finding) ([]sarifReportingDescriptor, map[string]int) {
	rules := make([]sarifReportingDescriptor, 0)
	index := make(map[string]int)
	for _, f := range findings {
		id := StripANSI(f.RuleID)
		if id == "" {
			continue
		}
		if idx, exists := index[id]; exists {
			if rules[idx].HelpURI == "" && isSafeDocsURL(f.DocsURL) {
				rules[idx].HelpURI = f.DocsURL
			}
			continue
		}
		desc := sarifReportingDescriptor{ID: id}
		if isSafeDocsURL(f.DocsURL) {
			desc.HelpURI = f.DocsURL
		}
		index[id] = len(rules)
		rules = append(rules, desc)
	}
	return rules, index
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

func buildSARIFResult(f Finding, ruleIndex map[string]int) sarifResult {
	ruleID := StripANSI(f.RuleID)
	res := sarifResult{
		RuleID:       ruleID,
		Level:        resolveSARIFLevel(f),
		Message:      sarifMessage{Text: StripANSI(f.Message)},
		Locations:    buildSARIFLocations(f),
		Suppressions: buildSARIFSuppressions(f),
		Properties:   buildSARIFResultProperties(f),
	}
	if idx, ok := ruleIndex[ruleID]; ok {
		res.RuleIndex = &idx
	}
	return res
}

func resolveSARIFLevel(f Finding) string {
	if f.Mode == "blocking" && !f.Suppressed {
		return "error"
	}
	if f.Severity == SeverityInfo {
		return "note"
	}
	return "warning"
}

func buildSARIFLocations(f Finding) []sarifLocation {
	var loc sarifLocation
	hasLoc := false
	if f.Location.File != "" {
		pl := &sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: encodeSARIFURI(f.Location.File)},
		}
		if f.Location.StartLine >= 1 {
			reg := &sarifRegion{StartLine: f.Location.StartLine}
			if f.Location.EndLine >= f.Location.StartLine {
				reg.EndLine = f.Location.EndLine
			}
			if f.Location.Column >= 1 {
				reg.StartColumn = f.Location.Column
			}
			pl.Region = reg
		}
		loc.PhysicalLocation = pl
		hasLoc = true
	}
	if logical, ok := buildSARIFLogicalLocation(f.TargetObject); ok {
		loc.LogicalLocations = []sarifLogicalLocation{logical}
		hasLoc = true
	}
	if !hasLoc {
		return nil
	}
	return []sarifLocation{loc}
}

func buildSARIFLogicalLocation(target *TargetObject) (sarifLogicalLocation, bool) {
	props := sanitizeTargetObjectMap(target)
	if len(props) == 0 {
		return sarifLogicalLocation{}, false
	}
	schema, table, op := props["schema"], props["table"], props["operation"]
	name := table
	if name == "" {
		name = op
	}
	if name == "" {
		name = schema
	}
	fqn := ""
	if schema != "" && table != "" {
		fqn = schema + "." + table
	}
	propBag := make(map[string]any, len(props))
	for k, v := range props {
		propBag[k] = v
	}
	return sarifLogicalLocation{
		Name:               name,
		FullyQualifiedName: fqn,
		Kind:               "object",
		Properties:         propBag,
	}, true
}

func buildSARIFSuppressions(f Finding) []sarifSuppressed {
	if f.Suppressed {
		return []sarifSuppressed{{
			Kind:          sarifSuppressionInSrc,
			Status:        "accepted",
			Justification: StripANSI(f.SuppressionReason),
		}}
	}
	if strings.EqualFold(f.SuppressionState, "pending") {
		return []sarifSuppressed{{
			Kind:          sarifSuppressionInSrc,
			Status:        "underReview",
			Justification: StripANSI(f.SuppressionReason),
		}}
	}
	return nil
}
