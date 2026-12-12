package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

// renderAndWriteReport kết xuất báo cáo theo định dạng đích và ghi an toàn ra tệp hoặc stdout.
func renderAndWriteReport(workDir, groupName, format, lang, targetKey, outPath string, rep *report.EvidenceReport, stdout, stderr io.Writer) int {
	var rendered []byte
	var err error
	switch format {
	case "text":
		useColor := outPath == "" && report.ShouldUseColor(stdout, os.Getenv)
		rendered = []byte(report.RenderTextWithOptions(rep, lang, report.TextOptions{Color: useColor}))
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: encode json: %v\n", groupName, err)
			return exitcode.ToolError
		}
		rendered = append(rendered, '\n')
	case "sarif":
		rendered, err = report.RenderSARIF(rep)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: encode sarif: %v\n", groupName, err)
			return exitcode.ToolError
		}
		rendered = append(rendered, '\n')
	case "markdown":
		rendered = []byte(report.RenderMarkdown(rep, lang, targetKey))
	default:
		_, _ = fmt.Fprintf(stderr, "nilgate %s: unsupported --format %q (supported: text, json, sarif, markdown)\n", groupName, format)
		return exitcode.ToolError
	}

	if outPath != "" {
		if err := writeReportSafely(workDir, outPath, rendered); err != nil {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: %v\n", groupName, err)
			return exitcode.ToolError
		}
	} else {
		_, _ = stdout.Write(rendered)
	}
	return rep.ExitCode
}
