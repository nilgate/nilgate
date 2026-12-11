package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
)

// renderAndWriteReport kết xuất báo cáo theo định dạng đích và ghi ra tệp hoặc stdout.
func renderAndWriteReport(groupName, format, lang, targetKey, outPath string, rep *report.EvidenceReport, stdout, stderr io.Writer) int {
	var rendered []byte
	var err error
	switch format {
	case "text":
		rendered = []byte(report.RenderText(rep, lang))
	case "json":
		rendered, err = json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "nilgate %s: encode json: %v\n", groupName, err)
			return exitcode.ToolError
		}
		rendered = append(rendered, '\n')
	case "sarif":
		rendered, err = report.RenderSARIF(rep)
		if err != nil {
			fmt.Fprintf(stderr, "nilgate %s: encode sarif: %v\n", groupName, err)
			return exitcode.ToolError
		}
		rendered = append(rendered, '\n')
	case "markdown":
		rendered = []byte(report.RenderMarkdown(rep, lang, targetKey))
	default:
		fmt.Fprintf(stderr, "nilgate %s: unsupported --format %q (supported: text, json, sarif, markdown)\n", groupName, format)
		return exitcode.ToolError
	}

	if outPath != "" {
		cleanOut := filepath.Clean(outPath)
		if err := os.WriteFile(cleanOut, rendered, 0o600); err != nil {
			fmt.Fprintf(stderr, "nilgate %s: write output %q: %v\n", groupName, cleanOut, err)
			return exitcode.ToolError
		}
	} else {
		_, _ = stdout.Write(rendered)
	}
	return rep.ExitCode
}
