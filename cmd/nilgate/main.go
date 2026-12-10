package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/version"
)

const usageText = `nilgate — open-source pre-release verification gates for CI (Apache-2.0)

Usage:
  nilgate <command> [flags]

Commands:
  version      Print build version and platform metadata (--json supported)
  help         Show this help message

Planned verification groups (see https://nilgate.ap.vn/lo-trinh):
  db           PostgreSQL & Drizzle migration safety checks (launches in v0.1.0 / M1)
  web          Web layout & runtime diagnostics (planned)
  trust        Actual license & container layer checks (planned)
  ops          Docker Compose, access & webhook checks (planned)
  ai           Offline AI eval & RAG audit checks (planned)

Exit codes (precedence 2 > 1 > 3 > 0):
  0  PASS (no blocking findings; advisory findings may be present)
  1  FAIL (one or more blocking rule findings)
  2  TOOL / CONFIG ERROR (invalid CLI usage, config, or internal error)
  3  INCOMPLETE (verification could not finish safely; never reported as PASS)
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return exitcode.Pass
	}

	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return exitcode.Pass

	case "-v", "--version", "version":
		info := version.Current()
		if len(args) > 1 {
			if len(args) == 2 && args[1] == "--json" {
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(info); err != nil {
					fmt.Fprintf(stderr, "nilgate: encode version json: %v\n", err)
					return exitcode.ToolError
				}
				return exitcode.Pass
			}
			fmt.Fprintf(stderr, "nilgate: unknown flag for version: %q\n", args[1])
			return exitcode.ToolError
		}
		fmt.Fprintln(stdout, info.String())
		return exitcode.Pass

	case "db", "web", "trust", "ops", "ai":
		// Fail-closed per D6: unimplemented verification groups return INCOMPLETE (3), never PASS (0).
		fmt.Fprintf(stderr, "nilgate %s: not yet available in %s (M0 pre-release). See https://nilgate.ap.vn/lo-trinh for release milestones.\n",
			args[0], version.Version)
		return exitcode.Incomplete

	default:
		fmt.Fprintf(stderr, "nilgate: unknown command %q\nRun 'nilgate --help' for usage.\n", args[0])
		return exitcode.ToolError
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
