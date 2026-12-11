package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/version"
)

const usageText = `nilgate — open-source pre-release verification gates for CI (Apache-2.0)

Usage:
  nilgate <command> [flags]

Core commands:
  config validate    Validate nilgate.yaml and print trusted policyDigest
  version            Print build version and platform metadata (--json supported)
  help               Show this help message

Verification groups (run through Core Gate Engine; plugins plug in from M1+):
  db                 PostgreSQL & Drizzle migration safety checks (M1)
  web                Web layout & runtime diagnostics (M3)
  trust              Actual license & container layer checks (M4)
  ops                Docker Compose, access & webhook checks (M5)
  ai                 Offline AI eval & RAG audit checks (M7)

Common group flags:
  --config <path>        Path to nilgate.yaml (auto-discovered if omitted)
  --policy-base <ref>    Trusted git ref for blocking policy (anti-PR tamper)
  --base <ref>           Git base ref for PR diff-scoped execution
  --no-diff              Disable diff-scoped filtering
  --format <fmt>         Output format: text | json | sarif | markdown (default: text)
  --lang <en|vi>         Report language (default: en)
  --target <id>          Monorepo target key for PR comment marker
  --output <path>        Write report to file instead of stdout

Exit codes (precedence 2 > 1 > 3 > 0):
  0  PASS (no blocking findings; advisory findings may be present)
  1  FAIL (one or more blocking rule findings)
  2  TOOL / CONFIG ERROR (invalid CLI usage, config, or internal error)
  3  INCOMPLETE (verification could not finish safely; never reported as PASS)
`

func newKernel() *engine.Engine {
	// Core Kernel initializes with no domain plugins registered yet.
	// Verification groups (starting with `nilgate db` in M1) register via eng.Register(...).
	return engine.New()
}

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

	case "config":
		return runConfig(args[1:], stdout, stderr)

	case "db", "web", "trust", "ops", "ai":
		return runGroup(args[0], args[1:], stdout, stderr)

	default:
		fmt.Fprintf(stderr, "nilgate: unknown command %q\nRun 'nilgate --help' for usage.\n", args[0])
		return exitcode.ToolError
	}
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "validate" {
		fmt.Fprintln(stderr, "usage: nilgate config validate [--config <path>] [--policy-base <ref>] [--json]")
		return exitcode.ToolError
	}
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to nilgate.yaml")
	policyBase := fs.String("policy-base", "", "Trusted git ref for blocking policy")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args[1:]); err != nil {
		return exitcode.ToolError
	}

	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "nilgate config validate: %v\n", err)
		return exitcode.ToolError
	}
	loaded, err := config.Load(cwd, *cfgPath, *policyBase)
	if err != nil {
		fmt.Fprintf(stderr, "nilgate config validate: %v\n", err)
		return exitcode.ToolError
	}

	if *asJSON {
		out := map[string]any{
			"valid":        true,
			"configPath":   loaded.ConfigPath,
			"policySource": loaded.PolicySource,
			"policyDigest": loaded.PolicyDigest,
			"defaultMode":  loaded.Config.DefaultMode,
			"lang":         loaded.Config.Lang,
			"ruleCount":    len(loaded.Config.Rules),
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return exitcode.Pass
	}

	fmt.Fprintf(stdout, "config valid (source=%s, defaultMode=%s, rules=%d, policyDigest=%s)\n",
		loaded.PolicySource, loaded.Config.DefaultMode, len(loaded.Config.Rules), loaded.PolicyDigest)
	return exitcode.Pass
}

func runGroup(groupName string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nilgate "+groupName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to nilgate.yaml")
	policyBase := fs.String("policy-base", "", "Trusted git ref for blocking policy")
	diffBase := fs.String("base", "", "Git base ref for PR diff-scoped execution")
	noDiff := fs.Bool("no-diff", false, "Disable PR diff-scoped filtering")
	format := fs.String("format", "text", "Output format: text | json | sarif | markdown")
	lang := fs.String("lang", "en", "Report language: en | vi")
	targetKey := fs.String("target", groupName, "Target key for PR comment marker")
	outPath := fs.String("output", "", "Optional output file path")
	if err := fs.Parse(args); err != nil {
		return exitcode.ToolError
	}

	if *lang != "en" && *lang != "vi" {
		fmt.Fprintf(stderr, "nilgate %s: unsupported --lang %q (supported: en, vi)\n", groupName, *lang)
		return exitcode.ToolError
	}

	eng := newKernel()
	rep, err := eng.Execute(context.Background(), engine.Options{
		ConfigPath:     *cfgPath,
		TrustedBaseRef: *policyBase,
		DiffBaseRef:    *diffBase,
		DisableDiff:    *noDiff,
		Groups:         []string{groupName},
	})
	if err != nil {
		fmt.Fprintf(stderr, "nilgate %s: %v\n", groupName, err)
		return exitcode.ToolError
	}

	var rendered []byte
	switch *format {
	case "text":
		rendered = []byte(report.RenderText(rep, *lang))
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
		rendered = []byte(report.RenderMarkdown(rep, *lang, *targetKey))
	default:
		fmt.Fprintf(stderr, "nilgate %s: unsupported --format %q (supported: text, json, sarif, markdown)\n", groupName, *format)
		return exitcode.ToolError
	}

	if *outPath != "" {
		cleanOut := filepath.Clean(*outPath)
		if err := os.WriteFile(cleanOut, rendered, 0o600); err != nil {
			fmt.Fprintf(stderr, "nilgate %s: write output %q: %v\n", groupName, cleanOut, err)
			return exitcode.ToolError
		}
	} else {
		_, _ = stdout.Write(rendered)
	}

	return rep.ExitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
