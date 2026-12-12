package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/nilgate/nilgate/internal/config"
	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/groups/db"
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
  --eval-time <rfc3339>  Evaluation time override (forbidden with --policy-base)
  --format <fmt>         Output format: text | json | sarif | markdown (default: text)
  --lang <en|vi>         Report language (default: config lang or en)
  --target <id>          Monorepo target key for PR comment marker
  --output <path>        Write report to file instead of stdout

Exit codes (precedence 2 > 1 > 3 > 0):
  0  PASS (no blocking findings; advisory findings may be present)
  1  FAIL (one or more blocking rule findings)
  2  TOOL / CONFIG ERROR (invalid CLI usage, config, or internal error)
  3  INCOMPLETE (verification could not finish safely; never reported as PASS)
`

var newKernel = func() *engine.Engine {
	eng := engine.New()
	eng.Register(db.New())
	return eng
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stdout, usageText)
		return exitcode.Pass
	}

	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usageText)
		return exitcode.Pass

	case "-v", "--version", "version":
		return runVersion(args[1:], stdout, stderr)

	case "config":
		return runConfig(args[1:], stdout, stderr)

	case "db":
		return runDB(args[1:], stdout, stderr)

	case "web", "trust", "ops", "ai":
		return runGroup(args[0], args[1:], stdout, stderr)

	default:
		_, _ = fmt.Fprintf(stderr, "nilgate: unknown command %q\nRun 'nilgate --help' for usage.\n", args[0])
		return exitcode.ToolError
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	info := version.Current()
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, info.String())
		return exitcode.Pass
	}
	if len(args) == 1 && args[0] == "--json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(info); err != nil {
			_, _ = fmt.Fprintf(stderr, "nilgate: encode version json: %v\n", err)
			return exitcode.ToolError
		}
		return exitcode.Pass
	}
	_, _ = fmt.Fprintf(stderr, "nilgate: unknown flag for version: %q\n", args[0])
	return exitcode.ToolError
}

func runConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: nilgate config validate [--config <path>] [--policy-base <ref>] [--json]")
		return exitcode.ToolError
	}
	subCmd, rest := args[0], args[1:]
	if subCmd != "validate" {
		_, _ = fmt.Fprintln(stderr, "usage: nilgate config validate [--config <path>] [--policy-base <ref>] [--json]")
		return exitcode.ToolError
	}
	fs := flag.NewFlagSet("config validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "Path to nilgate.yaml")
	policyBase := fs.String("policy-base", "", "Trusted git ref for blocking policy")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(rest); err != nil {
		return exitcode.ToolError
	}

	cwd, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate config validate: %v\n", err)
		return exitcode.ToolError
	}
	loaded, err := config.Load(cwd, *cfgPath, *policyBase)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate config validate: %v\n", err)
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

	_, _ = fmt.Fprintf(stdout, "config valid (source=%s, defaultMode=%s, rules=%d, policyDigest=%s)\n",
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
	evalTime := fs.String("eval-time", "", "Evaluation time override in RFC3339 (forbidden with --policy-base)")
	format := fs.String("format", "text", "Output format: text | json | sarif | markdown")
	lang := fs.String("lang", "en", "Report language: en | vi")
	targetKey := fs.String("target", groupName, "Target key for PR comment marker")
	outPath := fs.String("output", "", "Optional output file path")
	if err := fs.Parse(args); err != nil {
		return exitcode.ToolError
	}

	cliLang, ok := validateGroupOverrideFlags(fs, groupName, *policyBase, *evalTime, *lang, stderr)
	if !ok {
		return exitcode.ToolError
	}

	eng := newKernel()
	rep, err := eng.Execute(context.Background(), engine.Options{
		ConfigPath:       *cfgPath,
		TrustedBaseRef:   *policyBase,
		DiffBaseRef:      *diffBase,
		DisableDiff:      *noDiff,
		EvalTimeOverride: *evalTime,
		Lang:             cliLang,
		Groups:           []string{groupName},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate %s: %v\n", groupName, err)
		return exitcode.ToolError
	}

	renderLang := rep.EffectiveLang
	if renderLang == "" {
		renderLang = "en"
	}
	cwd, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate %s: %v\n", groupName, err)
		return exitcode.ToolError
	}
	return renderAndWriteReport(cwd, groupName, *format, renderLang, *targetKey, *outPath, rep, stdout, stderr)
}

func validateGroupOverrideFlags(fs *flag.FlagSet, groupName, policyBase, evalTime, lang string, stderr io.Writer) (string, bool) {
	var langSet, evalTimeSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "lang":
			langSet = true
		case "eval-time":
			evalTimeSet = true
		}
	})
	cliLang := ""
	if langSet {
		cliLang = lang
		if cliLang != "en" && cliLang != "vi" {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: unsupported --lang %q (supported: en, vi)\n", groupName, cliLang)
			return "", false
		}
	}
	if evalTimeSet && evalTime == "" {
		if policyBase != "" {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: %s: Evaluation clock override is forbidden when running with a locked policy base\n", groupName, config.ErrCodeClockOverrideForbidden)
		} else {
			_, _ = fmt.Fprintf(stderr, "nilgate %s: %s: invalid evaluation time override (expected RFC3339)\n", groupName, config.ErrConfigSchemaInvalid)
		}
		return "", false
	}
	return cliLang, true
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
