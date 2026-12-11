package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nilgate/nilgate/internal/engine"
	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/groups/db"
	"github.com/nilgate/nilgate/internal/redact"
)

const (
	// ErrDBConnForbiddenInGate là mã lỗi chuẩn khi truyền cờ kết nối CSDL trực tiếp vào cổng kiểm chứng (SPEC-013 S-013.2).
	ErrDBConnForbiddenInGate = "ERR_DB_CONN_FORBIDDEN_IN_GATE"
	// ErrCLIInvalidArgs là mã lỗi chuẩn cho subcommand hoặc đối số CLI không hợp lệ.
	ErrCLIInvalidArgs = "ERR_CLI_INVALID_ARGS"
)

const dbUsageText = `nilgate db [check] — PostgreSQL & Drizzle pre-release migration safety gate

Usage:
  nilgate db [check] [flags]

Flags:
  --config <path>        Path to nilgate.yaml (auto-discovered if omitted)
  --policy-base <ref>    Trusted git ref for blocking policy (anti-PR tamper)
  --base <ref>           Git base ref for PR diff-scoped execution
  --no-diff              Disable PR diff-scoped filtering
  --eval-time <rfc3339>  Evaluation time override (forbidden with --policy-base)
  --format <fmt>         Output format: text | json | sarif | markdown (default: text)
  --lang <en|vi>         Report language (default: config lang or en)
  --target <id>          Monorepo target key for PR comment marker
  --output <path>        Write report to file instead of stdout

Security:
  Direct DB connections (--dsn, --database-url) are forbidden in gate checks (exit 2).
`

type dbCLIOptions struct {
	cfgPath    string
	policyBase string
	diffBase   string
	noDiff     bool
	evalTime   string
	format     string
	cliLang    string
	targetKey  string
	outPath    string
}

func runDB(args []string, stdout, stderr io.Writer) int {
	// SPEC-013 S-013.2 / TC-032: Chặn ngay mọi cờ kết nối DB trực tiếp trước khi phân tích cờ hay nạp WASM.
	if hasForbiddenDBConnectionFlag(args) {
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s: Direct database connections are forbidden in pre-release gate checks; provide a signed CatalogSnapshot.\n", ErrDBConnForbiddenInGate)
		return exitcode.ToolError
	}
	if len(args) > 0 && args[0] == "check" {
		args = args[1:]
	}
	if len(args) > 0 && isHelpArg(args[0]) {
		_, _ = fmt.Fprint(stdout, dbUsageText)
		return exitcode.Pass
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s: unknown subcommand or unexpected argument (run 'nilgate db --help' for usage)\n", ErrCLIInvalidArgs)
		return exitcode.ToolError
	}

	opts, earlyCode, done := parseDBFlags(args, stdout, stderr)
	if done {
		return earlyCode
	}
	return executeDBCheck(opts, stdout, stderr)
}

func parseDBFlags(args []string, stdout, stderr io.Writer) (dbCLIOptions, int, bool) {
	fs := flag.NewFlagSet("nilgate db check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var opts dbCLIOptions
	var lang string
	fs.StringVar(&opts.cfgPath, "config", "", "Path to nilgate.yaml")
	fs.StringVar(&opts.policyBase, "policy-base", "", "Trusted git ref for blocking policy")
	fs.StringVar(&opts.diffBase, "base", "", "Git base ref for PR diff-scoped execution")
	fs.BoolVar(&opts.noDiff, "no-diff", false, "Disable PR diff-scoped filtering")
	fs.StringVar(&opts.evalTime, "eval-time", "", "Evaluation time override in RFC3339 (forbidden with --policy-base)")
	fs.StringVar(&opts.format, "format", "text", "Output format: text | json | sarif | markdown")
	fs.StringVar(&lang, "lang", "en", "Report language: en | vi")
	fs.StringVar(&opts.targetKey, "target", "db", "Target key for PR comment marker")
	fs.StringVar(&opts.outPath, "output", "", "Optional output file path")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			_, _ = fmt.Fprint(stdout, dbUsageText)
			return dbCLIOptions{}, exitcode.Pass, true
		}
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s: invalid CLI flags (run 'nilgate db --help' for usage)\n", ErrCLIInvalidArgs)
		return dbCLIOptions{}, exitcode.ToolError, true
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s: unexpected positional arguments (run 'nilgate db --help' for usage)\n", ErrCLIInvalidArgs)
		return dbCLIOptions{}, exitcode.ToolError, true
	}
	cliLang, ok := validateGroupOverrideFlags(fs, "db", opts.policyBase, opts.evalTime, lang, stderr)
	if !ok {
		return dbCLIOptions{}, exitcode.ToolError, true
	}
	opts.cliLang = cliLang
	return opts, 0, false
}

func executeDBCheck(opts dbCLIOptions, stdout, stderr io.Writer) int {
	eng := newKernel()
	rep, err := eng.Execute(context.Background(), engine.Options{
		ConfigPath:       opts.cfgPath,
		TrustedBaseRef:   opts.policyBase,
		DiffBaseRef:      opts.diffBase,
		DisableDiff:      opts.noDiff,
		EvalTimeOverride: opts.evalTime,
		Lang:             opts.cliLang,
		Groups:           []string{"db"},
		RegisteredRules:  db.RegisteredRules(),
		CommentScanner:   db.CommentScanner(),
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s\n", sanitizeStderrError(err))
		return exitcode.ToolError
	}
	renderLang := rep.EffectiveLang
	if renderLang == "" {
		renderLang = "en"
	}
	cwd, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "nilgate db check: %s\n", sanitizeStderrError(err))
		return exitcode.ToolError
	}
	return renderAndWriteReport(cwd, "db", opts.format, renderLang, opts.targetKey, opts.outPath, rep, stdout, stderr)
}

func sanitizeStderrError(err error) string {
	if err == nil {
		return ""
	}
	return redact.EncodeText(redact.New().Text(err.Error()))
}

func hasForbiddenDBConnectionFlag(args []string) bool {
	for _, arg := range args {
		low := strings.ToLower(strings.TrimSpace(arg))
		switch {
		case low == "--dsn", low == "-dsn", strings.HasPrefix(low, "--dsn="), strings.HasPrefix(low, "-dsn="):
			return true
		case low == "--database-url", low == "-database-url", strings.HasPrefix(low, "--database-url="), strings.HasPrefix(low, "-database-url="):
			return true
		}
	}
	return false
}

func isHelpArg(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "--help"
}
