package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
	"github.com/nilgate/nilgate/internal/report"
	"github.com/nilgate/nilgate/internal/version"
)

func TestRunHelpAndVersion(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"--help"}, &out, &errOut); code != exitcode.Pass {
		t.Fatalf("--help exit=%d, want %d", code, exitcode.Pass)
	}
	if !strings.Contains(out.String(), "Exit codes (precedence 2 > 1 > 3 > 0)") {
		t.Fatalf("unexpected help output: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run([]string{"version", "--json"}, &out, &errOut); code != exitcode.Pass {
		t.Fatalf("version --json exit=%d, want %d (stderr=%s)", code, exitcode.Pass, errOut.String())
	}
	var info version.Info
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("invalid version json: %v", err)
	}
	if info.Version == "" || info.GoVersion == "" {
		t.Fatalf("incomplete version info: %+v", info)
	}
}

func TestRunConfigValidateDefault(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"config", "validate", "--json"}, &out, &errOut)
	if code != exitcode.Pass {
		t.Fatalf("config validate exit=%d, want 0 (stderr=%s)", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"policyDigest": "sha256:`) {
		t.Fatalf("expected policyDigest in output: %s", out.String())
	}
}

func TestRunPlannedSubcommandEmitsEvidenceReportIncomplete(t *testing.T) {
	for _, cmd := range []string{"db", "web", "trust", "ops", "ai"} {
		var out, errOut bytes.Buffer
		code := run([]string{cmd, "--format", "json"}, &out, &errOut)
		if code != exitcode.Incomplete {
			t.Errorf("command %q exit=%d, want %d (INCOMPLETE)", cmd, code, exitcode.Incomplete)
		}
		var rep report.EvidenceReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Errorf("command %q did not emit valid EvidenceReport JSON: %v (out=%s)", cmd, err, out.String())
			continue
		}
		if rep.Status != report.StatusIncomplete || !rep.Redaction.CanaryPassed {
			t.Errorf("command %q unexpected report status=%s canary=%v", cmd, rep.Status, rep.Redaction.CanaryPassed)
		}
	}
}

func TestRunUnknownCommandReturnsToolError(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"does-not-exist"}, &out, &errOut); code != exitcode.ToolError {
		t.Fatalf("unknown command exit=%d, want %d", code, exitcode.ToolError)
	}
}
