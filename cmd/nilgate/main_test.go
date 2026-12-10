package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nilgate/nilgate/internal/exitcode"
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

func TestRunPlannedSubcommandReturnsIncomplete(t *testing.T) {
	for _, cmd := range []string{"db", "web", "trust", "ops", "ai"} {
		var out, errOut bytes.Buffer
		code := run([]string{cmd}, &out, &errOut)
		if code != exitcode.Incomplete {
			t.Errorf("command %q exit=%d, want %d (INCOMPLETE)", cmd, code, exitcode.Incomplete)
		}
	}
}

func TestRunUnknownCommandReturnsToolError(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"does-not-exist"}, &out, &errOut); code != exitcode.ToolError {
		t.Fatalf("unknown command exit=%d, want %d", code, exitcode.ToolError)
	}
}
