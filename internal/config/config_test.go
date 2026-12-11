package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndPolicyDigestDeterminism(t *testing.T) {
	a, err := Parse([]byte(`
version: "0"
lang: en
defaultMode: advisory
rules:
  NG-DB-DRZ-002:
    mode: blocking
  NG-DB-DRZ-001:
    mode: blocking
`))
	if err != nil {
		t.Fatalf("Parse a failed: %v", err)
	}
	b, err := Parse([]byte(`
version: "0"
lang: vi
defaultMode: advisory
rules:
  NG-DB-DRZ-001:
    mode: blocking
  NG-DB-DRZ-002:
    mode: blocking
`))
	if err != nil {
		t.Fatalf("Parse b failed: %v", err)
	}
	if a.PolicyDigest() != b.PolicyDigest() {
		t.Fatalf("PolicyDigest should be deterministic & independent of rule order/lang: %s != %s", a.PolicyDigest(), b.PolicyDigest())
	}
	if !strings.HasPrefix(a.PolicyDigest(), "sha256:") {
		t.Fatalf("expected sha256 prefix, got %s", a.PolicyDigest())
	}
}

func TestLoadTrustedBasePolicyPreventsPRTampering(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("init", "-b", "main")
	baseYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: blocking\n"
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(baseYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "nilgate.yaml")
	run("commit", "-m", "base trusted policy")

	// Untrusted PR tries to disable NG-DB-DRZ-002 in working tree!
	tamperedYAML := "version: \"0\"\ndefaultMode: advisory\nrules:\n  NG-DB-DRZ-002:\n    mode: off\n"
	if err := os.WriteFile(filepath.Join(dir, "nilgate.yaml"), []byte(tamperedYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(dir, "nilgate.yaml", "main")
	if err != nil {
		t.Fatalf("Load with trustedBaseRef failed: %v", err)
	}
	if loaded.Config.EffectiveMode("NG-DB-DRZ-002") != ModeBlocking {
		t.Fatalf("PR tampered with blocking policy! Got mode=%s, want blocking", loaded.Config.EffectiveMode("NG-DB-DRZ-002"))
	}
	if loaded.PolicySource != "git:main" {
		t.Fatalf("expected PolicySource=git:main, got %q", loaded.PolicySource)
	}
}
