package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// SchemaVersion is the Config v0 contract identifier.
const SchemaVersion = "0"

// Mode controls how a finding affects the gate exit code (Advisory-First by default).
type Mode string

const (
	ModeAdvisory Mode = "advisory"
	ModeBlocking Mode = "blocking"
	ModeOff      Mode = "off"
)

// Config represents nilgate.yaml (Config.v0).
type Config struct {
	Version     string                 `yaml:"version" json:"version"`
	Lang        string                 `yaml:"lang,omitempty" json:"lang,omitempty"`
	DefaultMode Mode                   `yaml:"defaultMode,omitempty" json:"defaultMode,omitempty"`
	DiffScope   DiffScopeConfig        `yaml:"diffScope,omitempty" json:"diffScope,omitempty"`
	Rules       map[string]RulePolicy  `yaml:"rules,omitempty" json:"rules,omitempty"`
	Groups      map[string]yaml.Node   `yaml:"groups,omitempty" json:"-"`
}

// DiffScopeConfig configures default PR diff-scoped execution (--base).
type DiffScopeConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	BaseRef string `yaml:"baseRef,omitempty" json:"baseRef,omitempty"`
}

// RulePolicy configures a single rule's enforcement mode.
type RulePolicy struct {
	Mode Mode `yaml:"mode" json:"mode"`
}

// LoadedConfig bundles a validated Config with its trusted blocking policy digest.
type LoadedConfig struct {
	Config       Config
	ConfigPath   string
	PolicyDigest string // sha256:<hex> computed over canonical blocking policy
	PolicySource string // "default" | "working-tree" | "git:<ref>"
}

// Default returns the zero-config Advisory-First baseline.
func Default() Config {
	return Config{
		Version:     SchemaVersion,
		Lang:        "en",
		DefaultMode: ModeAdvisory,
		DiffScope:   DiffScopeConfig{Enabled: true},
		Rules:       map[string]RulePolicy{},
	}
}

// Parse validates and normalizes raw YAML/JSON bytes into a Config.v0 struct.
func Parse(raw []byte) (Config, error) {
	cfg := Default()
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces Config.v0 invariants.
func (c *Config) Validate() error {
	if c.Version == "" {
		c.Version = SchemaVersion
	}
	if c.Version != SchemaVersion {
		return fmt.Errorf("unsupported config version %q (expected %q)", c.Version, SchemaVersion)
	}
	if c.Lang == "" {
		c.Lang = "en"
	}
	if c.Lang != "en" && c.Lang != "vi" {
		return fmt.Errorf("unsupported lang %q (supported: en, vi)", c.Lang)
	}
	if c.DefaultMode == "" {
		c.DefaultMode = ModeAdvisory
	}
	if c.DefaultMode != ModeAdvisory && c.DefaultMode != ModeBlocking {
		return fmt.Errorf("unsupported defaultMode %q (supported: advisory, blocking)", c.DefaultMode)
	}
	if c.Rules == nil {
		c.Rules = map[string]RulePolicy{}
	}
	for id, rp := range c.Rules {
		if strings.TrimSpace(id) == "" {
			return errors.New("rule id in config.rules cannot be empty")
		}
		if rp.Mode != ModeAdvisory && rp.Mode != ModeBlocking && rp.Mode != ModeOff {
			return fmt.Errorf("rule %q has unsupported mode %q (supported: advisory, blocking, off)", id, rp.Mode)
		}
	}
	return nil
}

// EffectiveMode returns the resolved mode for a rule ID (defaulting to Advisory).
func (c Config) EffectiveMode(ruleID string) Mode {
	if rp, ok := c.Rules[ruleID]; ok && rp.Mode != "" {
		return rp.Mode
	}
	if c.DefaultMode != "" {
		return c.DefaultMode
	}
	return ModeAdvisory
}

// PolicyDigest computes a deterministic SHA-256 over the policy-relevant fields
// (version, defaultMode, sorted rules) so EvidenceReport records an auditable
// tamper-evident policy fingerprint (Gate M1).
func (c Config) PolicyDigest() string {
	type canonicalRule struct {
		ID   string `json:"id"`
		Mode Mode   `json:"mode"`
	}
	keys := make([]string, 0, len(c.Rules))
	for k := range c.Rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rules := make([]canonicalRule, 0, len(keys))
	for _, k := range keys {
		rules = append(rules, canonicalRule{ID: k, Mode: c.Rules[k].Mode})
	}
	payload := struct {
		Version     string          `json:"version"`
		DefaultMode Mode            `json:"defaultMode"`
		Rules       []canonicalRule `json:"rules"`
	}{
		Version:     c.Version,
		DefaultMode: c.DefaultMode,
		Rules:       rules,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DiscoverConfigPath resolves an explicit path or looks for nilgate.yaml / .nilgate.yaml.
func DiscoverConfigPath(workDir, explicitPath string) string {
	if explicitPath != "" {
		return explicitPath
	}
	for _, candidate := range []string{"nilgate.yaml", ".nilgate.yaml", "nilgate.yml", ".nilgate.yml"} {
		full := filepath.Join(workDir, candidate)
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// Load reads working-tree config and, when trustedBaseRef is provided, overrides
// the enforcement policy (DefaultMode + Rules) from that trusted git revision so
// an untrusted PR cannot weaken blocking rules (Architecture §8 #14).
func Load(workDir, explicitPath, trustedBaseRef string) (*LoadedConfig, error) {
	relPath := DiscoverConfigPath(workDir, explicitPath)
	if relPath == "" {
		cfg := Default()
		return &LoadedConfig{
			Config:       cfg,
			PolicyDigest: cfg.PolicyDigest(),
			PolicySource: "default",
		}, nil
	}

	fullPath := relPath
	if !filepath.IsAbs(fullPath) {
		fullPath = filepath.Join(workDir, relPath)
	}
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", relPath, err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", relPath, err)
	}

	loaded := &LoadedConfig{
		Config:       cfg,
		ConfigPath:   relPath,
		PolicySource: "working-tree",
	}

	if trustedBaseRef != "" {
		baseRaw, found, err := readFileFromGitRef(workDir, trustedBaseRef, relPath)
		if err != nil {
			return nil, fmt.Errorf("load trusted base policy from %q: %w", trustedBaseRef, err)
		}
		if found {
			baseCfg, err := Parse(baseRaw)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted base config at %s:%s: %w", trustedBaseRef, relPath, err)
			}
			// Lock enforcement policy from trusted base revision while keeping
			// non-security display preferences (e.g. lang) from working config.
			loaded.Config.DefaultMode = baseCfg.DefaultMode
			loaded.Config.Rules = baseCfg.Rules
			loaded.PolicySource = "git:" + trustedBaseRef
		} else {
			// Config did not exist on base branch yet; treat base policy as default Advisory.
			def := Default()
			loaded.Config.DefaultMode = def.DefaultMode
			loaded.Config.Rules = def.Rules
			loaded.PolicySource = "git:" + trustedBaseRef + "(default)"
		}
	}

	loaded.PolicyDigest = loaded.Config.PolicyDigest()
	return loaded, nil
}

func readFileFromGitRef(workDir, ref, relPath string) ([]byte, bool, error) {
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "../") {
		return nil, false, fmt.Errorf("trusted base policy path must be repository-relative: %q", relPath)
	}
	// First verify the ref exists to distinguish missing file from invalid ref.
	verify := exec.Command("git", "-C", workDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err := verify.Run(); err != nil {
		return nil, false, fmt.Errorf("git ref %q not found (check fetch-depth in CI)", ref)
	}

	cmd := exec.Command("git", "-C", workDir, "show", ref+":"+cleanRel)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		stderr := errBuf.String()
		if strings.Contains(stderr, "does not exist") || strings.Contains(stderr, "exists on disk, but not in") {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("git show %s:%s failed: %s", ref, cleanRel, strings.TrimSpace(stderr))
	}
	return out.Bytes(), true, nil
}
