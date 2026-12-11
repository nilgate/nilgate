package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nilgate/nilgate/internal/report"
	"go.yaml.in/yaml/v3"
)

// SchemaVersion là định danh hợp đồng cấu hình Config v0.
const SchemaVersion = "0"

// Mode điều khiển cách một phát hiện tác động tới mã thoát của cổng (mặc định Advisory-First).
type Mode string

const (
	ModeAdvisory Mode = "advisory"
	ModeBlocking Mode = "blocking"
	ModeOff      Mode = "off"
)

// Config biểu diễn tệp cấu hình nilgate.yaml (Config.v0).
type Config struct {
	Version     string                `yaml:"version" json:"version"`
	Lang        string                `yaml:"lang,omitempty" json:"lang,omitempty"`
	DefaultMode Mode                  `yaml:"defaultMode,omitempty" json:"defaultMode,omitempty"`
	DiffScope   DiffScopeConfig       `yaml:"diffScope,omitempty" json:"diffScope,omitempty"`
	Rules       map[string]RulePolicy `yaml:"rules,omitempty" json:"rules,omitempty"`
	Groups      map[string]yaml.Node  `yaml:"groups,omitempty" json:"-"`
}

// DiffScopeConfig cấu hình phạm vi quét theo thay đổi PR mặc định (--base).
type DiffScopeConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	BaseRef string `yaml:"baseRef,omitempty" json:"baseRef,omitempty"`
}

// RulePolicy cấu hình chế độ cưỡng chế của từng mã quy tắc.
type RulePolicy struct {
	Mode Mode `yaml:"mode" json:"mode"`
}

// LoadedConfig gói cấu hình hợp lệ kèm nguồn chính sách, SHA commit chuẩn và phát hiện giả mạo (nếu có).
type LoadedConfig struct {
	Config        Config
	ConfigPath    string
	BaseCommitSHA string
	PolicyDigest  string          // sha256:<hex> tính trên chính sách cưỡng chế chuẩn hóa
	PolicySource  string          // "default" | "working-tree" | "git:<baseCommitSHA>"
	TamperFinding *report.Finding // NG-CORE-POL-001 khi working tree lệch chính sách nhánh chuẩn
}

// Default trả về cấu hình nền Advisory-First không cần tệp cấu hình.
func Default() Config {
	return Config{
		Version:     SchemaVersion,
		Lang:        "en",
		DefaultMode: ModeAdvisory,
		DiffScope:   DiffScopeConfig{Enabled: true},
		Rules:       map[string]RulePolicy{},
	}
}

// Parse kiểm tra và giải mã dữ liệu YAML/JSON thành cấu trúc Config.v0 với KnownFields(true).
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
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Config{}, fmt.Errorf("%s: multi-document YAML configuration is not supported", ErrConfigSchemaInvalid)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate thực thi các bất biến hợp lệ của Config.v0.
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

// EffectiveMode trả về chế độ cưỡng chế hiệu lực cho một mã quy tắc (mặc định Advisory).
func (c Config) EffectiveMode(ruleID string) Mode {
	if rp, ok := c.Rules[ruleID]; ok && rp.Mode != "" {
		return rp.Mode
	}
	if c.DefaultMode != "" {
		return c.DefaultMode
	}
	return ModeAdvisory
}

// PolicyDigest tính mã băm SHA-256 tất định trên các trường chính sách cưỡng chế.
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

// DiscoverConfigPath phân giải đường dẫn chỉ định hoặc dò tệp cấu hình trong thư mục làm việc.
func DiscoverConfigPath(workDir, explicitPath string) string {
	if explicitPath != "" {
		return explicitPath
	}
	for _, candidate := range defaultConfigCandidates {
		full := filepath.Join(workDir, candidate)
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// Load nạp cấu hình; khi có trustedBaseRef thì phân giải SHA và dò trực tiếp cây Git chuẩn trước working tree.
func Load(workDir, explicitPath, trustedBaseRef string) (*LoadedConfig, error) {
	if trustedBaseRef != "" {
		return loadTrustedBase(workDir, explicitPath, trustedBaseRef)
	}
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
		return nil, fmt.Errorf("%s: read config %q: %w", ErrConfigSchemaInvalid, relPath, err)
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: Configuration file does not match GatePolicy schema (%s)", ErrConfigSchemaInvalid, relPath)
	}
	return &LoadedConfig{
		Config:       cfg,
		ConfigPath:   relPath,
		PolicyDigest: cfg.PolicyDigest(),
		PolicySource: "working-tree",
	}, nil
}
