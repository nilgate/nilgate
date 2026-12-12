package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

type canonicalRuleDigest struct {
	ID   string `json:"id"`
	Mode Mode   `json:"mode"`
}

type canonicalRLSDigest struct {
	Mode             string   `json:"mode"`
	ExposedSchemas   []string `json:"exposedSchemas"`
	PublicReadTables []string `json:"publicReadTables"`
}

type canonicalDBDigest struct {
	ORMProfile      string             `json:"ormProfile"`
	MigrationsDir   string             `json:"migrationsDir"`
	OutOfBandDir    string             `json:"outOfBandDir"`
	RunnerWrapsInTx bool               `json:"runnerWrapsInTx"`
	Squawk          SquawkPolicy       `json:"squawk"`
	RLS             canonicalRLSDigest `json:"rls"`
	Snapshot        SnapshotPolicy     `json:"snapshot"`
}

type canonicalGroupsDigest struct {
	DB canonicalDBDigest `json:"db"`
}

type canonicalPolicyDigestPayload struct {
	Version     string                `json:"version"`
	DefaultMode Mode                  `json:"defaultMode"`
	DiffScope   DiffScopeConfig       `json:"diffScope"`
	Approvers   []string              `json:"approvers"`
	Rules       []canonicalRuleDigest `json:"rules"`
	Groups      canonicalGroupsDigest `json:"groups"`
}

// PolicyDigest tính mã băm SHA-256 tất định trên toàn bộ trường chính sách (loại trừ trường hiển thị lang).
func (c Config) PolicyDigest() string {
	db := c.Groups.DB
	payload := canonicalPolicyDigestPayload{
		Version:     c.Version,
		DefaultMode: c.DefaultMode,
		DiffScope:   c.DiffScope,
		Approvers:   canonicalStringSet(c.Approvers),
		Rules:       canonicalRules(c.Rules),
		Groups: canonicalGroupsDigest{
			DB: canonicalDBDigest{
				ORMProfile:      db.ORMProfile,
				MigrationsDir:   db.MigrationsDir,
				OutOfBandDir:    db.OutOfBandDir,
				RunnerWrapsInTx: db.RunnerWrapsInTx,
				Squawk:          db.Squawk,
				RLS: canonicalRLSDigest{
					Mode:             db.RLS.Mode,
					ExposedSchemas:   canonicalStringSet(db.RLS.ExposedSchemas),
					PublicReadTables: canonicalStringSet(db.RLS.PublicReadTables),
				},
				Snapshot: db.Snapshot,
			},
		},
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func canonicalRules(rules map[string]RulePolicy) []canonicalRuleDigest {
	keys := make([]string, 0, len(rules))
	for k := range rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]canonicalRuleDigest, 0, len(keys))
	for _, k := range keys {
		out = append(out, canonicalRuleDigest{ID: k, Mode: rules[k].Mode})
	}
	return out
}

// canonicalStringSet sao chép, sắp xếp và khử trùng danh sách chuỗi; luôn trả lát cắt không nil ([]).
func canonicalStringSet(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	cp := append([]string(nil), items...)
	sort.Strings(cp)
	out := make([]string, 0, len(cp))
	for _, item := range cp {
		if len(out) == 0 || out[len(out)-1] != item {
			out = append(out, item)
		}
	}
	return out
}
