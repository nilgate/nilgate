package infrastructure

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

type drizzleV1SnapshotPayload struct {
	DDL   *[]json.RawMessage  `json:"ddl"`
	Delta *drizzleV1DeltaJSON `json:"delta"`
}

type drizzleV1DeltaJSON struct {
	Upserts []json.RawMessage `json:"upserts"`
	Removes []string          `json:"removes"`
	Renames []DrizzleV1Rename `json:"renames"`
}

type parsedV1Payload struct {
	hasDDL   bool
	hasDelta bool
	ddl      map[string]DrizzleV1Entity
	delta    DrizzleV1Delta
}

type v1EntityMeta struct {
	Key        string          `json:"key"`
	EntityType string          `json:"entityType"`
	Schema     string          `json:"schema"`
	Table      string          `json:"table"`
	Name       string          `json:"name"`
	Columns    json.RawMessage `json:"columns"`
}

func parseV1SnapshotPayload(raw []byte) (parsedV1Payload, bool) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return parsedV1Payload{}, true
	}
	var payload drizzleV1SnapshotPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return parsedV1Payload{}, false
	}
	var out parsedV1Payload
	if payload.DDL != nil {
		out.hasDDL = true
		out.ddl = make(map[string]DrizzleV1Entity, len(*payload.DDL))
		for _, item := range *payload.DDL {
			ent, ok := normalizeV1Entity(item)
			if !ok {
				return parsedV1Payload{}, false
			}
			out.ddl[ent.Key] = ent
		}
	}
	if payload.Delta != nil {
		out.hasDelta = true
		delta, ok := parseV1Delta(*payload.Delta)
		if !ok {
			return parsedV1Payload{}, false
		}
		out.delta = delta
	}
	return out, true
}

func parseV1Delta(raw drizzleV1DeltaJSON) (DrizzleV1Delta, bool) {
	var out DrizzleV1Delta
	for _, item := range raw.Upserts {
		ent, ok := normalizeV1Entity(item)
		if !ok {
			return DrizzleV1Delta{}, false
		}
		out.Upserts = append(out.Upserts, ent)
	}
	for _, rem := range raw.Removes {
		if k := strings.TrimSpace(rem); k != "" {
			out.Removes = append(out.Removes, k)
		}
	}
	for _, ren := range raw.Renames {
		from, to := strings.TrimSpace(ren.From), strings.TrimSpace(ren.To)
		if from == "" || to == "" {
			return DrizzleV1Delta{}, false
		}
		out.Renames = append(out.Renames, DrizzleV1Rename{From: from, To: to})
	}
	return out, true
}

func normalizeV1Entity(raw json.RawMessage) (DrizzleV1Entity, bool) {
	canon, ok := canonicalizeJSONObject(raw)
	if !ok {
		return DrizzleV1Entity{}, false
	}
	var meta v1EntityMeta
	if err := json.Unmarshal(canon, &meta); err != nil {
		return DrizzleV1Entity{}, false
	}
	entityType := strings.TrimSpace(meta.EntityType)
	schema := strings.TrimSpace(meta.Schema)
	if schema == "" && isSchemaScopedV1EntityType(entityType) {
		schema = "public"
	}
	table := strings.TrimSpace(meta.Table)
	name := strings.TrimSpace(meta.Name)
	effectiveName := name
	if effectiveName == "" && len(meta.Columns) > 0 {
		var rawCols []string
		if json.Unmarshal(meta.Columns, &rawCols) == nil && len(rawCols) > 0 {
			cols := make([]string, 0, len(rawCols))
			for _, c := range rawCols {
				if t := strings.TrimSpace(c); t != "" {
					cols = append(cols, t)
				}
			}
			slices.Sort(cols)
			effectiveName = strings.Join(cols, ",")
		}
	}
	key := strings.TrimSpace(meta.Key)
	if key == "" {
		if entityType == "" && schema == "" && table == "" && effectiveName == "" {
			return DrizzleV1Entity{}, false
		}
		key = entityType + ":" + schema + ":" + table + ":" + effectiveName
	}
	return DrizzleV1Entity{
		Key: key, EntityType: entityType, Schema: schema, Table: table, Name: name, Raw: canon,
	}, true
}

func canonicalizeJSONObject(raw json.RawMessage) (json.RawMessage, bool) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return json.RawMessage(out), true
}

func isSchemaScopedV1EntityType(entityType string) bool {
	switch entityType {
	case "tables", "columns", "indexes", "pks", "fks", "uniques", "checks", "enums", "policies", "views", "sequences":
		return true
	default:
		return false
	}
}

func applyEntityKeyRename(ent DrizzleV1Entity, newKey string) DrizzleV1Entity {
	ent.Key = newKey
	parts := strings.SplitN(newKey, ":", 4)
	if len(parts) != 4 {
		return ent
	}
	ent.EntityType, ent.Schema, ent.Table, ent.Name = parts[0], parts[1], parts[2], parts[3]
	var obj map[string]any
	if err := json.Unmarshal(ent.Raw, &obj); err != nil || obj == nil {
		return ent
	}
	if _, hasKey := obj["key"]; hasKey {
		obj["key"] = newKey
	}
	if parts[0] != "" {
		obj["entityType"] = parts[0]
	}
	if parts[1] != "" {
		obj["schema"] = parts[1]
	}
	if parts[2] != "" || obj["table"] != nil {
		obj["table"] = parts[2]
	}
	if parts[3] != "" {
		obj["name"] = parts[3]
	}
	if raw, err := json.Marshal(obj); err == nil {
		ent.Raw = json.RawMessage(raw)
	}
	return ent
}
