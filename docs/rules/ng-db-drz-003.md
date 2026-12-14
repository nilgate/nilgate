---
ruleId: "NG-DB-DRZ-003"
title: "SQL and Drizzle snapshot net-state drift"
group: "db"
family: "DRZ"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-023"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-drz-003"
squawkRule: ""
activeByDefault: true
configurableParams: false
---

# NG-DB-DRZ-003 — SQL and Drizzle snapshot net-state drift

NG-DB-DRZ-003 replays your SQL migrations (including linked `outOfBandDir` files) through an in-memory PostgreSQL DDL state model and compares the cumulative net schema against the paired Drizzle snapshot. Catching missing tables, divergent column types, altered nullability, or dropped indexes stops hand-edited SQL from silently desynchronizing future `drizzle-kit generate` runs.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-DRZ-003` |
| Family | `DRZ` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-023` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-drz-003 |

## Examples

### Bad

```sql
-- Hand-edited SQL adds a column that is missing from drizzle/meta/0002_snapshot.json
ALTER TABLE public.orders ADD COLUMN tracking_code text;
```

### Good

```sql
-- Generated via `drizzle-kit generate` so SQL and 0002_snapshot.json stay in sync
ALTER TABLE public.orders ADD COLUMN tracking_code text;
```

```json
{
  "tables": {
    "public.orders": {
      "columns": {
        "tracking_code": { "name": "tracking_code", "type": "text", "notNull": false }
      }
    }
  }
}
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
groups:
  db:
    migrationsDir: drizzle
    outOfBandDir: drizzle/out-of-band
rules:
  NG-DB-DRZ-003:
    mode: blocking
```
