---
ruleId: "NG-DB-SQK-R09"
title: "Adding column with volatile DEFAULT"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r09"
squawkRule: "adding-field-with-default"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R09 — Adding column with volatile DEFAULT

NG-DB-SQK-R09 flags `ALTER TABLE ... ADD COLUMN ... DEFAULT <volatile>` statements where PostgreSQL cannot use fast metadata defaults (such as `random()` or `gen_random_uuid()`), triggering a full table rewrite under an `ACCESS EXCLUSIVE` lock. Add the column nullable first, set the default for new inserts, and backfill existing rows in batches.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R09` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r09 |

## Examples

### Bad

```sql
ALTER TABLE public.sessions ADD COLUMN token uuid NOT NULL DEFAULT gen_random_uuid();
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.sessions ADD COLUMN token uuid;
ALTER TABLE public.sessions ALTER COLUMN token SET DEFAULT gen_random_uuid();
-- Backfill NULL rows in bounded batches before enforcing NOT NULL via CHECK NOT VALID.
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R09:
    mode: blocking
```
