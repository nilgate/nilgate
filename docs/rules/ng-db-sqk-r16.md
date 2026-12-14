---
ruleId: "NG-DB-SQK-R16"
title: "TRUNCATE CASCADE in migration"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r16"
squawkRule: "ban-truncate-cascade"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R16 — TRUNCATE CASCADE in migration

NG-DB-SQK-R16 flags `TRUNCATE ... CASCADE` statements in SQL migrations because PostgreSQL acquires recursive `ACCESS EXCLUSIVE` locks and wipes rows across every table linked by foreign keys, including child tables not named in the statement. Avoid `TRUNCATE ... CASCADE` in production DDL and remove obsolete rows explicitly in bounded batches instead.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R16` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r16 |

## Examples

### Bad

```sql
TRUNCATE TABLE public.temp_imports CASCADE;
```

### Good

```sql
-- Delete targeted rows explicitly in bounded batches outside destructive CASCADE DDL
DELETE FROM public.temp_imports
WHERE id IN (
  SELECT id FROM public.temp_imports WHERE status = 'expired' LIMIT 1000
);
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R16:
    mode: blocking
```
