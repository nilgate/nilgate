---
ruleId: "NG-DB-SQK-L10"
title: "Forbidden DROP DATABASE"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l10"
squawkRule: "ban-drop-database"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-L10 — Forbidden DROP DATABASE

NG-DB-SQK-L10 flags any `DROP DATABASE` command appearing inside SQL migration files because dropping an entire database destroys all schemas, roles, extensions, and application data permanently and cannot be rolled back inside a transaction. Keep database provisioning and decommissioning strictly inside controlled infrastructure-as-code workflows, never inside application migration scripts.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L10` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l10 |

## Examples

### Bad

```sql
DROP DATABASE IF EXISTS staging_app;
```

### Good

```sql
-- Scope application migrations strictly to table/schema objects inside the target database
SET lock_timeout = '2s';
DROP TABLE IF EXISTS public.scratch_staging_import;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-L10:
    mode: blocking
```
