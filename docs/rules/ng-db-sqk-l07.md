---
ruleId: "NG-DB-SQK-L07"
title: "DROP COLUMN during rollout"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l07"
squawkRule: "ban-drop-column"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L07 — DROP COLUMN during rollout

NG-DB-SQK-L07 is the opt-in auxiliary Squawk check flagging `ALTER TABLE ... DROP COLUMN`, which holds an `ACCESS EXCLUSIVE` lock and immediately fails `SELECT *` or ORM queries from running application replicas still expecting the column. NilGate uses `NG-DB-DRZ-005` by default for reference-aware checking; enable `NG-DB-SQK-L07` for unconditional warnings.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L07` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l07 |

## Examples

### Bad

```sql
ALTER TABLE public.users DROP COLUMN fax_number;
```

### Good

```sql
-- Release 1: remove fax_number from Drizzle schema and application code.
-- Release 2 (next migration): drop the column safely with lock_timeout:
SET lock_timeout = '2s';
ALTER TABLE public.users DROP COLUMN IF EXISTS fax_number;
```

## Configuration

This rule is superseded by `NG-DB-DRZ-005` and inactive by default; enable it explicitly if you want unconditional `DROP COLUMN` alerts.

```yaml
version: "0"
rules:
  NG-DB-SQK-L07:
    mode: advisory
```
