---
ruleId: "NG-DB-SQK-L05"
title: "Uncommitted explicit transaction"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l05"
squawkRule: "ban-uncommitted-transaction"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-L05 — Uncommitted explicit transaction

NG-DB-SQK-L05 flags migration files that open an explicit `BEGIN` or `START TRANSACTION` block without a matching `COMMIT` or `ROLLBACK` before end of file. Leaving a transaction open causes migration runners to either discard DDL silently on disconnect or bleed locks into subsequent scripts. Always close explicit transaction blocks cleanly.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L05` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l05 |

## Examples

### Bad

```sql
BEGIN;
SET lock_timeout = '2s';
ALTER TABLE public.orders ADD COLUMN priority integer;
```

### Good

```sql
BEGIN;
SET lock_timeout = '2s';
ALTER TABLE public.orders ADD COLUMN priority integer;
COMMIT;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-L05:
    mode: blocking
```
