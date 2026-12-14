---
ruleId: "NG-DB-SQK-R03"
title: "Blocking NOT NULL column addition or enforcement"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r03"
squawkRule: "adding-not-nullable-field"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R03 — Blocking NOT NULL column addition or enforcement

NG-DB-SQK-R03 flags adding a `NOT NULL` column without a safe default or calling `ALTER COLUMN ... SET NOT NULL` directly without a validated `CHECK (col IS NOT NULL)` constraint. Both operations can fail existing writes or lock the table under `ACCESS EXCLUSIVE` while PostgreSQL scans every row to verify non-null values.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R03` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r03 |

## Examples

### Bad

```sql
ALTER TABLE public.users ALTER COLUMN email SET NOT NULL;
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.users
  ADD CONSTRAINT users_email_not_null CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE public.users VALIDATE CONSTRAINT users_email_not_null;
ALTER TABLE public.users ALTER COLUMN email SET NOT NULL;
ALTER TABLE public.users DROP CONSTRAINT users_email_not_null;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R03:
    mode: blocking
```
