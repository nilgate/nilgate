---
ruleId: "NG-DB-SQK-R08"
title: "ALTER DOMAIN ADD CONSTRAINT"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r08"
squawkRule: "ban-alter-domain-with-add-constraint"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R08 — ALTER DOMAIN ADD CONSTRAINT

NG-DB-SQK-R08 catches `ALTER DOMAIN ... ADD CONSTRAINT` statements that validate a new rule across every column of every table referencing that domain while holding heavy locks. To avoid multi-table lock contention during migrations, add the domain constraint with `NOT VALID` first and run `ALTER DOMAIN ... VALIDATE CONSTRAINT` separately.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R08` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r08 |

## Examples

### Bad

```sql
ALTER DOMAIN public.email_text ADD CONSTRAINT email_has_at CHECK (position('@' in VALUE) > 1);
```

### Good

```sql
SET lock_timeout = '2s';
ALTER DOMAIN public.email_text
  ADD CONSTRAINT email_has_at CHECK (position('@' in VALUE) > 1) NOT VALID;

ALTER DOMAIN public.email_text VALIDATE CONSTRAINT email_has_at;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R08:
    mode: blocking
```
