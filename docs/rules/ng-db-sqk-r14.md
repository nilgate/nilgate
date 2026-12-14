---
ruleId: "NG-DB-SQK-R14"
title: "Prefer TEXT over bounded VARCHAR(n)"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r14"
squawkRule: "prefer-text-field"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-R14 — Prefer TEXT over bounded VARCHAR(n)

NG-DB-SQK-R14 is an opt-in rule that recommends `TEXT` over bounded `VARCHAR(n)` columns in PostgreSQL. Both types share identical storage and performance, yet shrinking a `VARCHAR(n)` limit later requires an `ACCESS EXCLUSIVE` rewrite, whereas a `TEXT` column paired with a `CHECK (char_length(col) <= n)` constraint can be changed safely online.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R14` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r14 |

## Examples

### Bad

```sql
ALTER TABLE public.profiles ADD COLUMN handle varchar(32);
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.profiles ADD COLUMN handle text;
ALTER TABLE public.profiles
  ADD CONSTRAINT profiles_handle_len CHECK (char_length(handle) <= 32) NOT VALID;
ALTER TABLE public.profiles VALIDATE CONSTRAINT profiles_handle_len;
```

## Configuration

This rule is inactive by default; enable it explicitly in `nilgate.yaml` by setting `mode: advisory` or `mode: blocking`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R14:
    mode: advisory
```
