---
ruleId: "NG-DB-SQK-R15"
title: "Avoid fixed-length CHAR(n)"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r15"
squawkRule: "ban-char-field"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-R15 — Avoid fixed-length CHAR(n)

NG-DB-SQK-R15 is an opt-in rule that warns against PostgreSQL `CHAR(n)` / `CHARACTER(n)` columns. Fixed-length `CHAR(n)` silently pads stored values with trailing spaces, offers no speed advantage over `TEXT`, and triggers a full table rewrite whenever its length changes. Prefer `TEXT` with an explicit `CHECK` length constraint validated via `NOT VALID`.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R15` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r15 |

## Examples

### Bad

```sql
ALTER TABLE public.countries ADD COLUMN iso_code char(2);
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.countries ADD COLUMN iso_code text;
ALTER TABLE public.countries
  ADD CONSTRAINT countries_iso_code_len CHECK (char_length(iso_code) = 2) NOT VALID;
ALTER TABLE public.countries VALIDATE CONSTRAINT countries_iso_code_len;
```

## Configuration

This rule is inactive by default; enable it explicitly in `nilgate.yaml` by setting `mode: advisory` or `mode: blocking`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R15:
    mode: advisory
```
