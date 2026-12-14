---
ruleId: "NG-DB-SQK-L01"
title: "Missing SET lock_timeout"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l01"
squawkRule: "require-lock-timeout"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-L01 — Missing SET lock_timeout

NG-DB-SQK-L01 detects locking DDL migrations that omit `SET lock_timeout`. Without a short lock timeout, an `ALTER TABLE` waiting behind one slow query blocks every subsequent read and write in PostgreSQL's lock queue, quickly cascading into a site-wide outage. Prefix locking migrations with `SET lock_timeout = '2s';` so stalled DDL aborts safely.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L01` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l01 |

## Examples

### Bad

```sql
ALTER TABLE public.orders ADD COLUMN notes text;
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.orders ADD COLUMN notes text;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-L01:
    mode: blocking
```
