---
ruleId: "NG-DB-SQK-L09"
title: "In-place RENAME COLUMN"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l09"
squawkRule: "renaming-column"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L09 — In-place RENAME COLUMN

NG-DB-SQK-L09 is an opt-in auxiliary Squawk check flagging `ALTER TABLE ... RENAME COLUMN`, which immediately breaks SQL queries and ORM mappings in application instances running the previous release during a rolling deployment. NilGate runs reference-aware checks via `NG-DB-DRZ-005` by default; use expand-and-contract (add, dual-write, backfill, switch, drop) for zero downtime.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L09` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l09 |

## Examples

### Bad

```sql
ALTER TABLE public.users RENAME COLUMN full_name TO display_name;
```

### Good

```sql
-- Phase 1: add display_name alongside full_name, dual-write and backfill in batches,
-- then drop full_name only after all running instances read display_name.
SET lock_timeout = '2s';
ALTER TABLE public.users ADD COLUMN display_name text;
```

## Configuration

This rule is superseded by `NG-DB-DRZ-005` and inactive by default; enable it explicitly if you want unconditional `RENAME COLUMN` alerts.

```yaml
version: "0"
rules:
  NG-DB-SQK-L09:
    mode: advisory
```
