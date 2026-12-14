---
ruleId: "NG-DB-SQK-R04"
title: "Blocking column type change"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r04"
squawkRule: "changing-column-type"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R04 — Blocking column type change

NG-DB-SQK-R04 warns on `ALTER TABLE ... ALTER COLUMN ... TYPE` statements that can rewrite the entire table and rebuild dependent indexes while holding an `ACCESS EXCLUSIVE` lock. On production tables, use an expand-and-contract rollout by adding a new column, backfilling rows in bounded batches, switching application queries, and dropping the old column later.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R04` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r04 |

## Examples

### Bad

```sql
ALTER TABLE public.payments ALTER COLUMN amount TYPE bigint;
```

### Good

```sql
-- Phase 1: add the new column without rewriting the table, then backfill in batches
SET lock_timeout = '2s';
ALTER TABLE public.payments ADD COLUMN amount_v2 bigint;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R04:
    mode: blocking
```
