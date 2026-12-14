---
ruleId: "NG-DB-SQK-R05"
title: "Non-concurrent index deletion"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r05"
squawkRule: "require-concurrent-index-deletion"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R05 — Non-concurrent index deletion

NG-DB-SQK-R05 catches `DROP INDEX` statements that omit `CONCURRENTLY`, because a non-concurrent drop acquires an `ACCESS EXCLUSIVE` lock that queues behind long-running queries and blocks all incoming reads and writes. Executing `DROP INDEX CONCURRENTLY` in an `outOfBandDir` file outside a transaction removes unused indexes safely online.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R05` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r05 |

## Examples

### Bad

```sql
DROP INDEX IF EXISTS public.idx_orders_legacy_status;
```

### Good

```sql
-- Place in drizzle/out-of-band/0008_drop_legacy_idx.sql outside a transaction
SET lock_timeout = '2s';
DROP INDEX CONCURRENTLY IF EXISTS public.idx_orders_legacy_status;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R05:
    mode: blocking
```
