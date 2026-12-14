---
ruleId: "NG-DB-SQK-R11"
title: "Non-concurrent REINDEX"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r11"
squawkRule: "require-concurrent-reindex"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R11 — Non-concurrent REINDEX

NG-DB-SQK-R11 catches `REINDEX TABLE`, `REINDEX INDEX`, and `REINDEX SCHEMA` statements executed without `CONCURRENTLY`. Non-concurrent reindexing acquires `ACCESS EXCLUSIVE` or `SHARE` locks that stall production reads and writes until every index page finishes rebuilding. Run `REINDEX ... CONCURRENTLY` inside an `outOfBandDir` file outside any transaction block.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R11` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r11 |

## Examples

### Bad

```sql
REINDEX INDEX public.idx_orders_created_at;
```

### Good

```sql
-- Place in drizzle/out-of-band/0011_reindex_orders.sql outside a transaction
SET lock_timeout = '2s';
REINDEX INDEX CONCURRENTLY public.idx_orders_created_at;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R11:
    mode: blocking
```
