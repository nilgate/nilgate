---
ruleId: "NG-DB-SQK-L04"
title: "Nested transaction blocks"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l04"
squawkRule: "transaction-nesting"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-L04 — Nested transaction blocks

NG-DB-SQK-L04 catches nested `BEGIN` or `COMMIT` commands inside an already open transaction block. PostgreSQL does not support true nested transactions, so an inner `COMMIT` prematurely commits outer migration work and breaks runner atomicity. Remove redundant transaction wrappers or use `SAVEPOINT` and `ROLLBACK TO SAVEPOINT` for partial rollback handling.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L04` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l04 |

## Examples

### Bad

```sql
BEGIN;
ALTER TABLE public.orders ADD COLUMN status text;
BEGIN;
UPDATE public.orders SET status = 'open' WHERE status IS NULL;
COMMIT;
COMMIT;
```

### Good

```sql
BEGIN;
SET lock_timeout = '2s';
ALTER TABLE public.orders ADD COLUMN status text;
SAVEPOINT sp_backfill;
UPDATE public.orders SET status = 'open' WHERE status IS NULL;
RELEASE SAVEPOINT sp_backfill;
COMMIT;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-L04:
    mode: blocking
```
