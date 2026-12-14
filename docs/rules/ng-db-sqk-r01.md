---
ruleId: "NG-DB-SQK-R01"
title: "Non-concurrent index creation"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r01"
squawkRule: "require-concurrent-index-creation"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R01 — Non-concurrent index creation

NG-DB-SQK-R01 flags `CREATE INDEX` statements executed without `CONCURRENTLY`, because standard index builds hold a `SHARE` lock that blocks all `INSERT`, `UPDATE`, and `DELETE` traffic for the duration of the build. Moving concurrent index creation into `outOfBandDir` files outside a transaction prevents production write outages on busy tables.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R01` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r01 |

## Examples

### Bad

```sql
CREATE INDEX idx_orders_customer_id ON public.orders (customer_id);
```

### Good

```sql
-- Place in drizzle/out-of-band/0005_idx_orders_customer.sql outside a transaction
SET lock_timeout = '2s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_customer_id ON public.orders (customer_id);
```

### Partitioned Tables (3-Step Procedure)

PostgreSQL does not support `CREATE INDEX CONCURRENTLY` directly on a partitioned parent table. Create the parent index `ON ONLY`, build child partition indexes concurrently, then attach them:

```sql
-- Step 1 (transactional migration): create parent index shell without locking children
CREATE INDEX idx_events_tenant_id ON ONLY public.events (tenant_id);

-- Step 2 (out-of-band file, outside transaction): build each child partition index concurrently
CREATE INDEX CONCURRENTLY idx_events_2026_tenant_id ON public.events_2026 (tenant_id);

-- Step 3 (transactional migration): attach the child index to the parent index
ALTER INDEX public.idx_events_tenant_id ATTACH PARTITION public.idx_events_2026_tenant_id;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R01:
    mode: blocking
```
