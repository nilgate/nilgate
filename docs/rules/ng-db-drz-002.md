---
ruleId: "NG-DB-DRZ-002"
title: "Transaction-incompatible DDL inside transaction"
group: "db"
family: "DRZ"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-021"
  - "BR-022"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-drz-002"
squawkRule: ""
activeByDefault: true
configurableParams: true
---

# NG-DB-DRZ-002 — Transaction-incompatible DDL inside transaction

NG-DB-DRZ-002 detects PostgreSQL statements that cannot execute inside a transaction block, including `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX CONCURRENTLY`, `VACUUM`, and `ALTER TYPE ... ADD VALUE` inside explicit or runner-wrapped transactions. Moving these operations into `outOfBandDir` files prevents mid-deploy runner crashes and broken migration states.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-DRZ-002` |
| Family | `DRZ` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-021`, `BR-022` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-drz-002 |

## Examples

### Bad

```sql
-- Inside drizzle/0004_orders_idx.sql wrapped in BEGIN/COMMIT by Drizzle runner
CREATE INDEX CONCURRENTLY idx_orders_user_id ON public.orders (user_id);
```

### Good

```sql
-- Move to drizzle/out-of-band/0004_orders_idx.sql executed outside a transaction
SET lock_timeout = '2s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_user_id ON public.orders (user_id);
```

### Partitioned Tables (3-Step Procedure)

PostgreSQL forbids `CREATE INDEX CONCURRENTLY` directly on a partitioned parent table. Use the 3-step procedure across transactional and out-of-band files:

```sql
-- Step 1 (transactional migration): create invalid parent index metadata only
CREATE INDEX idx_events_created_at ON ONLY public.events (created_at);

-- Step 2 (out-of-band file, outside transaction): build each child partition index concurrently
CREATE INDEX CONCURRENTLY idx_events_2026_created_at ON public.events_2026 (created_at);

-- Step 3 (transactional migration): attach the built child index to the parent index
ALTER INDEX public.idx_events_created_at ATTACH PARTITION public.idx_events_2026_created_at;
```

## Configuration

Configure `groups.db.runnerWrapsInTx` and `groups.db.outOfBandDir` alongside rule mode (`advisory | blocking | off`).

```yaml
version: "0"
groups:
  db:
    runnerWrapsInTx: true
    outOfBandDir: drizzle/out-of-band
rules:
  NG-DB-DRZ-002:
    mode: blocking
```
