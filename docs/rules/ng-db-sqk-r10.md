---
ruleId: "NG-DB-SQK-R10"
title: "Adding SERIAL PRIMARY KEY to existing table"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r10"
squawkRule: "adding-serial-primary-key-field"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R10 — Adding SERIAL PRIMARY KEY to existing table

NG-DB-SQK-R10 warns when adding a `SERIAL PRIMARY KEY` (or `IDENTITY PRIMARY KEY`) column to an existing table, because PostgreSQL rewrites the entire heap to populate sequence values and builds the primary key index under an `ACCESS EXCLUSIVE` lock. Backfill in batches, build a `UNIQUE` index concurrently, then promote it to primary key.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R10` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r10 |

## Examples

### Bad

```sql
ALTER TABLE public.audit_events ADD COLUMN seq_id bigserial PRIMARY KEY;
```

### Good

```sql
-- Step 1: add nullable column with sequence default, backfill in batches, validate NOT NULL.
-- Step 2 (out-of-band): CREATE UNIQUE INDEX CONCURRENTLY uq_audit_events_seq_id ON public.audit_events (seq_id);
-- Step 3: promote existing unique index without full table rebuild:
SET lock_timeout = '2s';
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_pkey PRIMARY KEY USING INDEX uq_audit_events_seq_id;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R10:
    mode: blocking
```
