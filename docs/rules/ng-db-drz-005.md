---
ruleId: "NG-DB-DRZ-005"
title: "Stale application reference to dropped or renamed DB object"
group: "db"
family: "DRZ"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-024"
  - "BR-025"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-drz-005"
squawkRule: ""
activeByDefault: true
configurableParams: false
---

# NG-DB-DRZ-005 — Stale application reference to dropped or renamed DB object

NG-DB-DRZ-005 statically scans TypeScript Drizzle schema definitions, raw SQL queries, and snapshot metadata to find references to tables or columns that are dropped or renamed in the same pull request. Stopping stale references before merge prevents immediate runtime query errors across active application pods during rolling deployments.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-DRZ-005` |
| Family | `DRZ` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-024`, `BR-025` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-drz-005 |

## Examples

### Bad

```sql
-- Migration drops legacy_phone while src/db/schema.ts and API routes still select legacy_phone
ALTER TABLE public.users DROP COLUMN legacy_phone;
```

### Good

```sql
-- Phase 1 release: remove all code reads/writes to legacy_phone and deploy first.
-- Phase 2 migration (next PR): safely drop the unreferenced column.
SET lock_timeout = '2s';
ALTER TABLE public.users DROP COLUMN IF EXISTS legacy_phone;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-DRZ-005:
    mode: blocking
```
