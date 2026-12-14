---
ruleId: "NG-DB-SQK-L03"
title: "CONCURRENTLY inside transaction"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l03"
squawkRule: "ban-concurrent-index-creation-in-transaction"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L03 — CONCURRENTLY inside transaction

NG-DB-SQK-L03 is the auxiliary Squawk counterpart for catching `CREATE INDEX CONCURRENTLY` inside an explicit `BEGIN`/`COMMIT` block. In NilGate, this check is superseded by the native transaction machine rule `NG-DB-DRZ-002` by default to prevent duplicate findings, and can be enabled explicitly when using non-Drizzle rule overrides.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L03` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l03 |

## Examples

### Bad

```sql
BEGIN;
CREATE INDEX CONCURRENTLY idx_users_email ON public.users (email);
COMMIT;
```

### Good

```sql
-- Execute outside any transaction block in outOfBandDir
SET lock_timeout = '2s';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_users_email ON public.users (email);
```

## Configuration

This rule is superseded by `NG-DB-DRZ-002` and inactive by default; configure `mode` explicitly only if needed.

```yaml
version: "0"
rules:
  NG-DB-SQK-L03:
    mode: off
```
