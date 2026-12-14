---
ruleId: "NG-DB-SQK-R13"
title: "VACUUM FULL in migration"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r13"
squawkRule: "prefer-repack"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R13 — VACUUM FULL in migration

NG-DB-SQK-R13 flags `VACUUM FULL` statements inside SQL migrations because `VACUUM FULL` rewrites the entire table into a new disk file while holding an `ACCESS EXCLUSIVE` lock that completely blocks both reads and writes. Remove `VACUUM FULL` from migrations and schedule online bloat reclamation using `pg_repack` or regular autovacuum tuning.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R13` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r13 |

## Examples

### Bad

```sql
VACUUM FULL public.orders;
```

### Good

```sql
-- Tune autovacuum thresholds in DDL instead of running VACUUM FULL in migrations
ALTER TABLE public.orders SET (autovacuum_vacuum_scale_factor = 0.05);
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R13:
    mode: blocking
```
