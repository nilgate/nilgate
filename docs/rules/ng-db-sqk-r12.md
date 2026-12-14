---
ruleId: "NG-DB-SQK-R12"
title: "Non-concurrent DETACH PARTITION"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r12"
squawkRule: "require-concurrent-partition-detach"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R12 — Non-concurrent DETACH PARTITION

NG-DB-SQK-R12 flags `ALTER TABLE ... DETACH PARTITION` commands that omit `CONCURRENTLY`, because standard detachment acquires an `ACCESS EXCLUSIVE` lock on the entire partitioned parent table and stalls queries across all active partitions. Executing `DETACH PARTITION ... CONCURRENTLY` in an `outOfBandDir` file outside a transaction detaches partitions with minimal lock impact.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R12` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r12 |

## Examples

### Bad

```sql
ALTER TABLE public.events DETACH PARTITION public.events_2024;
```

### Good

```sql
-- Place in drizzle/out-of-band/0012_detach_events_2024.sql outside a transaction
SET lock_timeout = '2s';
ALTER TABLE public.events DETACH PARTITION public.events_2024 CONCURRENTLY;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R12:
    mode: blocking
```
