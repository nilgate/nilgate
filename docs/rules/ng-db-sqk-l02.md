---
ruleId: "NG-DB-SQK-L02"
title: "Missing SET statement_timeout"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l02"
squawkRule: "require-statement-timeout"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L02 — Missing SET statement_timeout

NG-DB-SQK-L02 is an opt-in rule that warns when migration SQL runs without `SET statement_timeout`. Even after a DDL command acquires its lock quickly, an unbounded backfill or constraint scan can run for minutes and saturate I/O or replication lag. Configure `SET statement_timeout` explicitly to bound worst-case execution duration per statement.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L02` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l02 |

## Examples

### Bad

```sql
SET lock_timeout = '2s';
ALTER TABLE public.orders VALIDATE CONSTRAINT fk_orders_user;
```

### Good

```sql
SET lock_timeout = '2s';
SET statement_timeout = '30s';
ALTER TABLE public.orders VALIDATE CONSTRAINT fk_orders_user;
```

## Configuration

This rule is inactive by default; enable it explicitly in `nilgate.yaml` by setting `mode: advisory` or `mode: blocking`.

```yaml
version: "0"
rules:
  NG-DB-SQK-L02:
    mode: advisory
```
