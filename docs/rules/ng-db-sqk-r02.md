---
ruleId: "NG-DB-SQK-R02"
title: "Constraint added without NOT VALID"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r02"
squawkRule: "constraint-missing-not-valid"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R02 — Constraint added without NOT VALID

NG-DB-SQK-R02 detects `ADD CONSTRAINT` statements for foreign keys or `CHECK` constraints that omit `NOT VALID`, forcing PostgreSQL to scan the entire table while holding an intrusive lock that blocks concurrent queries. Adding the constraint `NOT VALID` first and running `VALIDATE CONSTRAINT` separately uses a lighter `SHARE UPDATE EXCLUSIVE` lock.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R02` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r02 |

## Examples

### Bad

```sql
ALTER TABLE public.orders
  ADD CONSTRAINT fk_orders_user
  FOREIGN KEY (user_id) REFERENCES public.users (id);
```

### Good

```sql
SET lock_timeout = '2s';
ALTER TABLE public.orders
  ADD CONSTRAINT fk_orders_user
  FOREIGN KEY (user_id) REFERENCES public.users (id) NOT VALID;

ALTER TABLE public.orders VALIDATE CONSTRAINT fk_orders_user;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R02:
    mode: blocking
```
