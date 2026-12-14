---
ruleId: "NG-DB-SQK-L08"
title: "In-place RENAME TABLE"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l08"
squawkRule: "renaming-table"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L08 — In-place RENAME TABLE

NG-DB-SQK-L08 is an opt-in auxiliary Squawk check flagging `ALTER TABLE ... RENAME TO`, because renaming a live table breaks every query issued by running application instances until all pods finish restarting. NilGate checks active code references via `NG-DB-DRZ-005` by default; prefer creating a new table or compatibility view for zero-downtime renames.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L08` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l08 |

## Examples

### Bad

```sql
ALTER TABLE public.customers RENAME TO accounts;
```

### Good

```sql
-- Expose a read/write compatibility view during migration before retiring the old name
CREATE VIEW public.accounts AS SELECT * FROM public.customers;
```

## Configuration

This rule is superseded by `NG-DB-DRZ-005` and inactive by default; enable it explicitly if you want unconditional `RENAME TABLE` alerts.

```yaml
version: "0"
rules:
  NG-DB-SQK-L08:
    mode: advisory
```
