---
ruleId: "NG-DB-SQK-R07"
title: "CREATE DOMAIN with inline constraint"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r07"
squawkRule: "ban-create-domain-with-constraint"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R07 — CREATE DOMAIN with inline constraint

NG-DB-SQK-R07 discourages `CREATE DOMAIN` definitions that embed `CHECK` or `NOT NULL` constraints directly inside the domain type. Because future changes to domain constraints trigger cascading locks across every table column sharing that domain, prefer plain base types paired with table-level `CHECK` constraints validated online with `NOT VALID`.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R07` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r07 |

## Examples

### Bad

```sql
CREATE DOMAIN public.positive_cents AS integer CHECK (VALUE > 0);
```

### Good

```sql
CREATE TABLE public.line_items (
  id uuid PRIMARY KEY,
  amount_cents integer NOT NULL,
  CONSTRAINT line_items_amount_positive CHECK (amount_cents > 0)
);
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R07:
    mode: blocking
```
