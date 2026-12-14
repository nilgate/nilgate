---
ruleId: "NG-DB-DRZ-004"
title: "Historical migration mutation"
group: "db"
family: "DRZ"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-018"
  - "BR-057"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-drz-004"
squawkRule: ""
activeByDefault: true
configurableParams: false
---

# NG-DB-DRZ-004 — Historical migration mutation

NG-DB-DRZ-004 compares migration artifacts against the trusted base branch and blocks any pull request that edits, renames, or deletes previously committed SQL files or snapshots. Because production databases record applied migrations by hash and sequence, mutating historical migrations causes silent drift between fresh environments and live production databases.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-DRZ-004` |
| Family | `DRZ` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-018`, `BR-057` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-drz-004 |

## Examples

### Bad

```sql
-- Modifying already-merged drizzle/0000_init.sql to add a column retroactively
CREATE TABLE public.accounts (
  id uuid PRIMARY KEY,
  plan text NOT NULL DEFAULT 'free'
);
```

### Good

```sql
-- Leave drizzle/0000_init.sql untouched and add a new forward migration drizzle/0003_add_plan.sql
ALTER TABLE public.accounts ADD COLUMN plan text NOT NULL DEFAULT 'free';
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-DRZ-004:
    mode: blocking
```
