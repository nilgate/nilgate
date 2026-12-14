---
ruleId: "NG-DB-RLS-003"
title: "All PERMISSIVE RLS policies dropped without replacement"
group: "db"
family: "RLS"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-027"
  - "BR-028"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-rls-003"
squawkRule: ""
activeByDefault: true
configurableParams: true
---

# NG-DB-RLS-003 — All PERMISSIVE RLS policies dropped without replacement

NG-DB-RLS-003 warns when a migration drops every `PERMISSIVE` policy covering one or more commands (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) on an RLS-enabled table without creating a replacement policy in the final state. Because PostgreSQL RLS defaults to deny-all without a permissive policy, unreplaced drops silently break application access.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-RLS-003` |
| Family | `RLS` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-027`, `BR-028` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-rls-003 |

## Examples

### Bad

```sql
-- Drops the only PERMISSIVE policy on profiles, leaving authenticated users locked out
DROP POLICY profiles_owner_select ON public.profiles;
```

### Good

```sql
-- Drop and replace in the same migration so final coverage remains intact
DROP POLICY profiles_owner_select ON public.profiles;

CREATE POLICY profiles_owner_select_v2
  ON public.profiles
  FOR SELECT
  TO authenticated
  USING (auth.uid() = id);
```

## Configuration

Configure `groups.db.rls` scope and rule enforcement mode in `nilgate.yaml`.

```yaml
version: "0"
groups:
  db:
    rls:
      mode: auto
      exposedSchemas:
        - public
      publicReadTables: []
rules:
  NG-DB-RLS-003:
    mode: blocking
```
