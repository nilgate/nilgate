---
ruleId: "NG-DB-RLS-002"
title: "Always-true PERMISSIVE RLS policy for anon or PUBLIC"
group: "db"
family: "RLS"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-027"
  - "BR-029"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-rls-002"
squawkRule: ""
activeByDefault: true
configurableParams: true
---

# NG-DB-RLS-002 — Always-true PERMISSIVE RLS policy for anon or PUBLIC

NG-DB-RLS-002 evaluates `USING` and `WITH CHECK` predicates on `PERMISSIVE` policies targeting `anon` or `PUBLIC` (including omitted `TO` clauses) using constant folding. Write/all policies folding to constant true fail with `error` (blocking patterns like CVE-2025-48757), while unlisted `SELECT` policies emit `info`, and `AS RESTRICTIVE` policies are exempt.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-RLS-002` |
| Family | `RLS` |
| Default Severity | `error` (`info` for `SELECT` outside `publicReadTables`) |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-027`, `BR-029` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-rls-002 |

## Examples

### Bad

```sql
CREATE POLICY open_all_orders
  ON public.orders
  AS PERMISSIVE
  FOR ALL
  TO PUBLIC
  USING (true)
  WITH CHECK (true);
```

### Good

```sql
CREATE POLICY orders_owner_access
  ON public.orders
  AS PERMISSIVE
  FOR ALL
  TO authenticated
  USING (auth.uid() = user_id)
  WITH CHECK (auth.uid() = user_id);
```

## Configuration

Declare intentionally public read-only catalog tables in `groups.db.rls.publicReadTables` to silence `SELECT` info notices.

```yaml
version: "0"
groups:
  db:
    rls:
      mode: auto
      exposedSchemas:
        - public
      publicReadTables:
        - public.categories
rules:
  NG-DB-RLS-002:
    mode: blocking
```
