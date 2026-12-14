---
ruleId: "NG-DB-RLS-001"
title: "Exposed table missing Row Level Security"
group: "db"
family: "RLS"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-027"
  - "BR-028"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-rls-001"
squawkRule: ""
activeByDefault: true
configurableParams: true
---

# NG-DB-RLS-001 — Exposed table missing Row Level Security

NG-DB-RLS-001 verifies the final Row Level Security state of every table in `exposedSchemas` when the RLS profile is active (via `supabase/config.toml`, historical RLS SQL, or `mode: on`). Blocking tables created without `ENABLE ROW LEVEL SECURITY` or disabled via `DISABLE ROW LEVEL SECURITY` prevents accidental full-table exposure through PostgREST APIs.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-RLS-001` |
| Family | `RLS` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-027`, `BR-028` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-rls-001 |

## Examples

### Bad

```sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);
```

### Good

```sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY invoices_owner_select
  ON public.invoices
  FOR SELECT
  TO authenticated
  USING (auth.uid() = user_id);
```

## Configuration

Configure activation mode and exposed schemas under `groups.db.rls` in `nilgate.yaml`.

```yaml
version: "0"
groups:
  db:
    rls:
      mode: auto # auto | on | off
      exposedSchemas:
        - public
      publicReadTables: []
rules:
  NG-DB-RLS-001:
    mode: blocking
```
