---
ruleId: "NG-DB-PARSE-001"
title: "PostgreSQL SQL syntax parse error"
group: "db"
family: "PARSE"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-012"
  - "BR-020"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-parse-001"
squawkRule: ""
activeByDefault: true
configurableParams: false
---

# NG-DB-PARSE-001 — PostgreSQL SQL syntax parse error

NG-DB-PARSE-001 fires when a target migration file cannot be parsed by NilGate's embedded PostgreSQL 17.7 parser, forcing an `INCOMPLETE` exit code 3 instead of silently passing broken SQL. All raw SQL literals and tokens are redacted at the parser boundary so sensitive values never leak into diagnostics, logs, or pull request comments.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-PARSE-001` |
| Family | `PARSE` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-012`, `BR-020` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-parse-001 |

## Examples

### Bad

```sql
-- Unterminated string literal or malformed DDL fails the PostgreSQL 17.7 parser
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  currency text NOT NULL DEFAULT 'USD
);
```

### Good

```sql
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  currency text NOT NULL DEFAULT 'USD'
);
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`. Note that parser failures still mark the run `INCOMPLETE` (exit code 3) so broken migrations cannot bypass downstream checks.

```yaml
version: "0"
rules:
  NG-DB-PARSE-001:
    mode: blocking
```
