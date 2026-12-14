---
ruleId: "NG-DB-SQK-L06"
title: "DROP TABLE during rollout"
group: "db"
family: "SQK-L"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-l06"
squawkRule: "ban-drop-table"
activeByDefault: false
configurableParams: false
---

# NG-DB-SQK-L06 — DROP TABLE during rollout

NG-DB-SQK-L06 is the opt-in auxiliary Squawk check flagging `DROP TABLE` statements that acquire an `ACCESS EXCLUSIVE` lock and break older application containers still querying the table during rolling deployments. By default NilGate delegates destructive reference checks to `NG-DB-DRZ-005`, and teams can enable `NG-DB-SQK-L06` for unconditional drop bans.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-L06` |
| Family | `SQK-L` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-l06 |

## Examples

### Bad

```sql
DROP TABLE public.legacy_sessions;
```

### Good

```sql
-- Deploy application code removing all legacy_sessions reads/writes first,
-- then drop the table in a subsequent release with a lock timeout:
SET lock_timeout = '2s';
DROP TABLE IF EXISTS public.legacy_sessions;
```

## Configuration

This rule is superseded by `NG-DB-DRZ-005` and inactive by default; enable it explicitly if you want unconditional `DROP TABLE` alerts.

```yaml
version: "0"
rules:
  NG-DB-SQK-L06:
    mode: advisory
```
