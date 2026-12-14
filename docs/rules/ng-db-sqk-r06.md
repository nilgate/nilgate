---
ruleId: "NG-DB-SQK-R06"
title: "Direct UNIQUE constraint creation"
group: "db"
family: "SQK-R"
stage: "stage1"
defaultSeverity: "warning"
modeCeiling: "blocking"
businessRules:
  - "BR-022"
  - "BR-026"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-sqk-r06"
squawkRule: "disallowed-unique-constraint"
activeByDefault: true
configurableParams: false
---

# NG-DB-SQK-R06 — Direct UNIQUE constraint creation

NG-DB-SQK-R06 flags `ALTER TABLE ... ADD CONSTRAINT ... UNIQUE (...)` statements that implicitly build a backing unique index under an `ACCESS EXCLUSIVE` lock, stalling reads and writes until the index scan finishes. Instead, build a `UNIQUE` index concurrently in an out-of-band file first, then promote it via `UNIQUE USING INDEX`.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-SQK-R06` |
| Family | `SQK-R` |
| Default Severity | `warning` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-022`, `BR-026` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-sqk-r06 |

## Examples

### Bad

```sql
ALTER TABLE public.users ADD CONSTRAINT uq_users_email UNIQUE (email);
```

### Good

```sql
-- Step 1 (out-of-band file, outside transaction):
CREATE UNIQUE INDEX CONCURRENTLY uq_users_email_idx ON public.users (email);

-- Step 2 (transactional migration): fast metadata promotion
SET lock_timeout = '2s';
ALTER TABLE public.users ADD CONSTRAINT uq_users_email UNIQUE USING INDEX uq_users_email_idx;
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
rules:
  NG-DB-SQK-R06:
    mode: blocking
```
