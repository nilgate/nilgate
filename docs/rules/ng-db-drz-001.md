---
ruleId: "NG-DB-DRZ-001"
title: "Drizzle migration graph integrity violation"
group: "db"
family: "DRZ"
stage: "stage1"
defaultSeverity: "error"
modeCeiling: "blocking"
businessRules:
  - "BR-018"
  - "BR-019"
docsUrl: "https://nilgate.ap.vn/docs/rules/ng-db-drz-001"
squawkRule: ""
activeByDefault: true
configurableParams: false
---

# NG-DB-DRZ-001 — Drizzle migration graph integrity violation

NG-DB-DRZ-001 blocks broken Drizzle migration histories before deployment, catching split-head branches in `drizzle-journal-v0`, cycles or disconnected components in `drizzle-dag-v1`, duplicate tags, orphan SQL files, and missing paired snapshot files. Reconciling migration metadata in pull requests prevents partial schema rollouts and silent migration runner failures in production environments.

## Properties

| Property | Value |
| --- | --- |
| Rule ID | `NG-DB-DRZ-001` |
| Family | `DRZ` |
| Default Severity | `error` |
| Mode Ceiling | `blocking` |
| Stage | `stage1` |
| Business Rules | `BR-018`, `BR-019` |
| Docs URL | https://nilgate.ap.vn/docs/rules/ng-db-drz-001 |

## Examples

### Bad

```json
{
  "id": "00000000-0000-4000-8000-000000000003",
  "prevId": "00000000-0000-4000-8000-000000000001",
  "version": "7",
  "dialect": "postgresql"
}
```

### Good

```json
{
  "id": "00000000-0000-4000-8000-000000000003",
  "prevId": "00000000-0000-4000-8000-000000000002",
  "version": "7",
  "dialect": "postgresql"
}
```

## Configuration

This rule runs automatically without extra rule-specific parameters; configure only `mode: advisory | blocking | off`.

```yaml
version: "0"
groups:
  db:
    ormProfile: auto
    migrationsDir: drizzle
rules:
  NG-DB-DRZ-001:
    mode: blocking
```
