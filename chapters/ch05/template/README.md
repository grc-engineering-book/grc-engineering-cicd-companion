# northgate-grc

Compliance automation for Northgate Health Data: control records, automated
checks, policies and evidence collection.

| Folder | Purpose | Owner |
| --- | --- | --- |
| `controls/` | One YAML record per control: requirement, implementation, owners | GRC |
| `checks/` | Python checks that verify technical conditions | GRC engineering |
| `policies/` | Rego policies evaluated in pipelines | GRC engineering, platform |
| `evidence/` | Evidence written by workflows only; never edited by hand | Automation |
| `schemas/` | JSON Schemas for control and evidence records | GRC engineering |
| `docs/` | Procedures, runbooks, responsibility matrix | GRC |
| `.github/workflows/` | Scheduled collection and pull request checks | GRC engineering |

## Rules for this repository

- Every change reaches `main` through a reviewed pull request.
- Files under `evidence/` are written by the collection workflow. Pull requests
  that edit them by hand are rejected by CODEOWNERS review.
- Report a security problem using the process in `SECURITY.md`, not an issue.
