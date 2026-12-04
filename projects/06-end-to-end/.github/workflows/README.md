# Production schedule

The end-to-end system is a set of scheduled workflows, each in the
repository that owns it. Times are UTC and chosen so each step's inputs
exist before it runs.

| Time | Workflow | Repository | Produces |
| --- | --- | --- | --- |
| on every PR/push | ci + compliance-gate | each application | gate decision |
| 04:37 daily | cloud-posture | grc-posture | AWS/Azure/GCP state |
| 05:29 daily | terraform-drift | claims-platform | drift issue if any |
| 06:17 daily | collect-evidence | grc-evidence | evidence records |
| 06:53 daily | validate-controls | grc-validation | results, OSCAL AR |
| 07:43 daily | remediation-sync | grc-evidence | items.json, issues |
| every 6 h | monitor | grc-monitor | collector freshness |
| 12:41 on day 1 | poam-monthly | grc-poam | POA&M CSV + OSCAL |
| after poam | dashboard data sync | grc-dashboard | dashboard inputs |

Validation runs before the remediation sync, so it reads the previous
day's items. That one-day lag is accepted and documented.
