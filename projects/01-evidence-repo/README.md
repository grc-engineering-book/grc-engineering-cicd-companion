# Project 1: Evidence repository

Collects evidence on a schedule, wraps each payload in a hashed envelope,
writes it to a write-once folder layout, builds a SHA-256 manifest, and
uploads to an S3 bucket protected by Object Lock in compliance mode.

Walkthrough: Chapters 19 and 26.

    pip install -r requirements.txt
    python -m pytest -q tests
    python -m evidencekit.cli gaps controls evidence --as-of 2026-11-03

Layout: `evidence/<CONTROL>/<evidence-type>/<YYYY-MM-DD>/<id>.json`

Live AWS collection needs a role assumed through GitHub OIDC (see
Chapter 6) with read-only IAM and S3 permissions, and the
`EVIDENCE_ROLE_ARN` and `EVIDENCE_BUCKET` repository variables.
