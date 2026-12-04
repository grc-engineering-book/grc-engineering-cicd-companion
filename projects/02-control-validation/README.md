# Project 2: Cloud control validation

Collects a read-only snapshot of an AWS account, evaluates eight checks
mapped to NIST SP 800-53 controls, and writes:

- `results.json`: one result record per check (pass, fail, unknown)
- `report.md`: human-readable report with "not proven" statements
- `assessment-results.json`: OSCAL 1.2.3 assessment results
- optional Project 1 evidence records (`--evidence-dir`)

Walkthrough: Chapters 16 and 27.

    pip install -r requirements.txt
    python -m pytest -q tests
    python -m validator.run --snapshot fixtures/snapshot.json --out out
    python -m validator.schema_check \
        schemas/oscal_assessment-results_schema.json \
        out/assessment-results.json

Live collection: `python -m validator.run --collect --out out` with
read-only AWS credentials. The scheduled workflow is in
`.github/workflows/validate.yml`.
